import asyncio
import io
import json
import os
import plistlib
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import channel
import mihomo


class EngineBoundaries(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.root = root
        self.home = root / 'home'
        self.home.mkdir()
        self.state = self.home / '.local/share/claude-channel'
        self.config = self.home / '.config/alma/claude-channel'
        self.config_file = self.config / 'config.json'
        self.stack.enter_context(patch.multiple(channel, HOME=str(self.home), STATE_DIR=str(self.state),
            GUARD_DIR=str(self.state), CFG_DIR=str(self.config), CFG_PATH=str(self.config_file),
            STATE_PATH=str(self.state / 'state.json'), PID_PATH=str(self.state / 'bridge.pid'),
            LOCK_FLAG=str(self.state / 'lock.flag'), CHECK_CACHE_PATH=str(self.state / 'checks.json'),
            LOG_PATH=str(self.state / 'bridge.log'), INSTALLED_ENGINE_DIR=str(self.state / 'engine')))
        self.stack.enter_context(patch.multiple(channel.project_permissions, HOME=self.home, GUARD_DIR=self.state))
        self.stack.enter_context(patch.object(channel, 'GUARD_PLIST', str(self.home / 'Library/LaunchAgents/guard.plist')))
        self.stack.enter_context(patch.object(mihomo, '_SECRET_DIR_DEFAULT', str(self.config)))
        self.legacy = self.stack.enter_context(patch.object(mihomo, '_legacy_item', return_value=''))
        self.stack.enter_context(patch.dict(os.environ, {'HOME': str(self.home)}, clear=True))
        self.stack.enter_context(redirect_stderr(io.StringIO()))
        self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.cfg = dict(channel.DEFAULTS, bound_node='fixture')
        self.endpoint = 'http://127.0.0.1:9090'

    def test_migration_commits_each_endpoint_before_retirement(self):
        second = 'http://127.0.0.1:9091'
        items = {self.endpoint: 'first', second: 'second'}
        file = self.config / '.controller_secret'

        def legacy(endpoint, *, remove=False):
            if remove:
                record = json.loads(file.read_text())[endpoint]
                self.assertEqual(record, {'secret': items[endpoint], 'retired': False})
                del items[endpoint]
                return ''
            return items[endpoint]

        self.legacy.side_effect = legacy
        self.assertEqual(mihomo._load_secret(self.endpoint), 'first')
        self.assertEqual(items, {self.endpoint: 'first', second: 'second'})
        self.assertTrue(mihomo.retire_legacy_secret(self.endpoint))
        self.assertEqual(items, {second: 'second'})
        self.assertEqual(mihomo._load_secret(second), 'second')
        self.assertEqual(mihomo._load_secret(self.endpoint), 'first')
        self.assertTrue(mihomo.retire_legacy_secret(second))
        self.assertEqual(items, {})
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)

    def test_failed_migration_never_retires_the_source(self):
        self.legacy.return_value = 'fixture'
        with patch.object(mihomo, '_write_secret_file', side_effect=OSError('fixture')), self.assertRaises(mihomo.ControllerError):
            mihomo._load_secret(self.endpoint)
        self.legacy.assert_called_once_with(self.endpoint)

    def test_unavailable_keychain_and_explicit_deletion_are_retryable(self):
        self.legacy.return_value = None
        self.assertEqual(mihomo._load_secret(self.endpoint), '')
        self.assertFalse((self.config / '.controller_secret').exists())
        mihomo.save_secret(self.endpoint, '')
        self.assertFalse(mihomo.retire_legacy_secret(self.endpoint))
        self.legacy.reset_mock()
        self.legacy.return_value = ''
        self.assertEqual(mihomo._load_secret(self.endpoint), '')
        self.legacy.assert_not_called()
        self.assertTrue(mihomo.retire_legacy_secret(self.endpoint))
        self.legacy.assert_called_once_with(self.endpoint, remove=True)
        self.legacy.reset_mock()
        self.assertEqual(mihomo._load_secret(self.endpoint), '')
        self.legacy.assert_not_called()

    def test_private_store_stays_in_protected_directory(self):
        with patch.dict(os.environ, {'CLAUDE_CHANNEL_CONFIG': str(self.root / 'other/config.json')}):
            mihomo.save_secret(self.endpoint, 'fixture')
        self.assertTrue((self.config / '.controller_secret').is_file())
        self.assertFalse((self.root / 'other').exists())
        (self.config / '.controller_secret').unlink()
        other = self.root / 'fixture.json'
        other.write_text('{}')
        (self.config / '.controller_secret').symlink_to(other)
        with self.assertRaises(mihomo.ControllerError):
            mihomo.save_secret(self.endpoint, 'other')
        self.assertEqual(other.read_text(), '{}')

    def test_unix_connection_requires_user_owned_socket(self):
        uid = os.getuid()
        for mode, owner in ((stat.S_IFREG, uid), (stat.S_IFSOCK, uid + 1)):
            info = SimpleNamespace(st_mode=mode, st_uid=owner)
            with self.subTest(mode=mode, owner=owner), patch('mihomo.os.lstat', return_value=info), \
                    patch('mihomo.os.stat', return_value=info), patch('mihomo.socket.socket') as create:
                with self.assertRaises(OSError):
                    mihomo._UnixHTTPConnection('/fixture', 1).connect()
                create.assert_not_called()

    def test_privileged_party_socket_requires_its_frontend_and_bundled_peer(self):
        app = '/Applications/Clash Party.app/Contents'
        path = '/tmp/mihomo-party-501-1234.sock'
        sock = Mock()
        sock.getsockopt.return_value = 4321
        libc = Mock()
        libc.getpeereid.return_value = 0  # The zero-initialized peer UID denotes root.
        info = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0)
        with patch('mihomo.sys.platform', 'darwin'), patch('mihomo.os.getuid', return_value=501), \
                patch('mihomo.os.lstat', return_value=info), patch('mihomo.os.stat', return_value=info), \
                patch('mihomo.ctypes.CDLL', return_value=libc), patch('mihomo.os.kill'):
            owner = mihomo._verify_unix_socket(path).st_uid
            with self.assertRaises(PermissionError):
                mihomo._verify_unix_socket('/tmp/mihomo-party-502-1234.sock')
            for core, allowed in ((app + '/Resources/sidecar/mihomo', True), ('/usr/local/bin/mihomo', False)):
                with self.subTest(core=core), patch('mihomo._process_path', side_effect={
                        1234: app + '/MacOS/Clash Party', 4321: core}.__getitem__):
                    if allowed:
                        mihomo._verify_unix_peer(sock, path, owner)
                    else:
                        with self.assertRaises(PermissionError):
                            mihomo._verify_unix_peer(sock, path, owner)

    def test_old_staged_profile_conflicts_only_when_that_engine_runs(self):
        old = Path(channel.INSTALLED_ENGINE_DIR) / 'profiles'
        old.mkdir(parents=True)
        (old / 'claude_strict.sb').write_text('(allow network-outbound (remote tcp "localhost:*"))')
        self.assertFalse(channel._sandbox_allows_port(7890))
        with patch.object(channel, 'PROFILE_DIR', str(old)):
            self.assertTrue(channel._sandbox_allows_port(7890))

    def test_controller_timeout_is_a_user_error(self):
        connection = Mock()
        connection.request.side_effect = socket.timeout()
        with patch('mihomo.http.client.HTTPConnection', return_value=connection), self.assertRaisesRegex(mihomo.ControllerError, '超时'):
            mihomo.request({'controller_transport': 'http', 'controller_endpoint': self.endpoint}, 'GET', '/version', secret='')
        connection.close.assert_called_once()

    def test_bridge_checks_exact_client_side_uid_and_direction(self):
        uid = os.getuid()
        for host, wire in [('127.0.0.1', '127.0.0.1'), ('::1', '[::1]')]:
            client = f'n{wire}:49153->{wire}:10808'
            server = f'n{wire}:10808->{wire}:49153'
            for output, pid in [(f'p10\nu{uid}\n{server}\n', 0), (f'p12\nu{uid + 1}\n{client}\n', 0),
                                (f'p10\nu{uid}\n{server}\np12\n{client}\n', 0),
                                (f'p10\nu{uid}\n{client}\np11\nu{uid}\n{client}\n', 0),
                                (f'p10\nu{uid}\n{server}\np11\nu{uid}\n{client}\n', 11)]:
                with self.subTest(output=output), patch('channel.subprocess.run', return_value=SimpleNamespace(stdout=output, returncode=0)):
                    self.assertEqual(channel._same_user_client_pid((host, 49153), (host, 10808)), pid)
        with patch('channel.subprocess.run', side_effect=subprocess.TimeoutExpired('fixture', 2)):
            self.assertFalse(channel._same_user_client_pid(('127.0.0.1', 49153), ('127.0.0.1', 10808)))

    def test_route_can_be_registered_after_the_old_two_second_window(self):
        elapsed = 0.0

        def sleep(delay):
            nonlocal elapsed
            elapsed += delay

        def connections(*args, **kwargs):
            if elapsed < 4.5:
                return {'connections': []}
            return {'connections': [{
                'metadata': {'sourcePort': '50501', 'destinationPort': '443', 'host': 'claude.ai'},
                'chains': [self.cfg['bound_node'], self.cfg['group']],
            }]}

        with patch.object(channel.time, 'monotonic', side_effect=lambda: elapsed), \
                patch.object(channel.time, 'sleep', side_effect=sleep), \
                patch.object(channel.mihomo, 'request', side_effect=connections):
            channel.check_proxy_chain(self.cfg, 50501, 'claude.ai', 443)


    def test_socks_route_is_checked_before_reply_is_accepted(self):
        order = []
        writer = Mock()
        writer.get_extra_info.return_value = ('127.0.0.1', 50501)
        state = {'ok': True, 'cfg': self.cfg, 'tunnels': set()}

        def check(*args, **kwargs):
            self.assertIn(writer, state['tunnels'])
            order.append('chain')
            raise ValueError('fixture route unavailable')

        with patch.object(channel, 'STATE', state), patch.object(channel, '_pre_dial_check'), \
                patch('channel.asyncio.open_connection', AsyncMock(return_value=(Mock(), writer))), \
                patch.object(channel, '_socks_send_connect', AsyncMock()), patch.object(channel, 'check_proxy_chain', side_effect=check), \
                patch.object(channel, '_socks_read_reply', AsyncMock()) as reply, self.assertRaises(ValueError):
            asyncio.run(channel.upstream_dial(self.cfg, 'fixture.invalid', 443))
        self.assertEqual(order, ['chain'])
        reply.assert_not_awaited()
        writer.close.assert_called_once()
        self.assertFalse(state['tunnels'])

    def test_policy_failure_preserves_prior_config(self):
        self.config.mkdir(parents=True)
        self.config_file.write_text('{"group":"prior"}')
        with patch.object(channel.project_permissions, 'revalidate_for_config', side_effect=ValueError('fixture')), \
                self.assertRaises(ValueError):
            channel.save_cfg(self.cfg)
        self.assertEqual(json.loads(self.config_file.read_text()), {'group': 'prior'})

    def test_timezone_cli_validates_source_and_preserves_other_fields(self):
        self.config.mkdir(parents=True)
        self.config_file.write_text('{"group":"fixture","tz":"Missing/Zone"}')
        self.assertFalse(channel.load_cfg()['tz_valid'])
        self.assertEqual(channel.load_cfg()['tz'], channel.DEFAULT_TZ)
        with patch.object(sys, 'argv', ['channel', 'timezone', 'UTC']):
            self.assertEqual(channel.main(), 0)
        stored = json.loads(self.config_file.read_text())
        self.assertEqual(stored['group'], 'fixture')
        self.assertEqual(stored['tz'], 'UTC')
        self.assertNotIn('tz_valid', stored)
        self.config_file.write_text('{')
        with patch.object(sys, 'argv', ['channel', 'timezone', 'UTC']):
            self.assertNotEqual(channel.main(), 0)
        self.assertEqual(self.config_file.read_text(), '{')

    def test_install_runtime_only_publishes_complete_allowlist(self):
        src = self.root / 'package'
        src.mkdir()
        (src / 'engine.py').write_text('# fixture\n')
        (src / 'extra.txt').write_text('excluded')
        dest = self.state / 'runtime'
        dest.mkdir(parents=True)
        (dest / 'old.py').write_text('# prior\n')
        with self.assertRaises(ValueError):
            channel._install_runtime(str(src), str(dest), ('engine.py', 'missing.py'))
        self.assertEqual([p.name for p in dest.iterdir()], ['old.py'])
        channel._install_runtime(str(src), str(dest), ('engine.py',))
        self.assertEqual([p.name for p in dest.iterdir()], ['engine.py'])

    def test_real_file_and_relative_symlink_round_trip(self):
        wrapper = self.state / 'claude_cli_sandbox.sh'
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text('fixture wrapper')
        real = self.root / 'real'
        real.write_text('fixture executable')
        real.chmod(0o751)
        symlink = self.root / 'link'
        symlink.symlink_to('real')
        with patch.object(channel, '_CLI_WRAPPER_LOCATIONS', (str(symlink), str(real))):
            for file in (symlink, real):
                self.assertTrue(channel.take_over_cli(str(file), str(wrapper)))
                self.assertFalse(channel.take_over_cli(str(file), str(wrapper)))
            self.assertEqual(len(channel._restore_cli_wrappers()), 2)
        self.assertEqual(os.readlink(symlink), 'real')
        self.assertFalse(real.is_symlink())
        self.assertEqual(real.read_text(), 'fixture executable')
        self.assertEqual(stat.S_IMODE(real.stat().st_mode), 0o751)
        # When the binary is enrolled first, its alias already reaches our
        # wrapper. Disabling must leave that unmodified alias alone.
        with patch.object(channel, '_CLI_WRAPPER_LOCATIONS', (str(symlink), str(real))):
            self.assertTrue(channel.take_over_cli(str(real), str(wrapper)))
            self.assertFalse(channel.take_over_cli(str(symlink), str(wrapper)))
            self.assertEqual(channel._restore_cli_wrappers(), [str(real)])
        self.assertEqual(os.readlink(symlink), 'real')
        self.assertFalse(real.is_symlink())

    def test_settings_restore_preserves_user_edits(self):
        path = self.home / '.claude/settings.json'
        path.parent.mkdir()
        path.write_text(json.dumps({'env': {'HTTP_PROXY': 'user-value', 'EXTRA': 'keep'}}))
        updates = {'HTTP_PROXY': 'http://127.0.0.1:10808', 'HTTPS_PROXY': 'http://127.0.0.1:10808', 'ALL_PROXY': 'added'}
        channel.apply_guard_settings(str(path), updates, env=True)
        obj = json.loads(path.read_text())
        obj['env']['HTTPS_PROXY'] = 'changed-by-user'
        path.write_text(json.dumps(obj))
        channel._restore_settings_env(self.cfg)
        self.assertEqual(json.loads(path.read_text())['env'], {'HTTP_PROXY': 'user-value', 'HTTPS_PROXY': 'changed-by-user', 'EXTRA': 'keep'})
        self.assertEqual(channel._restore_settings_env(self.cfg), 0)

    def test_desktop_compile_and_launch_share_the_configured_proxy(self):
        self.cfg['listen_port'] = 12009
        profile = str(self.root / 'desktop.sb')
        proc = SimpleNamespace(pid=42, poll=lambda: None)
        with patch.object(channel, '_bridge_running', return_value=(True, True, True, 42)), \
                patch.object(channel, 'verify', return_value={'ok': True}), patch.object(channel, 'save_state'), \
                patch('channel.os.path.isfile', return_value=True), patch('channel.os.access', return_value=True), \
                patch.object(channel, '_resolve_daemon_profile', return_value=profile), \
                patch.object(channel, '_compile_sb_profile', return_value=(True, '')) as compile_profile, \
                patch('channel.subprocess.Popen', return_value=proc) as launch, patch('channel.time.sleep'):
            self.assertEqual(channel.cmd_open_desktop(self.cfg), 0)
        compile_profile.assert_called_once_with(profile, {'PROXY_PORT': 12009})
        args = launch.call_args.args[0]
        self.assertEqual(args[0], '/usr/bin/sandbox-exec')
        self.assertIn('PROXY_PORT=12009', args)
        env = launch.call_args.kwargs['env']
        for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'):
            self.assertEqual(env[key], env[key.lower()])
            self.assertTrue(env[key].endswith(':12009'))

    def test_checks_collection_error_is_visible_in_json_and_exit_status(self):
        output = io.StringIO()
        with patch.object(channel, 'collect_checks', side_effect=ValueError('fixture')), redirect_stdout(output):
            self.assertEqual(channel.cmd_checks(self.cfg, as_json=True), 1)
        self.assertEqual(json.loads(output.getvalue())['items'][0]['state'], 'fail')

    def test_launchagent_uses_private_umask_and_no_caller_environment(self):
        agents = self.home / 'Library/LaunchAgents'
        agents.mkdir(parents=True)
        agents.chmod(0o755)
        plist = agents / 'bridge.plist'
        with patch.object(channel, 'PLIST_PATH', str(plist)), patch.object(channel, '_ensure_installed_engine', return_value='/fixture/channel.py'), \
                patch.object(channel, 'cmd_down', return_value=0), patch.object(channel, '_bootout'), \
                patch.object(channel, 'port_open', return_value=False), patch.object(channel, '_bridge_running', return_value=(True, True, True, 42)), \
                patch.dict(os.environ, {'CLAUDE_CHANNEL_CONFIG': '/fixture/untrusted'}), \
                patch('channel.subprocess.run', return_value=SimpleNamespace(returncode=0, stderr='')):
            self.assertEqual(channel.cmd_autostart(self.cfg, True), 0)
        data = plistlib.loads(plist.read_bytes())
        self.assertNotIn('EnvironmentVariables', data)
        self.assertEqual(data['Umask'], 0o077)
        self.assertIn('-B', data['ProgramArguments'])
        self.assertEqual(stat.S_IMODE(plist.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(agents.stat().st_mode), 0o755)

    def test_rebinding_restores_live_selector_when_stripe_prevents_saving(self):
        initial = channel.save_cfg(dict(self.cfg, bound_ip='192.0.2.1'))
        cfg = channel.load_cfg()
        current = ['pre-existing-choice']
        def select(_cfg, _path, body):
            current[0] = body['name']
        checks = [{'host': name, 'ok': name != channel.STRIPE_HOST, 'detail': 'fixture route'}
                  for name in channel.PROBE_HOSTS]
        output = io.StringIO()
        with patch.object(channel, 'api_get', return_value={'type': 'Selector', 'now': current[0],
                          'all': [current[0], 'replacement']}), patch.object(channel, 'api_put', side_effect=select), \
                patch.object(channel, 'group_now', side_effect=lambda _: current[0]), \
                patch.object(channel, 'verify', return_value={'ok': False, 'checks': checks, 'reasons': ['Stripe']}), \
                patch.object(channel, '_bridge_checks_each_connection', return_value=True), redirect_stdout(output):
            self.assertEqual(channel.cmd_bind(cfg, 'replacement', do_switch=True, as_json=True), 1)
        result = json.loads(output.getvalue())
        self.assertEqual(result['rollback'], 'restored')
        self.assertTrue(result['can_bind_claude_only'])
        self.assertEqual(current[0], 'pre-existing-choice')
        self.assertEqual(channel._read_config_file(), initial)

    def test_fallback_requires_current_bridge_and_both_core_routes(self):
        core = set(channel.PROBE_HOSTS[:2])
        for running, confirmed, expected in ((False, core, False), (True, {'claude.ai'}, False), (True, core, True)):
            with self.subTest(running=running, confirmed=confirmed):
                channel.save_cfg(dict(self.cfg, bound_ip='192.0.2.1'))
                report = {'ok': False, 'reasons': ['fixture'], 'checks': [
                    {'host': name, 'ok': name in confirmed, 'detail': 'fixture route'} for name in channel.PROBE_HOSTS]}
                output = io.StringIO()
                with patch.object(channel, '_bridge_checks_each_connection', return_value=running), \
                        patch.object(channel, 'group_now', return_value='replacement'), \
                        patch.object(channel, 'verify', return_value=report), redirect_stdout(output):
                    result = channel.cmd_bind(channel.load_cfg(), 'replacement', claude_only=True, as_json=True)
                saved = channel._read_config_file()
                self.assertEqual(result, 0 if expected else 1)
                self.assertEqual(saved['bound_node'], 'replacement' if expected else 'fixture')
                self.assertEqual(saved.get('bound_ip'), None if expected else '192.0.2.1')
                if expected:
                    self.assertIn('stripe_warning', json.loads(output.getvalue()))
                    self.assertFalse(channel.read_state())

    def test_failed_rebinding_does_not_restore_over_a_different_live_selection(self):
        channel.save_cfg(self.cfg)
        cfg = channel.load_cfg()
        with patch.object(channel, 'api_get', return_value={'type': 'Selector', 'now': 'fixture',
                          'all': ['fixture', 'replacement']}), patch.object(channel, 'api_put') as change, \
                patch.object(channel, 'verify', return_value={'ok': False, 'reasons': ['fixture'], 'checks': []}), \
                patch.object(channel, 'group_now', return_value='external-selection'):
            result = channel._bind_node(cfg, 'replacement', True, False)
        self.assertEqual(result['rollback'], 'changed_elsewhere')
        change.assert_called_once_with(cfg, '/proxies/Claude', {'name': 'replacement'})
        self.assertEqual(channel.load_cfg()['bound_node'], 'fixture')

    def test_setup_distinguishes_missing_and_explicit_empty_secret(self):
        discovery = {'port': 7890, 'groups': [{'name': 'Claude', 'nodes': [{'name': 'fixture'}]}]}
        check = {'checks': [], 'ip': '', 'ok': True, 'reasons': []}
        payload = {'transport': 'http', 'endpoint': self.endpoint, 'group': 'Claude', 'node': 'fixture'}
        for explicit in (False, True):
            with self.subTest(explicit=explicit):
                body = dict(payload, secret='') if explicit else payload
                with patch('channel.sys.stdin', io.StringIO(json.dumps(body))), \
                        patch.object(channel, 'discover_setup', return_value=discovery) as discover, \
                        patch.object(channel, 'verify', return_value=check), patch.object(channel, 'save_cfg'), \
                        patch.object(channel, '_legacy_guard_retired', return_value=False), \
                        patch.object(channel, 'cmd_autostart', return_value=0), patch.object(mihomo, 'save_secret') as save:
                    self.assertEqual(channel.cmd_setup(self.cfg, 'save'), 0)
                self.assertEqual(discover.call_args.args[1], '' if explicit else None)
                if explicit:
                    self.assertEqual(save.call_args.args, (self.endpoint, ''))
                    self.assertTrue(callable(save.call_args.kwargs['publish']))
                else:
                    save.assert_not_called()

    def test_mode_drift_revokes_active_tunnels_after_unexpected_error(self):
        writer = Mock()
        state = {'ok': True, 'cfg': self.cfg, 'tunnels': {writer}}
        with patch.object(channel, 'STATE', state), patch.object(channel, 'load_cfg', return_value=self.cfg), \
                patch.object(channel, 'check_mihomo_mode', side_effect=RuntimeError('fixture failure')), \
                patch('channel.asyncio.sleep', AsyncMock(side_effect=asyncio.CancelledError)), \
                self.assertRaises(asyncio.CancelledError):
            asyncio.run(channel.verify_loop(self.cfg))
        writer.close.assert_called_once()
        self.assertFalse(state['ok'])
        self.assertFalse(channel.read_state()['ok'])

    def test_status_and_desktop_reject_unowned_listener(self):
        record = {'ok': True, 'node': 'fixture', 'group': 'Claude', 'ts': 1, 'reasons': []}
        output = io.StringIO()
        with patch.object(channel, '_bridge_running', return_value=(True, False, False, 0)), \
                patch.object(channel, 'fresh_state', return_value=record), patch.object(channel, 'selected_node', return_value='fixture'), \
                patch.object(channel, 'routes_watch_running', return_value=0), \
                patch('channel.subprocess.run', return_value=SimpleNamespace(returncode=1)), \
                patch('channel.subprocess.Popen') as launch, redirect_stdout(output):
            self.assertEqual(channel.cmd_status(self.cfg, as_json=True), 1)
            self.assertEqual(channel.cmd_open_desktop(self.cfg), 1)
            launch.assert_not_called()
        data = json.loads(output.getvalue())
        self.assertFalse(data['ok'])
        self.assertFalse(data['channel_running'])

    def test_owned_launchd_job_must_hold_the_listener(self):
        job = SimpleNamespace(returncode=0, stdout='\tpid = 100\n')
        for pid, expected in ((100, (True, True, True, 100)), (101, (True, True, False, 101)),
                              (102, (True, False, False, 0))):
            sockets = SimpleNamespace(returncode=0, stdout=f'p{pid}\nn127.0.0.1:10808\n')
            with patch.object(channel, 'port_open', return_value=True), patch.object(channel, '_standalone_pid', return_value=101), \
                    patch('channel.subprocess.run', side_effect=(job, sockets)):
                self.assertEqual(channel._bridge_running(self.cfg), expected)

    def test_safe_project_fallback_rejects_redirected_workspace(self):
        sensitive = self.home / '.ssh'
        sensitive.mkdir()
        self.assertEqual(channel._safe_project_dir(str(sensitive)), str(self.home / 'ClaudeWorkspace'))
        (self.home / 'ClaudeWorkspace').rmdir()
        (self.home / 'ClaudeWorkspace').symlink_to(sensitive, target_is_directory=True)
        with self.assertRaises(ValueError):
            channel._safe_project_dir(str(self.home))

    def test_discovery_rejects_reserved_ports_before_probing_nodes(self):
        self.state.mkdir(parents=True)
        profile = self.state / 'claude_code_ide.sb'
        profile.write_text('(allow network-outbound (remote tcp "localhost:8080"))')
        responses = ({'meta': True, 'version': 'fixture'}, {'mixed-port': 8080, 'mode': 'rule'})
        with patch.object(mihomo, 'request', side_effect=responses) as request, self.assertRaises(ValueError):
            channel.discover_setup(self.cfg, None)
        self.assertEqual(request.call_count, 2)
        profile.write_text('(allow network-outbound (remote tcp (string-append "localhost:" (param "PROXY_PORT"))))')
        with patch.object(channel, 'PROFILE_DIR', str(self.root / 'profiles')), patch.object(channel, '_resolve_daemon_profile', return_value=''):
            self.assertFalse(channel._sandbox_allows_port(8080))

    def test_command_separator_only_removed_at_front(self):
        self.assertEqual(channel._strip_leading_dashdash(['--', 'fixture', '--', 'arg']), ['fixture', '--', 'arg'])

    def test_secret_rollback_preserves_unknown_legacy_item(self):
        self.legacy.return_value = None
        with self.assertRaises(ValueError):
            mihomo.save_secret(self.endpoint, 'candidate', publish=Mock(side_effect=ValueError('config unavailable')))
        self.legacy.assert_not_called()
        self.legacy.return_value = 'original'
        self.assertEqual(mihomo._load_secret(self.endpoint), 'original')

    def test_old_guard_defers_retirement_until_matching_heartbeat(self):
        self.state.mkdir(parents=True)
        status = self.state / 'status.json'
        with patch.object(channel, '_launchd_pid', return_value=77):
            for heartbeat, safe in (({}, False), ({'pid': 76, 'credential_store_version': 2}, False),
                                    ({'pid': 77, 'credential_store_version': 2}, True)):
                status.write_text(json.dumps(heartbeat))
                self.assertEqual(channel._legacy_guard_retired(), safe)

    def test_verify_cli_is_independent_of_bridge_readiness(self):
        output = io.StringIO()
        result = {'ok': True, 'ip': '192.0.2.1', 'node': 'fixture'}
        with patch.object(sys, 'argv', ['channel', 'verify', '--json']), \
                patch.object(channel, 'verify', return_value=result), patch.object(channel, '_bridge_running') as bridge, \
                redirect_stdout(output):
            self.assertEqual(channel.main(), 0)
        bridge.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())['egress_ip'], '192.0.*.*')

    def test_sandbox_changes_to_selected_project_before_exec(self):
        selected = str(self.home / 'ClaudeWorkspace')
        os.mkdir(selected)
        events = []
        def exec_fixture(*args):
            events.append('exec')
            raise OSError('fixture')
        with patch.object(channel, '_bridge_running', return_value=(True, True, False, 77)), \
                patch.object(channel, '_safe_project_dir', return_value=selected), patch.object(channel, '_is_sandboxed', return_value=False), \
                patch('channel.os.chdir', side_effect=events.append), patch('channel.os.execvpe', side_effect=exec_fixture):
            self.assertEqual(channel.cmd_sandbox(self.cfg, 'strict', ['/usr/bin/true'], skip_verify=True), 1)
        self.assertEqual(events, [selected, 'exec'])

    def test_packaged_selftest_reads_script_through_stdin(self):
        profile_dir = self.root / 'profiles'
        profile_dir.mkdir()
        project = self.home / 'project'
        project.mkdir()
        (profile_dir / 'selftest.py').write_bytes(b'# isolated script\n')
        (profile_dir / 'claude_paranoid.sb').write_text('; fixture')
        def run(cmd, *, stdin, cwd):
            self.assertEqual(stdin.read(), b'# isolated script\n')
            self.assertEqual(cwd, str(project))
            self.assertEqual(cmd[-3:], ['-', 'paranoid', '12001'])
            return SimpleNamespace(returncode=0)
        with patch.object(channel, 'PROFILE_DIR', str(profile_dir)), patch.object(channel, '_safe_project_dir', return_value=str(project)), \
                patch.object(channel, 'load_cfg', return_value={'listen_port': 12001}), patch('channel.subprocess.run', side_effect=run):
            self.assertEqual(channel.cmd_sandbox_test('paranoid'), 0)
