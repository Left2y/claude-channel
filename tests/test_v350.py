"""Offline routing, state and Seatbelt regressions. No system services are installed."""
import asyncio
import errno
import importlib.util
import io
import json
import os
import plistlib
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import bridge_policy
import channel
import clash_override
import client_evidence
import project_permissions as permissions


class BridgePolicy(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(channel.DEFAULTS, bound_node='fixture')
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.state = dict(ok=True, cfg=self.cfg, tunnels=set())
        for change in (patch.object(channel, 'STATE', self.state), patch.object(channel, 'log'),
                       patch.object(channel, 'forced_lock', return_value=''),
                       patch.object(channel, 'check_mihomo_mode'),
                       patch.object(channel, 'group_now', return_value='fixture')):
            self.stack.enter_context(change)

    def classify(self, host, allow=True):
        return bridge_policy.requires_chain(bridge_policy.canonical_host(host), allow)

    def test_local_and_ambiguous_targets(self):
        for host in ('localhost', 'APP.LOCALHOST.', 'host.local', 'home.arpa', '::', '::1',
                     '::ffff:127.0.0.1', '127.2.3.4', '127.1', '0177.0.0.1', '2130706433',
                     '0x7f000001', '0.0.0.0', '10.1.2.3', '172.31.2.3', '192.168.1.1',
                     '169.254.169.254', 'fe80::1', 'fd00::1', 'fc00::abcd', '::1%lo0',
                     'a.localhost。', 'a.localhost..', 'localhost%00.example.org', 'x\x00.com'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                self.classify(host)

    def test_domain_and_network_boundaries(self):
        for domain in (*bridge_policy.PROTECTED, *clash_override.OFFICIAL_EXACT_DOMAINS,
                       'API.ANTHROPIC.COM.', '160.79.111.255', '153.61.208.1', '153.61.227.255'):
            self.assertTrue(self.classify(domain, False), domain)
        for domain in (*clash_override.TELEMETRY_REJECT_DOMAINS, 'x.sentry.io'):
            with self.assertRaises(ValueError):
                self.classify(domain)
        for domain in ('api.github.com', 'pypi.org', 'registry.npmjs.org', 'myclaude.ai',
                       'claude.ai.example.org', '153.61.228.0'):
            self.assertFalse(self.classify(domain))
            with self.assertRaises(ValueError):
                self.classify(domain, False)

    def test_http_connect_and_socks_denied_before_dial(self):
        async def exercise():
            with patch('asyncio.open_connection', AsyncMock()) as dial:
                for payload in (b'GET http://127.20.0.1:9090/ HTTP/1.1\r\n\r\n',
                                b'CONNECT [::1]:7890 HTTP/1.1\r\n\r\n',
                                b'\x05\x01\x00\x05\x01\x00\x03\x09localhost\x1e\xd2'):
                    reader = asyncio.StreamReader()
                    reader.feed_data(payload[1:])
                    reader.feed_eof()
                    writer = Mock(drain=AsyncMock())
                    if payload.startswith(b'\x05'):
                        await channel.handle_socks5(self.cfg, reader, writer, None)
                        self.assertEqual(writer.write.call_args.args[0][:2], b'\x05\x05')
                    else:
                        await channel.handle_http(self.cfg, reader, writer, payload[:1], None)
                        self.assertTrue(writer.write.call_args.args[0].startswith(b'HTTP/1.1 502'))
                dial.assert_not_awaited()
        asyncio.run(exercise())

    def test_chain_check_is_mandatory_for_protected_services_only(self):
        async def exercise():
            writer = Mock()
            writer.get_extra_info.return_value = ('127.0.0.1', 41560)
            with patch.object(channel, '_cached_rules', return_value=[]), \
                    patch.object(channel, '_audit_route', return_value=(None, '')) as audit, \
                    patch.object(channel, 'check_proxy_chain') as check, \
                    patch.object(channel, '_socks_send_connect', AsyncMock()), \
                    patch.object(channel, '_socks_read_reply', AsyncMock()), \
                    patch('asyncio.open_connection', AsyncMock(return_value=(Mock(), writer))) as dial:
                await channel.upstream_dial(self.cfg, 'api.github.com', 443)
                check.assert_not_called()
                audit.assert_not_called()
                await channel.upstream_dial(self.cfg, 'Claude.AI.', 443)
                check.assert_called_once_with(self.cfg, 41560, 'claude.ai', 443, kill_on_mismatch=True)
                audit.assert_called_once()
                with patch.object(channel, 'group_now', return_value='other'), self.assertRaises(ValueError):
                    await channel.upstream_dial(self.cfg, 'api.github.com', 443)
                self.state['ok'] = False
                with self.assertRaises(OSError):
                    await channel.upstream_dial(self.cfg, 'api.github.com', 443)
                self.assertEqual(dial.await_count, 2)
        asyncio.run(exercise())

    def test_wrong_chain_is_closed_by_id(self):
        data = {'connections': [{'metadata': {'sourcePort': 40502, 'destinationPort': 443,
                                              'host': 'claude.ai'}, 'chains': ['wrong'], 'id': 'fixture'}]}
        with patch.object(channel.mihomo, 'request', return_value=data) as request, self.assertRaises(ValueError):
            channel.check_proxy_chain(self.cfg, 40502, 'claude.ai', 443, kill_on_mismatch=True)
        self.assertEqual(request.call_args.args[1:], ('DELETE', '/connections/fixture'))


class LocalPolicy(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = root / 'home'
        self.project = self.home / 'Desktop/sample project'
        self.project.mkdir(parents=True)
        self.state = self.home / '.local/share/claude-channel'
        self.state.mkdir(parents=True)
        self.config = root / 'config.json'
        stack.enter_context(patch.dict(os.environ, HOME=str(self.home),
                                      CLAUDE_CHANNEL_CONFIG=str(self.config), CLAUDE_CHANNEL_STATE=str(self.state)))
        stack.enter_context(patch.multiple(permissions, HOME=self.home, GUARD_DIR=self.state))
        stack.enter_context(patch.multiple(channel, HOME=str(self.home), GUARD_DIR=str(self.state),
                                           STATE_DIR=str(self.state), CFG_PATH=str(self.config),
                                           STATE_PATH=str(self.state / 'state.json')))

    def test_isolated_state_ignores_system_launch_agents(self):
        with patch('channel.subprocess.run') as run:
            self.assertEqual(channel._launchd_pid(channel.GUARD_LABEL), 0)
            self.assertEqual(channel._launchd_pid(channel.PLIST_LABEL), 0)
            run.assert_not_called()

    def test_profile_and_bridge_settings_preserve_binding(self):
        self.config.write_text('{"bound_node":"fixture"}')
        self.assertEqual(channel.load_cfg()['sandbox_profile'], 'strict')
        for args in (['profile', 'daily'], ['bridge-policy', 'restricted']):
            with patch.object(sys, 'argv', ['channel.py', *args]):
                self.assertEqual(channel.main(), 0)
        cfg = channel.load_cfg()
        self.assertEqual(cfg['bound_node'], 'fixture')
        self.assertEqual(cfg['sandbox_profile'], 'daily')
        self.assertFalse(cfg['bridge_allow_third_party'])

    def test_pid_reuse_does_not_create_browser_warning(self):
        cfg = dict(channel.DEFAULTS)
        with patch.object(client_evidence.runtime_evidence, 'process_start', return_value='1.01') as start, \
                patch.object(channel.mihomo, '_process_path', return_value=client_evidence._CHROME), \
                patch.object(client_evidence, '_has_switches', return_value=True):
            client_evidence.record_browser(channel, 600, cfg['tz'], cfg['listen_port'])
            self.assertFalse(client_evidence.browser_restart_required(channel, cfg))
            self.assertTrue(client_evidence.browser_restart_required(channel, dict(cfg, listen_port=47120)))
            cfg['tz'] = 'UTC'
            self.assertTrue(client_evidence.browser_restart_required(channel, cfg))
            start.return_value = '2.02'
            self.assertFalse(client_evidence.browser_restart_required(channel, cfg))

    def test_screenshot_preference_cannot_grant_a_secret_directory(self):
        prefs = self.home / 'Library/Preferences/com.apple.screencapture.plist'
        prefs.parent.mkdir(parents=True)
        secret = self.home / '.ssh'
        secret.mkdir()
        (self.home / 'Alias').symlink_to(secret)
        for folder in ('~', '~/.ssh', '~/Alias', '/tmp'):
            prefs.write_bytes(plistlib.dumps(dict(location=folder)))
            self.assertIsNone(permissions.screenshot_dir())
        prefs.write_bytes(plistlib.dumps(dict(location='~/Desktop/sample project')))
        self.assertEqual(permissions.screenshot_dir(), str(self.project))
        self.assertEqual(channel._safe_project_dir(str(self.project)), str(self.project))

    def test_dynamic_listener_inventory(self):
        services = dict(zip(permissions.LISTENERS, range(40001, 40006)))
        services['external-controller'] = '127.0.0.1:40007'
        cfg = dict(channel.DEFAULTS, _service_ports=permissions.listener_ports(services),
                   controller_endpoint='http://127.0.0.1:40006')
        rules = permissions.local_rules(cfg, 'strict')
        for port in (*range(40001, 40008), 1089, 10809, 7899, 20172):
            self.assertIn(f'localhost:{port}"', rules)
        self.assertNotIn('localhost:10808"', rules)
        self.assertNotIn('localhost:*', permissions.local_rules(cfg, 'paranoid'))
        self.assertNotIn('localhost:*', permissions.local_rules(channel.DEFAULTS, 'strict'))

    @unittest.skipUnless(sys.platform == 'darwin', 'requires Seatbelt')
    def test_guard_network_and_file_access_with_synthetic_files(self):
        paths = ['Desktop/s.png', 'Pictures/s.png', 'Shots/s.png', '.ssh/config',
                 'Library/Application Support/Firefox/test', 'Library/Keychains/test',
                 'Library/Messages/chat.db', '.claude/settings.json', '.local/share/claude-channel/status.json']
        for name in paths:
            file = self.home / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text('fixture')
        prefs = self.home / 'Library/Preferences/com.apple.screencapture.plist'
        prefs.parent.mkdir(parents=True)
        prefs.write_bytes(plistlib.dumps(dict(location='~/Shots')))
        probe = """import json, os, socket, sys
def access(name, flags):
    try:
        os.close(os.open(os.path.expanduser('~/' + name), flags))
        return True
    except PermissionError:
        return False
def connect(port):
    with socket.socket() as sock:
        return sock.connect_ex(('127.0.0.1', int(port)))
paths = json.loads(sys.argv[1])
print(json.dumps([[access(p, os.O_RDONLY) for p in paths[:7]],
                  [access(p, os.O_WRONLY) for p in paths[7:]],
                  [connect(p) for p in sys.argv[2:]]]))
"""
        with ExitStack() as stack:
            ports = []
            for _ in range(3):
                sock = stack.enter_context(socket.socket())
                sock.bind(('127.0.0.1', 0))
                sock.listen()
                ports.append(sock.getsockname()[1])
            cfg = dict(channel.DEFAULTS, listen_port=ports[0], upstream_port=ports[1], _service_ports=[ports[1]])
            for level in permissions.PROFILES:
                with self.subTest(profile=level):
                    cfg['sandbox_profile'] = level
                    source = Path(channel.PROFILE_DIR) / f'claude_{level}.sb'
                    policy = self.state / permissions.PROFILE_NAME
                    policy.write_text(permissions.guard_profile_text(source))
                    permissions.install_for_guard(cfg)
                    prefix = permissions.sandbox_args(policy, self.project, proxy_port=ports[0], executable=sys.executable)
                    result = subprocess.run([*prefix, '--', sys.executable, '-IBS', '-c', probe,
                                             json.dumps(paths), *map(str, ports)], text=True,
                                            cwd=self.project, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    reads, writes, network = json.loads(result.stdout)
                    self.assertEqual(reads, [True] * 3 + [False] * 4)
                    self.assertEqual(writes, [False, False])
                    self.assertEqual(network[0], 0)
                    self.assertIn(network[1], (errno.EPERM, errno.EACCES))
                    self.assertEqual(network[2] == 0, level != 'paranoid')

    @unittest.skipUnless(sys.platform == 'darwin', 'requires Seatbelt')
    def test_all_five_sandbox_profiles_block_localtime_and_allow_tz_zoneinfo(self):
        repo_root = Path(__file__).resolve().parents[1]
        profiles = [
            repo_root / 'engine/profiles/claude_daily.sb',
            repo_root / 'engine/profiles/claude_strict.sb',
            repo_root / 'engine/profiles/claude_paranoid.sb',
            repo_root / 'daemon/profiles/claude_desktop.sb',
            repo_root / 'daemon/profiles/claude_updater.sb',
        ]
        probe = """import json, os, time
def blocked(fn):
    try:
        fn()
        return False
    except PermissionError:
        return True
os.environ['TZ'] = 'America/Los_Angeles'
time.tzset()
with open('/usr/share/zoneinfo/America/Los_Angeles', 'rb') as f:
    magic = f.read(4) == b'TZif'
print(json.dumps({
    'etc_open': blocked(lambda: open('/etc/localtime', 'rb').close()),
    'private_open': blocked(lambda: open('/private/etc/localtime', 'rb').close()),
    'etc_readlink': blocked(lambda: os.readlink('/etc/localtime')),
    'zoneinfo_magic': magic,
    'tzname': list(time.tzname),
}))
"""
        for profile in profiles:
            with self.subTest(profile=profile.name):
                rendered = self.state / f'test_{profile.name}'
                if profile.name in ('claude_paranoid.sb', 'claude_desktop.sb'):
                    rendered.write_text(permissions.guard_profile_text(profile))
                else:
                    rendered.write_text(profile.read_text(encoding='utf-8'))
                if profile.name == 'claude_updater.sb':
                    py_real = Path(sys.executable).resolve()
                    cmd = ['/usr/bin/sandbox-exec', '-f', str(rendered), '-D', f'HOME_DIR={self.home}',
                           '--', str(py_real), '-IBS', '-c', probe]
                else:
                    cmd = permissions.sandbox_args(rendered, self.project, proxy_port=41080, executable=sys.executable)
                    cmd.extend(['--', sys.executable, '-IBS', '-c', probe])
                res = subprocess.run(cmd, cwd=self.project, capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, res.stderr)
                data = json.loads(res.stdout)
                self.assertTrue(data['etc_open'], profile.name)
                self.assertTrue(data['private_open'], profile.name)
                self.assertTrue(data['etc_readlink'], profile.name)
                self.assertTrue(data['zoneinfo_magic'], profile.name)
                self.assertEqual(data['tzname'], ['PST', 'PDT'], profile.name)

    def test_settings_env_tz_lang_sync_and_clean_restore(self):
        repo_root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location('guard_v350_test', repo_root / 'daemon/claude_ip_guard.py')
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)

        settings_path = self.home / '.claude/settings.json'
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        # Case 1: Journaled restore preserves user keys and restores original TZ while deleting added LANG/LC_ALL.
        settings_path.write_text(json.dumps({'env': {'CUSTOM_USER_VAR': 'keep', 'TZ': 'Asia/Tokyo'}}))
        cfg = dict(channel.DEFAULTS, listen_port=45123, tz='America/Los_Angeles', tz_mode='manual')
        with patch.multiple(guard, HOME=self.home, GUARD_DIR=self.state, WRAPPER=self.state / 'w.sh'), \
                patch.multiple(guard.core, HOME=str(self.home), GUARD_DIR=str(self.state),
                               STATE_DIR=str(self.state), _CLI_WRAPPER_LOCATIONS=()):
            guard.enforce_wrappers(cfg)
            applied = json.loads(settings_path.read_text())['env']
            self.assertEqual(applied['TZ'], 'America/Los_Angeles')
            self.assertEqual(applied['LANG'], 'en_US.UTF-8')
            self.assertEqual(applied['LC_ALL'], 'en_US.UTF-8')
            self.assertEqual(applied['CUSTOM_USER_VAR'], 'keep')

            # Second update (e.g. timezone changed) must keep original Asia/Tokyo in journal.
            guard.enforce_wrappers(dict(cfg, tz='America/Chicago'))
            self.assertEqual(json.loads(settings_path.read_text())['env']['TZ'], 'America/Chicago')

            removed = guard.core._restore_settings_env(dict(cfg, tz='America/Chicago'))
            self.assertGreaterEqual(removed, 11)
            restored = json.loads(settings_path.read_text())['env']
            self.assertEqual(restored, {'CUSTOM_USER_VAR': 'keep', 'TZ': 'Asia/Tokyo'})

        # Case 2: Legacy fallback (without originals/settings.json) cleans managed TZ/LANG/LC_ALL without touching custom keys.
        journal = self.state / 'originals/settings.json'
        journal.unlink(missing_ok=True)
        settings_path.write_text(json.dumps({
            'env': {
                'HTTP_PROXY': 'http://127.0.0.1:45123',
                'HTTPS_PROXY': 'http://127.0.0.1:45123',
                'ALL_PROXY': 'socks5h://127.0.0.1:45123',
                'NO_PROXY': 'localhost,127.0.0.1,::1',
                'TZ': 'America/Los_Angeles',
                'LANG': 'en_US.UTF-8',
                'LC_ALL': 'en_US.UTF-8',
                'USER_FLAG': 'ok',
            }
        }))
        removed_legacy = channel._restore_settings_env(cfg)
        self.assertGreaterEqual(removed_legacy, 7)
        self.assertEqual(json.loads(settings_path.read_text())['env'], {'USER_FLAG': 'ok'})

    def test_colo_auto_and_manual_timezone_modes(self):
        for colo, expected_tz in (
            ('LAX', 'America/Los_Angeles'), ('SJC', 'America/Los_Angeles'), ('SEA', 'America/Los_Angeles'),
            ('DEN', 'America/Denver'), ('SLC', 'America/Denver'), ('PHX', 'America/Phoenix'),
            ('DFW', 'America/Chicago'), ('ORD', 'America/Chicago'),
            ('EWR', 'America/New_York'), ('IAD', 'America/New_York'), ('MIA', 'America/New_York'),
        ):
            self.assertEqual(channel.colo_to_tz(colo), expected_tz)
        for tz in channel.COLO_TZ_MAP.values():
            self.assertTrue(channel.is_valid_tz(tz), tz)

        cfg = dict(channel.DEFAULTS, bound_node='US-Node', tz='America/New_York', tz_mode='auto')
        st_lax = {'ok': True, 'group': 'Claude', 'node': 'US-Node', 'colo': 'LAX'}
        info_auto = channel.resolve_tz(cfg, state=st_lax)
        self.assertEqual(info_auto['tz'], 'America/Los_Angeles')
        self.assertEqual(info_auto['tz_mode'], 'auto')
        self.assertFalse(info_auto['tz_mismatch'])
        self.assertEqual(info_auto['tz_source'], 'colo')

        # Unknown colo falls back to saved tz without mismatch.
        info_unknown = channel.resolve_tz(cfg, state={'ok': True, 'group': 'Claude', 'node': 'US-Node', 'colo': 'ZZZ'})
        self.assertEqual(info_unknown['tz'], 'America/New_York')
        self.assertFalse(info_unknown['tz_mismatch'])

        # Manual mode with mismatch flags warning in resolve_tz and local_access_check.
        cfg_manual = dict(cfg, tz_mode='manual', tz='America/New_York')
        info_manual = channel.resolve_tz(cfg_manual, state=st_lax)
        self.assertEqual(info_manual['tz'], 'America/New_York')
        self.assertTrue(info_manual['tz_mismatch'])
        self.assertEqual(info_manual['colo_tz'], 'America/Los_Angeles')
        check = channel.local_access_check(cfg_manual, state=st_lax)
        self.assertEqual(check['state'], 'warn')
        self.assertIn('LAX', check['detail'])
        self.assertIn('America/Los_Angeles', check['detail'])

        # CLI timezone auto / manual switching.
        self.config.write_text(json.dumps({'bound_node': 'US-Node', 'tz': 'America/New_York'}))
        with patch.object(sys, 'argv', ['channel.py', 'timezone', 'America/Chicago']):
            self.assertEqual(channel.main(), 0)
        stored = json.loads(self.config.read_text())
        self.assertEqual(stored['tz'], 'America/Chicago')
        self.assertEqual(stored['tz_mode'], 'manual')

        with patch.object(sys, 'argv', ['channel.py', 'timezone', 'auto']):
            self.assertEqual(channel.main(), 0)
        stored = json.loads(self.config.read_text())
        self.assertEqual(stored['tz_mode'], 'auto')
        self.assertEqual(stored['tz'], 'America/Chicago')

        # Browser restart detection uses effective_tz (including auto colo resolution).
        with patch.object(channel, 'STATE_PATH', str(self.state / 'state.json')), \
                patch.object(client_evidence.runtime_evidence, 'process_start', return_value='1.01'), \
                patch.object(channel.mihomo, '_process_path', return_value=client_evidence._CHROME), \
                patch.object(client_evidence, '_has_switches', return_value=True):
            channel.save_state(st_lax)
            client_evidence.record_browser(channel, 600, 'America/New_York', cfg['listen_port'])
            self.assertTrue(client_evidence.browser_restart_required(channel, cfg))
            client_evidence.record_browser(channel, 600, 'America/Los_Angeles', cfg['listen_port'])
            self.assertFalse(client_evidence.browser_restart_required(channel, cfg))

    def test_random_high_port_init_and_port_cli_command(self):
        # 1. Fresh setup save allocates a free random port in 30000-59999; existing config keeps its port.
        discovery = {'port': 7890, 'groups': [{'name': 'Claude', 'nodes': [{'name': 'US-1'}]}]}
        check = {'checks': [], 'ip': '192.0.2.10', 'ok': True, 'reasons': []}
        payload = {'transport': 'party', 'endpoint': '', 'group': 'Claude', 'node': 'US-1'}
        with patch('channel.sys.stdin', io.StringIO(json.dumps(payload))), \
                patch.object(channel, 'discover_setup', return_value=discovery), \
                patch.object(channel, 'verify', return_value=check), \
                patch.object(channel, 'cmd_autostart', return_value=0), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(channel.cmd_setup(channel.load_cfg(), 'save'), 0)
        fresh = json.loads(self.config.read_text())
        self.assertTrue(channel.RANDOM_PORT_MIN <= fresh['listen_port'] <= channel.RANDOM_PORT_MAX)
        self.assertNotIn(fresh['listen_port'], permissions.BLOCKED_PORTS)

        # Existing config with legacy 10808 preserves 10808 on setup save.
        self.config.write_text(json.dumps({'listen_port': 10808, 'bound_node': 'US-1'}))
        with patch('channel.sys.stdin', io.StringIO(json.dumps(payload))), \
                patch.object(channel, 'discover_setup', return_value=discovery), \
                patch.object(channel, 'verify', return_value=check), \
                patch.object(channel, 'cmd_autostart', return_value=0), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(channel.cmd_setup(channel.load_cfg(), 'save'), 0)
        self.assertEqual(json.loads(self.config.read_text())['listen_port'], 10808)

        # 2. port --set rejects blocked/upstream/controller/live/busy/out-of-range ports.
        cfg = dict(channel.DEFAULTS, listen_port=10808, upstream_port=7890,
                   controller_transport='http', controller_endpoint='http://127.0.0.1:19097')
        self.config.write_text(json.dumps(cfg))
        with socket.socket() as busy_sock:
            busy_sock.bind(('127.0.0.1', 0))
            busy_sock.listen()
            busy_port = busy_sock.getsockname()[1]
            for bad_port in (80, 10808, 7890, 9090, 9097, 19097, 45678, busy_port):
                with patch.object(channel, 'active_listeners', return_value=[45678]), \
                        redirect_stdout(io.StringIO()) as out:
                    rc = channel.cmd_port(channel.load_cfg(), set_port=bad_port, as_json=True)
                self.assertEqual(rc, 1, f'should reject {bad_port}')
                self.assertFalse(json.loads(out.getvalue())['ok'])

        # 3. port --randomize rotates port, restarts running bridge, syncs guard channel_config & settings, flags Chrome.
        (self.state / 'channel_config.json').write_text(json.dumps({'listen_port': 10808, 'target_timezone': 'America/New_York'}))
        settings_path = self.home / '.claude/settings.json'
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(json.dumps({'env': {'HTTP_PROXY': 'http://127.0.0.1:10808', 'KEEP': '1'}}))
        (self.state / 'originals').mkdir(parents=True, exist_ok=True)
        (self.state / 'originals/settings.json').write_text(json.dumps({
            str(settings_path): {'HTTP_PROXY': {'applied': 'http://127.0.0.1:10808'}}
        }))
        with patch.object(client_evidence.runtime_evidence, 'process_start', return_value='9.09'), \
                patch.object(channel.mihomo, '_process_path', return_value=client_evidence._CHROME), \
                patch.object(client_evidence, '_has_switches', return_value=True):
            client_evidence.record_browser(channel, 700, 'America/New_York', 10808)
            with patch.object(channel, '_bridge_running', return_value=(True, True, False, 999)), \
                    patch.object(channel, 'cmd_down', return_value=0) as down_mock, \
                    patch.object(channel, 'cmd_up', return_value=0) as up_mock, \
                    redirect_stdout(io.StringIO()) as out:
                rc = channel.cmd_port(channel.load_cfg(), randomize=True, as_json=True)
            self.assertEqual(rc, 0, out.getvalue())
            res = json.loads(out.getvalue())
            new_port = res['listen_port']
            self.assertTrue(channel.RANDOM_PORT_MIN <= new_port <= channel.RANDOM_PORT_MAX)
            self.assertNotEqual(new_port, 10808)
            self.assertTrue(res['restarted'])
            self.assertTrue(res['browser_restart_required'])
            down_mock.assert_called_once()
            up_mock.assert_called_once()
            self.assertEqual(json.loads((self.state / 'channel_config.json').read_text())['listen_port'], new_port)
            env_after = json.loads(settings_path.read_text())['env']
            self.assertEqual(env_after['HTTPS_PROXY'], f'http://127.0.0.1:{new_port}')
            self.assertEqual(env_after['LANG'], 'en_US.UTF-8')
            self.assertEqual(env_after['KEEP'], '1')
