import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import project_permissions as permissions

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / 'daemon/claude_ip_guard.py'
WRAPPER = ROOT / 'daemon/claude_cli_sandbox.sh'
spec = importlib.util.spec_from_file_location('guard_under_test', GUARD)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class GuardTest(unittest.TestCase):
    def test_once_dry_run_preserves_existing_state_even_when_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            state = home / 'state'
            state.mkdir()
            status = state / 'status.json'
            lock = state / 'lock.flag'
            status.write_text('{"unlocked":true}')
            lock.write_text('existing lock')
            cfg_path = home / 'config.json'
            cfg_path.write_text('{}')
            env = dict(os.environ, HOME=tmp, CLAUDE_CHANNEL_STATE=str(state), CLAUDE_CHANNEL_CONFIG=str(cfg_path),
                       CLAUDE_GUARD_DRYRUN='1')
            result = subprocess.run([sys.executable, '-I', '-B', '-S', str(GUARD), '--once'], cwd=tmp, env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('state = LOCKED', result.stdout)
            self.assertEqual({p.name for p in home.iterdir()}, {'state', 'config.json'})
            self.assertEqual({p.name for p in state.iterdir()}, {'status.json', 'lock.flag'})
            self.assertEqual(status.read_text(), '{"unlocked":true}')
            self.assertEqual(lock.read_text(), 'existing lock')

    def test_failed_checks_publish_lock_before_session_enforcement(self):
        cfg = dict(guard.core.DEFAULTS, bound_node='fixture', listen_port=14321)
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            lock, status = state_dir / 'lock.flag', state_dir / 'status.json'
            for failure in ('bridge', 'mode', 'node', 'egress', 'exception'):
                with self.subTest(failure=failure):
                    tracker = guard.PolicyState()
                    tracker.config = cfg
                    tracker.last_enforce = time.monotonic()
                    status.write_text('{"unlocked":true}')
                    lock.unlink(missing_ok=True)
                    observed = []
                    def inspect_lock():
                        observed.append((lock.exists(), json.loads(status.read_text())['unlocked']))
                        return []
                    mode_error = ValueError('rule mode required') if failure == 'mode' else None
                    with patch.multiple(guard, DRY_RUN=False, LOCK_FLAG=lock, STATUS_PATH=status), \
                            patch.object(guard, 'read_cfg', return_value=cfg), patch.object(guard, 'log'), \
                            patch.object(guard, 'user_sessions', side_effect=inspect_lock) as sessions, \
                            patch.object(guard.core, '_bridge_running', return_value=(True, failure != 'bridge', False, 2)) as port, \
                            patch.object(guard.core, 'selected_node', side_effect=mode_error,
                                         return_value='other' if failure == 'node' else 'fixture'), \
                            patch.object(guard.core, 'verify', return_value={'ok': False},
                                         side_effect=RuntimeError('unavailable') if failure == 'exception' else None):
                        self.assertFalse(guard.enforce_policy(tracker)[0])
                        self.assertIsNone(tracker.last_verify)
                        port.assert_called_once_with(cfg)
                        self.assertEqual(observed, [(True, False)])
                        sessions.assert_called_once()

    def test_enforcement_refreshes_installed_resources_and_records_real_takeover(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            state_dir = home / '.local/share/claude-channel'
            state_dir.mkdir(parents=True)
            wrapper = state_dir / WRAPPER.name
            shutil.copy2(WRAPPER, wrapper)
            wrapper.chmod(0o700)
            profile = state_dir / 'claude_code_ide.sb'
            profile.write_text('obsolete rules')
            (home / '.vscode/extensions/anthropic.claude-code-fixture').mkdir(parents=True)
            binary = home / 'bin' / 'claude'
            binary.parent.mkdir()
            binary.write_text('#!/bin/sh\nexit 0\n')
            binary.chmod(0o700)
            cfg = dict(guard.core.DEFAULTS, listen_port=14421)
            with patch.multiple(guard, HOME=home, GUARD_DIR=state_dir, IDE_PROFILE=profile, WRAPPER=wrapper,
                                DESKTOP_PROFILE=state_dir / 'claude_desktop.sb'), \
                    patch.dict(os.environ, {'CLAUDE_CHANNEL_CONFIG': str(home / 'config.json')}), \
                    patch.multiple(guard.core, GUARD_DIR=str(state_dir), _CLI_WRAPPER_LOCATIONS=(str(binary),)), \
                    patch.multiple(permissions, GUARD_DIR=state_dir, HOME=home):
                guard.refresh_profiles(cfg)
                self.assertTrue(permissions.has_managed_policy(profile))
                self.assertIn('(deny network-outbound)', profile.read_text())
                self.assertEqual(permissions.installed_level(profile), 'strict')
                guard.refresh_profiles(dict(cfg, sandbox_profile='paranoid'))
                self.assertEqual(permissions.installed_level(profile), 'paranoid')
                self.assertIn(str(Path(sys.executable).resolve()), profile.read_text())
                guard.refresh_profiles(cfg)
                self.assertIn(str(Path(sys.executable).resolve()), (state_dir / 'claude_desktop.sb').read_text())
                guard.enforce_wrappers(cfg)
                self.assertTrue(binary.is_symlink())
                self.assertEqual(binary.resolve(), wrapper)
                self.assertIn((state_dir / 'originals/claude').read_text().strip(), guard._known_cli_paths())
                cfgfile = home / '.claude/settings.json'
                cfg_env = json.loads(cfgfile.read_text())['env']
                self.assertEqual(cfg_env['https_proxy'], 'http://127.0.0.1:14421')
                self.assertEqual(cfg_env['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'], '1')
                self.assertEqual(cfg_env['DISABLE_TELEMETRY'], '1')
                self.assertEqual(cfg_env['DISABLE_ERROR_REPORTING'], '1')
                self.assertEqual(cfg_env['DISABLE_AUTOUPDATER'], '1')
                self.assertEqual(cfg_env['DO_NOT_TRACK'], '1')
                ide = home / 'Library/Application Support/Code/User/settings.json'
                self.assertEqual(json.loads(ide.read_text())['claudeCode.claudeProcessWrapper'], str(wrapper))

    def test_dry_run_rechecks_config_changes_and_periodic_egress(self):
        cfg = dict(guard.core.DEFAULTS, bound_node='fixture', listen_port=14321)
        good = {'ok': True, 'node': 'fixture', 'ip': '192.0.2.1'}
        tracker = guard.PolicyState()
        with patch.object(guard, 'DRY_RUN', True), patch.object(guard, 'read_cfg', return_value=cfg), \
                patch.object(guard.core, '_bridge_running', return_value=(True, True, False, 2)), \
                patch.object(guard.core, 'selected_node', return_value='fixture') as selection, \
                patch.object(guard.core, 'verify', return_value=good) as verify, \
                patch.object(guard, 'user_sessions', side_effect=AssertionError('host process inspection')):
            self.assertTrue(guard.enforce_policy(tracker)[0])
            self.assertTrue(guard.enforce_policy(tracker)[0])
            verify.assert_called_once_with(cfg, secret='', persist=False)
            tracker.last_verify -= cfg['verify_interval']
            self.assertTrue(guard.enforce_policy(tracker)[0])
            with patch.object(guard, 'read_cfg', return_value=dict(cfg, bound_ip='192.0.2.1')):
                self.assertTrue(guard.enforce_policy(tracker)[0])
            self.assertEqual(verify.call_count, 3)
            self.assertEqual(selection.call_count, 4)

    def test_ide_session_with_verified_kernel_policy_survives_exec(self):
        row = (1234, '/fictional/native-binary/claude', 'ide')
        state = guard.PolicyState()
        with patch.object(guard, 'user_sessions', return_value=[row]), \
                patch.object(guard, '_confined', return_value=True), patch.object(guard, 'stop_sessions') as stop:
            guard.enforce_sessions({}, state)
            stop.assert_called_once_with([])
        self.assertEqual(guard._process_role('/bin/sh', row[1], set()), '')


@unittest.skipUnless(sys.platform == 'darwin', 'requires macOS Seatbelt')
class LaunchBoundaryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='cc-launch-')
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / 'home'
        self.project = self.home / 'project'
        self.project.mkdir(parents=True)
        self.guard = self.home / '.local/share/claude-channel'
        self.guard.mkdir(parents=True)
        change = patch.multiple(permissions, HOME=self.home, GUARD_DIR=self.guard)
        change.start()
        self.addCleanup(change.stop)

    def listener(self):
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(('127.0.0.1', 0))
        sock.listen(64)
        return sock.getsockname()[1]

    def test_paranoid_kernel_policy_for_system_services_and_synthetic_files(self):
        profile = ROOT / 'engine/profiles/claude_paranoid.sb'
        args = permissions.sandbox_args(profile, self.project, executable=sys.executable)
        probe = '''import ctypes, json, os, sys
check = ctypes.CDLL('/usr/lib/libSystem.B.dylib').sandbox_check
check.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
requests = json.loads(sys.argv[1])
print(json.dumps([check(os.getpid(), op.encode(), kind, ctypes.c_char_p(os.fsencode(value)))
                  for op, kind, value in requests]))'''
        # Query the policy without opening a socket, keychain, service or package file.
        denied = [('mach-lookup', 2, name) for name in ('com.apple.coreservices.launchservicesd',
                  'com.apple.lsd.modifydb')]
        denied.extend([('file-write-data', 1, '/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/fixture'),
                       ('network-outbound', 1, '/private/tmp/cc-policy-fixture.sock'),
                       ('file-write-data', 1, str(self.home / '.claude/settings.json'))])
        allowed = [('mach-lookup', 2, 'com.apple.SecurityServer')]
        requests = denied + allowed
        result = subprocess.run([*args, '--', sys.executable, '-I', '-B', '-S', '-c', probe, json.dumps(requests)],
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [1] * len(denied) + [0] * len(allowed))

    def test_profiles_compile_and_limit_tcp_to_the_configured_bridge(self):
        port = self.listener()
        other = self.listener()
        probe = ('import errno,json,socket,sys\n'
                 'def connect(p):\n'
                 ' try:\n'
                 '  with socket.socket() as s:\n'
                 '   s.settimeout(1); return s.connect_ex(("127.0.0.1", int(p)))\n'
                 ' except OSError as error: return error.errno\n'
                 'print(json.dumps([connect(p) for p in sys.argv[1:]]))')
        for profile in (*sorted((ROOT / 'engine/profiles').glob('*.sb')), *sorted((ROOT / 'daemon/profiles').glob('*.sb'))):
            with self.subTest(profile=profile.name):
                args = permissions.sandbox_args(profile, self.project, proxy_port=port, executable=sys.executable)
                result = subprocess.run([*args, '--', sys.executable, '-I', '-B', '-S', '-c', probe, str(port), str(other)],
                                        cwd=self.project, capture_output=True, text=True, timeout=8)
                self.assertEqual(result.returncode, 0, result.stderr)
                granted, denied = json.loads(result.stdout)
                if profile.name == 'claude_updater.sb':
                    self.assertIn(granted, (1, 13))
                else:
                    self.assertEqual(granted, 0)
                self.assertIn(denied, (1, 13))

    def test_wrapper_runs_through_guarded_entrypoint(self):
        profile = self.guard / permissions.PROFILE_NAME
        profile.write_text(permissions.guard_profile_text(ROOT / 'engine/profiles/claude_paranoid.sb'))
        executable = self.guard / WRAPPER.name
        shutil.copyfile(WRAPPER, executable)
        target = self.project / 'claude'
        target.write_text('#!/bin/sh\nprintf "%s\\n" "$PWD" "${CLAUDE_CODE_SSE_PORT:-none}" "$https_proxy"\n')
        target.chmod(0o700)
        port, upstream, controller = self.listener(), self.listener(), self.listener()
        cfg = dict(guard.core.DEFAULTS, listen_port=port, upstream_port=upstream,
                   controller_endpoint=f'http://127.0.0.1:{controller}')
        with patch.object(guard, 'CHANNEL_CFG_PATH', self.guard / 'channel_config.json'):
            guard.sync_wrapper_config(cfg)
        status = self.guard / 'status.json'
        def run(value, cwd=None):
            return subprocess.run(['/bin/sh', str(executable), str(target), '--version'], cwd=cwd or self.project,
                                  env=dict(os.environ, HOME=str(self.home), CLAUDE_XNU_SANDBOXED='1',
                                           CLAUDE_CODE_SSE_PORT=value), text=True, capture_output=True, timeout=10)
        for flag, when in ((True, 1), ('true', int(time.time())), (False, int(time.time()))):
            status.write_text(json.dumps({'unlocked': flag, 'updated_at': when}))
            self.assertNotEqual(run('14444').returncode, 0)
        for candidate in ('*', '009999', '65536', '10808', '9097', str(port), str(upstream), str(controller)):
            with self.subTest(candidate=candidate):
                status.write_text(json.dumps({'unlocked': True, 'updated_at': int(time.time())}))
                result = run(candidate, self.home.parent)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), [str(self.home / 'ClaudeWorkspace'), 'none',
                                                               f'http://127.0.0.1:{port}'])
        allowed = next(n for n in range(15000, 15010) if n not in (port, upstream, controller))
        result = run(str(allowed))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[1], str(allowed))
        (self.guard / 'lock.flag').write_text('fixture lock')
        self.assertNotEqual(run(str(allowed)).returncode, 0)

    def test_wrapper_supports_orca_config_hook_port_and_git_worktree(self):
        git = permissions._git_executable()
        if not git:
            self.skipTest('requires git executable')
        profile = self.guard / permissions.PROFILE_NAME
        profile.write_text(permissions.guard_profile_text(ROOT / 'engine/profiles/claude_paranoid.sb'))
        executable = self.guard / WRAPPER.name
        shutil.copyfile(WRAPPER, executable)
        executable.chmod(0o700)

        orca_cfg = self.home / 'Library/Application Support/orca/claude-profiles/profile-1/home'
        orca_cfg.mkdir(parents=True)
        (orca_cfg / 'settings.json').write_text('{"model":"claude"}')

        main_repo = self.home / 'orca/projects/cladue cage'
        main_repo.mkdir(parents=True)
        worktree_root = self.home / 'orca/workspaces/cladue cage'
        worktree_root.mkdir(parents=True)
        worktree = worktree_root / 'scup'
        git_env = dict(os.environ, HOME=str(self.home), GIT_AUTHOR_NAME='Test', GIT_AUTHOR_EMAIL='test@example.com',
                       GIT_COMMITTER_NAME='Test', GIT_COMMITTER_EMAIL='test@example.com')
        subprocess.run([git, 'init', str(main_repo)], env=git_env, check=True, capture_output=True)
        (main_repo / 'README.md').write_text('hello\n')
        subprocess.run([git, '-C', str(main_repo), 'add', 'README.md'], env=git_env, check=True, capture_output=True)
        subprocess.run([git, '-C', str(main_repo), 'commit', '-m', 'init'], env=git_env, check=True, capture_output=True)
        subprocess.run([git, '-C', str(main_repo), 'worktree', 'add', '-b', 'wt-branch', str(worktree)],
                       env=git_env, check=True, capture_output=True)

        port, upstream, controller, hook_port = self.listener(), self.listener(), self.listener(), self.listener()
        cfg = dict(guard.core.DEFAULTS, listen_port=port, upstream_port=upstream,
                   controller_endpoint=f'http://127.0.0.1:{controller}')
        with patch.object(guard, 'CHANNEL_CFG_PATH', self.guard / 'channel_config.json'):
            guard.sync_wrapper_config(cfg)
        (self.guard / 'status.json').write_text(json.dumps({'unlocked': True, 'updated_at': int(time.time())}))

        target = worktree / 'claude'
        target.write_text(f'''#!{sys.executable} -IBS
import json, os, socket, subprocess
cfg_dir = os.environ.get("CLAUDE_CONFIG_DIR", "")
settings = open(os.path.join(cfg_dir, "settings.json")).read().strip()
open(os.path.join(cfg_dir, ".credentials.json"), "w").write("ok")
with socket.create_connection(("127.0.0.1", {hook_port}), timeout=2):
    hook_ok = True
open("note.txt", "w").write("worktree edit\\n")
subprocess.run([{git!r}, "add", "note.txt"], check=True)
subprocess.run([{git!r}, "-c", "user.name=T", "-c", "user.email=t@e.co", "commit", "-m", "wt commit"],
               check=True, stdout=subprocess.DEVNULL)
rev = subprocess.check_output([{git!r}, "rev-parse", "--short", "HEAD"], text=True).strip()
print(json.dumps({{"settings": settings, "hook": hook_ok, "rev": bool(rev)}}))
''')
        target.chmod(0o700)

        env = dict(os.environ, HOME=str(self.home), CLAUDE_CONFIG_DIR=str(orca_cfg),
                   ORCA_AGENT_HOOK_PORT=str(hook_port))
        env.pop('CLAUDE_XNU_SANDBOXED', None)
        env.pop('CLAUDE_CODE_SSE_PORT', None)
        res = subprocess.run(['/bin/sh', str(executable), str(target)], cwd=worktree, env=env,
                             text=True, capture_output=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), {'settings': '{"model":"claude"}', 'hook': True, 'rev': True})
