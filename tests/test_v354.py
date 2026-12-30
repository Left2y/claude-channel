"""v3.54 regression tests covering C-1, H-1..H-7, M-1..M-10, Medium-1..3, Low-1..6 & L-1."""
import asyncio
import errno
import io
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'engine'))
sys.path.insert(0, str(ROOT / 'daemon'))

import channel
import claude_ip_guard as guard
import diag_report
import doctor
import mihomo
import policy_evidence
import project_permissions


def _build_asar(files_tree):
    header_json = json.dumps({'files': files_tree}, separators=(',', ':')).encode('utf-8')
    pad = (4 - (len(header_json) % 4)) % 4
    padded = header_json + (b'\x00' * pad)
    header_obj_size = 4 + len(padded)
    header_size = 4 + header_obj_size
    return struct.pack('<IIII', 4, header_size, header_obj_size, len(header_json)) + padded


class _FakeReader:
    def __init__(self, chunks):
        self._buf = bytearray(b''.join(chunks))

    async def read(self, n=-1):
        if not self._buf:
            return b''
        if n is None or n < 0:
            data = bytes(self._buf)
            self._buf.clear()
            return data
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    async def readexactly(self, n):
        if len(self._buf) < n:
            partial = bytes(self._buf)
            self._buf.clear()
            raise asyncio.IncompleteReadError(partial, n)
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data


class _FakeWriter:
    def __init__(self, peer=('127.0.0.1', 54321), local=('127.0.0.1', 45123)):
        self.written = bytearray()
        self.closed = False
        self.eof_written = False
        self._peer = peer
        self._local = local

    def get_extra_info(self, key, default=None):
        if key == 'peername':
            return self._peer
        if key == 'sockname':
            return self._local
        return default

    def write(self, data):
        self.written.extend(data)

    async def drain(self):
        pass

    def write_eof(self):
        self.eof_written = True

    def close(self):
        self.closed = True


class V354Tests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='cc-v354-'))).resolve()
        self.home = self.root / 'home'
        self.home.mkdir(parents=True)
        self.cfg_dir = self.home / '.config/alma/claude-channel'
        self.cfg_dir.mkdir(parents=True)
        self.cfg_path = self.cfg_dir / 'config.json'
        self.state_dir = self.home / '.local/share/claude-channel'
        self.state_dir.mkdir(parents=True)
        self.state_path = self.state_dir / 'state.json'
        self.lock_flag = self.state_dir / 'lock.flag'
        self.guard_plist = self.home / 'Library/LaunchAgents' / f'{channel.GUARD_LABEL}.plist'
        stack.enter_context(patch.dict(os.environ, {
            'HOME': str(self.home),
            'CLAUDE_GUARD_DRYRUN': '0',
            'CLAUDE_CHANNEL_CONFIG': str(self.cfg_path),
            'CLAUDE_CHANNEL_STATE': str(self.state_dir),
        }))
        stack.enter_context(patch.multiple(
            channel,
            HOME=str(self.home),
            CFG_DIR=str(self.cfg_dir),
            CFG_PATH=str(self.cfg_path),
            STATE_DIR=str(self.state_dir),
            GUARD_DIR=str(self.state_dir),
            STATE_PATH=str(self.state_path),
            LOCK_FLAG=str(self.lock_flag),
            CHECK_CACHE_PATH=str(self.state_dir / 'checks_cache.json'),
            GUARD_PLIST=str(self.guard_plist),
        ))
        stack.enter_context(patch.multiple(
            project_permissions,
            HOME=self.home,
            CONFIG_DIR=self.cfg_dir,
            GUARD_DIR=self.state_dir,
        ))
        stack.enter_context(patch.multiple(
            guard,
            HOME=self.home,
            GUARD_DIR=self.state_dir,
            LOCK_FLAG=self.lock_flag,
            STATUS_PATH=self.state_dir / 'status.json',
            CHANNEL_CFG_PATH=self.state_dir / 'channel_config.json',
            IDE_PROFILE=self.state_dir / 'claude_code_ide.sb',
            DESKTOP_PROFILE=self.state_dir / 'claude_desktop.sb',
            DRY_RUN=False,
        ))
        old_state = dict(channel.STATE)
        channel.STATE.update({'ok': False, 'reason': '未核验', 'tunnels': set(), 'cfg': None})
        channel._reset_bridge_sync_state(None)
        self.addCleanup(lambda: (channel.STATE.clear(), channel.STATE.update(old_state)))

    # ---- [C-1] ----
    @unittest.skipUnless(sys.platform == 'darwin', 'requires Seatbelt')
    def test_c1_claude_json_regex_anchored_to_home_root(self):
        (self.home / 'ClaudeWorkspace').mkdir(exist_ok=True)
        (self.home / 'Desktop').mkdir(exist_ok=True)
        (self.home / 'Library/LaunchAgents').mkdir(parents=True, exist_ok=True)
        (self.home / 'SubDir').mkdir(parents=True, exist_ok=True)

        probe = r"""
import errno, json, os, sys
h = os.environ["HOME"]
allowed = [
    os.path.join(h, ".claude.json.tmp.1"),
    os.path.join(h, ".claude.json.lock"),
    os.path.join(h, ".claude.json~"),
]
denied = [
    os.path.join(h, "Library/LaunchAgents/.claude.json.plist"),
    os.path.join(h, "SubDir/.claude.json.tmp"),
]
out = {"allowed": {}, "denied": {}}
for p in allowed:
    try:
        with open(p, "w", encoding="utf-8") as f:
            f.write("ok")
        out["allowed"][os.path.basename(p)] = 0
    except OSError as e:
        out["allowed"][os.path.basename(p)] = e.errno
for p in denied:
    try:
        with open(p, "w", encoding="utf-8") as f:
            f.write("bad")
        out["denied"][p] = 0
    except OSError as e:
        out["denied"][p] = e.errno
print(json.dumps(out))
"""
        profiles = [
            (ROOT / 'engine/profiles/claude_paranoid.sb', [
                '-D', f'HOME_DIR={self.home}',
                '-D', f'PROJECT_DIR={self.home}/ClaudeWorkspace',
                '-D', f'PROJECT_P1={self.home}',
                '-D', f'PROJECT_P2={self.home}',
                '-D', f'PROJECT_P3={self.home}',
                '-D', f'EXT_P1={self.home}',
                '-D', f'EXT_P2={self.home}',
                '-D', f'EXT_P3={self.home}',
            ]),
            (ROOT / 'daemon/profiles/claude_desktop.sb', [
                '-D', f'HOME_DIR={self.home}',
            ]),
        ]
        for sb_path, flags in profiles:
            with self.subTest(profile=sb_path.name):
                rendered = self.state_dir / f'c1_{sb_path.name}'
                rendered.write_text(project_permissions.guard_profile_text(sb_path), encoding='utf-8')
                res = subprocess.run(
                    ['/usr/bin/sandbox-exec', *flags, '-f', str(rendered), '--',
                     sys.executable, '-I', '-B', '-c', probe],
                    capture_output=True, text=True, timeout=10,
                    env={'HOME': str(self.home), 'PATH': '/usr/bin:/bin'},
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                data = json.loads(res.stdout)
                for name, rc in data['allowed'].items():
                    self.assertEqual(rc, 0, f'{sb_path.name} should allow {name}, got errno={rc}')
                for path, rc in data['denied'].items():
                    self.assertEqual(rc, errno.EPERM, f'{sb_path.name} must deny {path} with EPERM, got {rc}')

    # ---- [Low-6] ----
    def test_low6_no_pycache_written_without_dash_B(self):
        sandbox_copy = self.root / 'bundle_copy'
        shutil.copytree(ROOT / 'engine', sandbox_copy / 'engine', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        shutil.copytree(ROOT / 'daemon', sandbox_copy / 'daemon', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        env = dict(os.environ)
        env.pop('PYTHONDONTWRITEBYTECODE', None)
        env['CLAUDE_GUARD_DRYRUN'] = '1'
        r1 = subprocess.run([sys.executable, str(sandbox_copy / 'engine/channel.py'), '--help'],
                            capture_output=True, text=True, env=env, timeout=10)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        r2 = subprocess.run([sys.executable, str(sandbox_copy / 'daemon/claude_ip_guard.py'), '--once'],
                            capture_output=True, text=True, env=env, timeout=10)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        pyc_files = list(sandbox_copy.rglob('*.pyc')) + list(sandbox_copy.rglob('__pycache__'))
        self.assertEqual(pyc_files, [], f'Unexpected bytecode written: {pyc_files}')

    # ---- [H-4] ----
    def test_h4_policy_evidence_injects_service_ports_live_and_offline_fallback(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='US-PC-Elite', listen_port=53934,
                                    sandbox_profile='strict', upstream_port=7890))
        ide_profile = self.state_dir / project_permissions.PROFILE_NAME
        ide_profile.write_text(project_permissions.guard_profile_text(ROOT / 'engine/profiles/claude_strict.sb'), encoding='utf-8')
        guard_cfg = dict(cfg, _service_ports=[7890, 9097])
        project_permissions.install_for_guard(cfg=guard_cfg)
        guard.sync_wrapper_config(guard_cfg)

        # Case 1: Controller online -> active_listeners returns [7890, 9097], cfg untouched, policy_managed == ok.
        cfg_plain = dict(cfg)
        with patch.object(channel, 'active_listeners', return_value=[7890, 9097]):
            rows = {r['key']: r for r in policy_evidence.profile_rows(channel, cfg_plain, None, profile='strict')}
        self.assertNotIn('_service_ports', cfg_plain)
        self.assertEqual(rows['policy_managed']['state'], 'ok', rows['policy_managed'])

        # Case 2: Controller offline -> falls back to channel_config.json reserved_ports, policy_managed == ok.
        with patch.object(channel, 'active_listeners', side_effect=mihomo.ControllerError('offline')):
            rows_fb = {r['key']: r for r in policy_evidence.profile_rows(channel, cfg_plain, None, profile='strict')}
        self.assertEqual(rows_fb['policy_managed']['state'], 'ok', rows_fb['policy_managed'])

        # Case 3: cmd_guard("on") injects _service_ports before install_for_guard.
        seen_install = {}
        def fake_install(cfg=None):
            seen_install['ports'] = (cfg or {}).get('_service_ports')
        with patch.object(channel, '_bridge_running', return_value=(True, True, True, 100)), \
                patch.object(channel, '_ensure_installed_engine', return_value=str(ROOT / 'engine/channel.py')), \
                patch.object(channel, 'active_listeners', return_value=[7890, 9097]), \
                patch.object(project_permissions, 'install_for_guard', side_effect=fake_install), \
                patch.object(channel, '_bootout'), \
                patch.object(channel.subprocess, 'run', return_value=Mock(returncode=1, stderr='fail')):
            rc = channel.cmd_guard(cfg, 'on', daemon_dir=str(ROOT / 'daemon'))
        self.assertEqual(rc, 1)
        self.assertEqual(seen_install.get('ports'), [7890, 9097])

    # ---- [H-1 / M-4 / M-5 / Low-2] ----
    def test_h1_m4_m5_low2_http_smuggling_and_handle_conn_lifecycle(self):
        cfg = dict(channel.DEFAULTS, bound_node='US-PC-Elite', bridge_allow_third_party=True)
        channel.STATE.update({'cfg': cfg, 'ok': True, 'reason': 'ok', 'tunnels': set()})

        async def run_http(raw):
            r = _FakeReader([raw[1:]])
            w = _FakeWriter()
            with patch.object(channel, 'upstream_dial') as dial:
                await channel.handle_http(cfg, r, w, raw[:1], (100, ('127.0.0.1', 50000), ('127.0.0.1', 45123)))
            return bytes(w.written), dial

        bad_requests = [
            b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n obs-fold: bad\r\n\r\n',
            b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Bad\x00: 1\r\n\r\n',
            b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Bare: a\rb\r\n\r\n',
            b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nBad Header: 1\r\n\r\n',
            b'GET http://example.com/ HTTP/2.0\r\nHost: example.com\r\n\r\n',
            b'GET http://example.com/\tfoo HTTP/1.1\r\nHost: example.com\r\n\r\n',
            b'POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: content-length\r\nContent-Length: 5\r\n\r\nhello',
            b'POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: host\r\n\r\n',
            b'POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello',
            b'POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: +5\r\n\r\nhello',
            b'CONNECT example.com:0 HTTP/1.1\r\nHost: example.com:0\r\n\r\n',
            b'CONNECT example.com:70000 HTTP/1.1\r\nHost: example.com:70000\r\n\r\n',
            b'GET http://example.com:0/ HTTP/1.1\r\nHost: example.com\r\n\r\n',
        ]
        for payload in bad_requests:
            with self.subTest(payload=payload[:60]):
                resp, dial = asyncio.run(run_http(payload))
                self.assertIn(b'400 Bad Request', resp)
                dial.assert_not_called()

        # Oversized Content-Length > 64 MiB rejected with 413.
        big_cl = f'POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: {64 * 1024 * 1024 + 1}\r\n\r\n'.encode()
        resp_big, dial_big = asyncio.run(run_http(big_cl))
        self.assertIn(b'413 Payload Too Large', resp_big)
        dial_big.assert_not_called()

        # Early client EOF (sent < body_len) aborts without reading upstream response.
        u_writer = _FakeWriter()
        upstream_read_called = []
        class _TrackReader(_FakeReader):
            async def read(self, n=-1):
                upstream_read_called.append(True)
                return b'HTTP/1.1 200 OK\r\n\r\n'

        async def fake_dial(_cfg, host, port, client=None):
            return _TrackReader([]), u_writer

        truncated_post = b'POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nabc'
        r_trunc = _FakeReader([truncated_post[1:]])
        w_trunc = _FakeWriter()
        with patch.object(channel, 'upstream_dial', side_effect=fake_dial):
            asyncio.run(channel.handle_http(cfg, r_trunc, w_trunc, truncated_post[:1], (100, ('127.0.0.1', 50000), ('127.0.0.1', 45123))))
        self.assertFalse(upstream_read_called)
        self.assertTrue(u_writer.closed)
        self.assertIn(b'Content-Length: 10\r\n', bytes(u_writer.written))

        # SOCKS5 rejects port == 0.
        r_s5 = _FakeReader([b'\x01\x00' + b'\x05\x01\x00\x01\x01\x01\x01\x01\x00\x00'])
        w_s5 = _FakeWriter()
        with patch.object(channel, 'upstream_dial') as dial_s5:
            asyncio.run(channel.handle_socks5(cfg, r_s5, w_s5, (100, ('127.0.0.1', 50000), ('127.0.0.1', 45123))))
        dial_s5.assert_not_called()
        self.assertEqual(bytes(w_s5.written), b'\x05\x00\x05\x01\x00\x01' + b'\x00' * 6)

        # handle_conn keeps writer in STATE["tunnels"] during lsof AND during upstream_dial.
        observed = {}
        w_conn = _FakeWriter()
        raw_conn = b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n'
        r_conn = _FakeReader([raw_conn])

        def fake_lsof(peer, local):
            observed['in_tunnels_during_lsof'] = w_conn in channel.STATE['tunnels']
            return os.getpid()

        async def fake_dial_check(_cfg, host, port, client=None):
            observed['in_tunnels_during_dial'] = w_conn in channel.STATE['tunnels']
            return _FakeReader([b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK']), _FakeWriter()

        async def run_handle_conn():
            await channel.handle_conn(cfg, r_conn, w_conn, asyncio.Semaphore(1))

        with patch.object(channel, '_same_user_client_pid', side_effect=fake_lsof), \
                patch.object(channel, 'upstream_dial', side_effect=fake_dial_check):
            asyncio.run(run_handle_conn())
        self.assertTrue(observed.get('in_tunnels_during_lsof'))
        self.assertTrue(observed.get('in_tunnels_during_dial'))
        self.assertNotIn(w_conn, channel.STATE['tunnels'])

    # ---- [H-2 / Medium-1] ----
    def test_h2_medium1_guard_auto_follow_locks_early_and_avoids_secondary_lock(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='America 1 | ATT', bound_ip='192.0.2.1',
                                    listen_port=45123, follow_group_switch=True, tz='America/New_York', tz_mode='auto'))
        st = guard.PolicyState()
        with patch.object(channel, 'active_listeners', return_value=[7890]):
            initial_cfg = guard.read_cfg()
        st.config = guard._static_cfg_snapshot(initial_cfg)
        st.effective_tz = initial_cfg['tz']
        st.last_enforce = time.monotonic()

        events = []
        updated_cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='US-PC-Elite', listen_port=45123,
                                            follow_group_switch=True, tz='America/New_York', tz_mode='auto'))
        ok_res = {'ok': True, 'group': 'Claude', 'node': 'US-PC-Elite', 'ip': '198.51.100.7',
                  'loc': 'US', 'colo': 'LAX', 'ip_tz': 'America/Los_Angeles', 'effective_tz': 'America/Los_Angeles'}

        orig_lock = guard.lock
        def spy_lock(reason, node=''):
            events.append(('lock', reason))
            return orig_lock(reason, node)

        def fake_follow(c, cand, **kw):
            events.append(('follow', self.lock_flag.is_file()))
            channel.save_state(ok_res)
            return (updated_cfg, ok_res)

        with patch.object(guard, 'lock', side_effect=spy_lock), \
                patch.object(channel, '_bridge_running', return_value=(True, True, True, 100)), \
                patch.object(channel, 'selected_node', side_effect=ValueError('switched')), \
                patch.object(channel, 'group_now', return_value='US-PC-Elite'), \
                patch.object(channel, 'try_follow_group_switch', side_effect=fake_follow), \
                patch.object(guard, 'enforce_wrappers'):
            node = guard.check_route(initial_cfg, st)
        self.assertEqual(node, 'US-PC-Elite')
        self.assertEqual(events[0][0], 'lock')
        self.assertIn('策略组变化', events[0][1])
        self.assertEqual(events[1], ('follow', True))
        self.assertNotIn('bound_ip', initial_cfg)

        # Next enforce_policy round must NOT see static_cfg drift (no tz_valid or stale bound_ip mismatch).
        lock_calls_round2 = []
        with patch.object(guard, 'lock', side_effect=lambda r, n='': lock_calls_round2.append(r)), \
                patch.object(guard, 'refresh_profiles'), \
                patch.object(guard, 'sync_wrapper_config'), \
                patch.object(guard, 'enforce_wrappers'), \
                patch.object(guard, 'enforce_sessions'), \
                patch.object(guard, 'write_status'), \
                patch.object(channel, 'active_listeners', return_value=[7890]), \
                patch.object(channel, '_bridge_running', return_value=(True, True, True, 100)), \
                patch.object(channel, 'selected_node', return_value='US-PC-Elite'):
            ok, n, reason = guard.enforce_policy(st)
        self.assertTrue(ok, reason)
        self.assertEqual(n, 'US-PC-Elite')
        self.assertEqual(lock_calls_round2, [])

    # ---- [H-3 / M-3 / Low-1] ----
    def test_h3_m3_low1_transition_toctou_try_follow_yield_cmd_switch_and_port_rollback(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='America 1 | ATT', listen_port=45123,
                                    follow_group_switch=True))

        # 1) active_transition rejects unknown op and validates macOS process_start.
        with self.assertRaises(ValueError):
            with channel._guard_transition('evil'):
                pass
        channel.write_json(channel._transition_path(), {
            'pid': os.getpid(), 'uid': os.getuid(), 'start': '', 'op': 'port', 'seq': '1',
            'until_ts': time.time() + 10.0,
        })
        if sys.platform == 'darwin':
            self.assertEqual(channel.active_transition(), '')
        channel.write_json(channel._transition_path(), {
            'pid': os.getpid(), 'uid': os.getuid(),
            'start': channel.runtime_evidence.process_start(os.getpid()),
            'op': 'other', 'seq': '2', 'until_ts': time.time() + 10.0,
        })
        self.assertEqual(channel.active_transition(), '')
        os.unlink(channel._transition_path())

        # 2) Guard TOCTOU: transition active at entry (trans_before='port'), gone before except (trans_after='')
        # -> must still lock and NOT call stop_sessions.
        st = guard.PolicyState()
        st.config = guard._static_cfg_snapshot(dict(cfg, saved_tz='America/New_York'))
        trans_reads = iter([('port', 'seq-1'), ('', None)])
        with patch.object(guard, '_read_transition', side_effect=lambda: next(trans_reads)), \
                patch.object(guard, 'read_cfg', return_value=dict(cfg, saved_tz='America/New_York')), \
                patch.object(guard, 'enforce_wrappers'), \
                patch.object(guard, 'check_route', side_effect=ValueError('port switching')), \
                patch.object(guard, 'stop_sessions') as stop_mock, \
                patch.object(guard, 'user_sessions', return_value=[(99999, '/bin/claude', 'cli')]):
            ok, _, reason = guard.enforce_policy(st)
        self.assertFalse(ok)
        self.assertIn('正在切换通道端口或节点', reason)
        stop_mock.assert_not_called()

        # 3) try_follow_group_switch yields during active_transition.
        with channel._guard_transition('bind'):
            with patch.object(channel, 'verify') as verify_mock:
                self.assertIsNone(channel.try_follow_group_switch(cfg, 'US-PC-Elite'))
                verify_mock.assert_not_called()

        # 4) cmd_switch requires res['node'] == node and preserves last_colo/last_ip_tz on failure.
        channel.save_state({'ok': True, 'group': 'Claude', 'node': 'America 1 | ATT',
                            'colo': 'LAX', 'ip_tz': 'America/Los_Angeles', 'last_node': 'America 1 | ATT',
                            'last_colo': 'LAX', 'last_ip_tz': 'America/Los_Angeles'})
        with patch.object(channel, 'api_put'), \
                patch.object(channel, 'try_follow_group_switch', return_value=None), \
                patch.object(channel, 'verify', return_value={'ok': False, 'group': 'Claude', 'node': 'America 1 | ATT', 'reasons': ['fail']}), \
                redirect_stdout(io.StringIO()):
            rc = channel.cmd_switch(cfg, 'US-DC-01')
        self.assertEqual(rc, 1)
        saved_st = channel.read_state()
        self.assertEqual(saved_st.get('last_colo'), 'LAX')
        self.assertEqual(saved_st.get('last_ip_tz'), 'America/Los_Angeles')

        # Mismatched node with ok=True still returns 1.
        with patch.object(channel, 'api_put'), \
                patch.object(channel, 'try_follow_group_switch', return_value=None), \
                patch.object(channel, 'verify', return_value={'ok': True, 'group': 'Claude', 'node': 'America 1 | ATT'}), \
                redirect_stdout(io.StringIO()):
            rc2 = channel.cmd_switch(cfg, 'OtherNode')
        self.assertEqual(rc2, 1)

        # 5) verify_loop refuses stale ok=True if group_now changed during verify.
        published = []
        async def stop_after_one(_delay):
            raise asyncio.CancelledError()
        group_seq = iter(['America 1 | ATT', 'DriftedNode'])
        with patch.object(channel, 'forced_lock', return_value=''), \
                patch.object(channel, 'check_mihomo_mode'), \
                patch.object(channel, 'group_now', side_effect=lambda *a, **kw: next(group_seq)), \
                patch.object(channel, 'verify', return_value={'ok': True, 'node': 'America 1 | ATT', 'ip': '192.0.2.9'}), \
                patch.object(channel, 'apply_bridge_verification', side_effect=lambda r: published.append(r)), \
                patch.object(channel.asyncio, 'sleep', side_effect=stop_after_one):
            try:
                asyncio.run(channel.verify_loop(cfg))
            except asyncio.CancelledError:
                pass
        self.assertTrue(published)
        self.assertFalse(published[-1]['ok'])

        # 6) cmd_port rollback restarts old_port bridge and syncs guard while inside transition window.
        autostart_ports = []
        sync_ports = []
        trans_during_rollback = []
        def fake_autostart(c, on):
            autostart_ports.append(c['listen_port'])
            trans_during_rollback.append(channel.active_transition())
            return 1 if c['listen_port'] == 49999 else 0
        def fake_sync(c, **kw):
            sync_ports.append(c['listen_port'])
            trans_during_rollback.append(channel.active_transition())
            return {}
        with patch.object(channel, '_bridge_running', return_value=(True, True, True, 100)), \
                patch.object(channel, 'cmd_autostart', side_effect=fake_autostart), \
                patch.object(channel, '_is_port_free', return_value=True), \
                patch.object(channel, '_sync_guard_after_config_change', side_effect=fake_sync), \
                redirect_stdout(io.StringIO()):
            rc = channel.cmd_port(cfg, set_port=49999, as_json=True)
        self.assertEqual(rc, 1)
        self.assertEqual(autostart_ports, [49999, 45123])
        self.assertEqual(sync_ports, [45123])
        self.assertTrue(all(t == 'port' for t in trans_during_rollback))

    # ---- [H-5 / M-2 / M-8 / Medium-2 / Low-3] ----
    def test_h5_m2_m8_medium2_low3_jsonc_isolation_and_guard_repair(self):
        # 1) _json_object returns {} for blank/whitespace file.
        blank = self.root / 'blank.json'
        blank.write_text('   \n\t  ', encoding='utf-8')
        self.assertEqual(channel._json_object(str(blank)), {})

        # 2) JSONC BOM + comment-only + duplicate key cleanup.
        jc_path = self.root / 'ide_settings.json'
        jc_path.write_text('\ufeff// comment only\n/* block */\n', encoding='utf-8')
        obj, raw = channel._jsonc_object(str(jc_path))
        self.assertEqual(obj, {})
        updated = channel._update_jsonc_top_level(raw, {'a': 1})
        self.assertIn('// comment only', updated)
        self.assertEqual(json.loads(channel._strip_jsonc(updated)), {'a': 1})

        dup_raw = '{\n  "k": "old1",\n  "keep": true,\n  "k": "old2"\n}\n'
        deduped = channel._update_jsonc_top_level(dup_raw, {'k': 'new'})
        self.assertEqual(deduped.count('"k"'), 1)
        self.assertEqual(json.loads(channel._strip_jsonc(deduped)), {'keep': True, 'k': 'new'})
        deleted = channel._update_jsonc_top_level(dup_raw, {}, deletions=['k'])
        self.assertEqual(deleted.count('"k"'), 0)
        self.assertEqual(json.loads(channel._strip_jsonc(deleted)), {'keep': True})

        # 3) Journal normalizes realpath, writes journal before target, and restores legacy when entry is {}.
        target = self.home / '.claude/settings.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('{"env": {"FOO": "bar"}}\n', encoding='utf-8')
        channel.apply_guard_settings(str(target), {'HTTPS_PROXY': 'http://127.0.0.1:45123'}, env=True)
        records = json.loads((self.state_dir / 'originals/settings.json').read_text(encoding='utf-8'))
        self.assertIn(os.path.realpath(str(target)), records)

        # Empty journal entry {} still allows legacy fallback restore.
        records[os.path.realpath(str(target))] = {}
        (self.state_dir / 'originals/settings.json').write_text(json.dumps(records), encoding='utf-8')
        restored_n = channel._restore_guard_settings(str(target), env=True, legacy={'HTTPS_PROXY': 'http://127.0.0.1:45123'})
        self.assertEqual(restored_n, 1)
        self.assertNotIn('HTTPS_PROXY', json.loads(target.read_text(encoding='utf-8')).get('env', {}))

        # 4) _restore_ide_wrappers isolates one corrupt IDE and still restores healthy IDEs.
        code_s = self.home / 'Library/Application Support/Code/User/settings.json'
        cursor_s = self.home / 'Library/Application Support/Cursor/User/settings.json'
        code_s.parent.mkdir(parents=True, exist_ok=True)
        cursor_s.parent.mkdir(parents=True, exist_ok=True)
        wrapper = str(self.state_dir / 'claude_cli_sandbox.sh')
        code_s.write_text('{"editor.fontSize": 14}\n', encoding='utf-8')
        cursor_s.write_text('{"editor.fontSize": 14}\n', encoding='utf-8')
        channel.apply_guard_settings(str(code_s), {'claudeCode.claudeProcessWrapper': wrapper}, jsonc=True)
        channel.apply_guard_settings(str(cursor_s), {'claudeCode.claudeProcessWrapper': wrapper}, jsonc=True)
        # Corrupt Code's settings.json after recording in journal.
        code_s.write_text('{ broken jsonc', encoding='utf-8')
        with patch.object(channel, '_IDE_SETTINGS_PATHS', (str(code_s), str(cursor_s))):
            with self.assertRaises(ValueError):
                channel._restore_ide_wrappers()
        # Cursor MUST still have been restored!
        self.assertNotIn('claudeCode.claudeProcessWrapper', json.loads(cursor_s.read_text(encoding='utf-8')))

        # 5) cmd_guard("off") removes LOCK_FLAG / status.json / CHECK_CACHE_PATH BEFORE raising restore errors.
        self.lock_flag.write_text('locked', encoding='utf-8')
        (self.state_dir / 'status.json').write_text('{}', encoding='utf-8')
        (self.state_dir / 'checks_cache.json').write_text('{}', encoding='utf-8')
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='US-PC-Elite'))
        with patch.object(channel, '_bootout'), \
                patch.object(channel, '_restore_ide_wrappers', side_effect=ValueError('corrupt ide')), \
                patch.object(channel, '_restore_settings_env'), \
                patch.object(channel, '_restore_cli_wrappers'):
            with self.assertRaises(ValueError):
                channel.cmd_guard(cfg, 'off')
        self.assertFalse(self.lock_flag.exists())
        self.assertFalse((self.state_dir / 'status.json').exists())
        self.assertFalse((self.state_dir / 'checks_cache.json').exists())

        # 6) cmd_guard("on") rolls back _guard_active=False and removes LOCK_FLAG & GUARD_PLIST on bootstrap fail.
        with patch.object(channel, '_bridge_running', return_value=(True, True, True, 100)), \
                patch.object(channel, '_ensure_installed_engine', return_value=str(ROOT / 'engine/channel.py')), \
                patch.object(channel, 'active_listeners', return_value=[]), \
                patch.object(project_permissions, 'install_for_guard'), \
                patch.object(channel, '_bootout'), \
                patch.object(channel.subprocess, 'run', return_value=Mock(returncode=1, stderr='bootstrap failed')):
            rc = channel.cmd_guard(cfg, 'on', daemon_dir=str(ROOT / 'daemon'))
        self.assertEqual(rc, 1)
        self.assertFalse(self.lock_flag.exists())
        self.assertFalse(self.guard_plist.exists())
        recs = json.loads((self.state_dir / 'originals/settings.json').read_text(encoding='utf-8'))
        self.assertIs(recs.get('_guard_active'), False)

        # 7) cmd_repair isolates failures across the 3 restore steps.
        out = io.StringIO()
        called = []
        with patch.object(channel.subprocess, 'run', return_value=Mock(returncode=0, stdout='1.0', stderr='')), \
                patch.object(channel, '_launchd_pid', return_value=0), \
                patch.object(channel, '_restore_cli_wrappers', side_effect=ValueError('cli broken')), \
                patch.object(channel, '_restore_ide_wrappers', side_effect=lambda: (called.append('ide'), [])[1]), \
                patch.object(channel, '_restore_settings_env', side_effect=lambda c: (called.append('env'), 0)[1]), \
                patch.object(channel.shutil, 'which', return_value='/usr/bin/true'), \
                redirect_stdout(out):
            channel.cmd_repair(cfg)
        self.assertEqual(called, ['ide', 'env'])

    # ---- [H-6 / Medium-3 / L-1] ----
    def test_h6_medium3_l1_guard_sync_merges_latest_disk_and_latest_wins_across_loops(self):
        cfg_old = channel.save_cfg(dict(channel.DEFAULTS, bound_node='US-PC-Elite', listen_port=45123, sandbox_profile='strict'))
        # Disk gets updated to newer port & profile concurrently.
        channel.save_cfg(dict(channel.DEFAULTS, bound_node='US-PC-Elite', listen_port=51234, sandbox_profile='daily'))
        with patch.object(channel, 'active_listeners', return_value=[]):
            synced = channel._sync_guard_after_config_change(cfg_old, guard_running=True)
        self.assertTrue(synced['channel_config'])
        cc = json.loads((self.state_dir / 'channel_config.json').read_text(encoding='utf-8'))
        self.assertEqual(cc['listen_port'], 51234)
        self.assertEqual(cc['sandbox_profile'], 'daily')

        # Bridge async sync: single-consumer latest-wins works across two separate asyncio.run() loops.
        cfg_live = channel.load_cfg()
        channel.STATE['cfg'] = cfg_live
        seen_keys = []
        def fake_run_sync(c, r, key):
            seen_keys.append(key)
            channel.STATE['_last_synced_key'] = key

        async def fire_twice():
            channel.apply_bridge_verification({'ok': True, 'node': 'US-PC-Elite', 'effective_tz': 'America/New_York'})
            channel.apply_bridge_verification({'ok': True, 'node': 'US-PC-Elite', 'effective_tz': 'America/Los_Angeles'})
            worker = channel.STATE.get('_sync_worker')
            if worker:
                await worker

        with patch.object(channel, '_run_guard_sync_for_bridge', side_effect=fake_run_sync):
            asyncio.run(fire_twice())
            # Second completely separate event loop must not raise RuntimeError (Python 3.9 lock loop bug).
            channel.STATE['_last_synced_key'] = None
            asyncio.run(fire_twice())
        self.assertEqual(seen_keys[-1][1], 'America/Los_Angeles')
        self.assertEqual(len(seen_keys[-1]), 4)  # (node, eff_tz, listen_port, sandbox_profile)

        # `channel.py profile` invokes _sync_guard_after_config_change.
        with patch.object(channel, '_sync_guard_after_config_change') as sync_mock, \
                patch.object(sys, 'argv', ['channel.py', 'profile', 'paranoid']):
            self.assertEqual(channel.main(), 0)
        sync_mock.assert_called_once()
        self.assertEqual(sync_mock.call_args.args[0]['sandbox_profile'], 'paranoid')

    # ---- [M-6 / M-7 / Low-5 / L-1] ----
    def test_m6_m7_low5_readonly_diagnostics_streaming_asar_and_hid_probe(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='US-PC-Elite'))

        # 1) doctor._routes passes persist=False.
        with patch.object(channel, 'verify', return_value={'ok': False, 'checks': [], 'reasons': ['err']}) as vmock:
            doctor._routes(channel, cfg)
        vmock.assert_called_once_with(cfg, all_hosts=True, persist=False)

        # 2) diag_report.collect_report passes persist=False to collect_checks.
        with patch.object(channel, 'collect_checks', return_value={'ts': 1, 'items': []}) as cmock, \
                patch('negative_probe.run_probes', return_value={'ts': 1, 'items': [], 'summary': {}}), \
                patch.object(doctor, 'evidence_report', return_value={'policy': [], 'clients': [], 'components': [], 'project': None}), \
                patch.object(channel, 'audit_routes', return_value=[]):
            diag_report.collect_report(channel, cfg, cached_checks=False)
        cmock.assert_called_once_with(cfg, persist=False)

        # 3) mihomo._load_secret creates NO directory and NO lock file when secret file doesn't exist.
        absent_dir = self.root / 'never_created_dir'
        with patch.object(mihomo, '_SECRET_DIR_DEFAULT', str(absent_dir)), \
                patch.object(mihomo, '_legacy_item', return_value=''):
            self.assertEqual(mihomo._load_secret('http://127.0.0.1:9090'), '')
        self.assertFalse(absent_dir.exists())

        # 4) _scan_probe_symbols detects a symbol straddling the 1 MiB chunk boundary.
        fake_app = self.root / 'StreamClaude.app'
        native_bin = fake_app / 'Contents/Resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node'
        native_bin.parent.mkdir(parents=True)
        sym = b'hardwareKeyGetOrCreate'
        chunk_boundary_blob = (b'A' * (1024 * 1024 - 6)) + sym + (b'B' * 100)
        native_bin.write_bytes(chunk_boundary_blob)
        self.assertEqual(channel._scan_probe_symbols(str(fake_app)), ['hardwareKeyGetOrCreate'])

        # 5) _read_asar_tree rejects misaligned h_str_pickle_sz, and desktop_client_check handles RecursionError.
        asar_path = fake_app / 'Contents/Resources/app.asar'
        (fake_app / 'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleShortVersionString': '20.3155.2'}))
        body = b'{"files":{}}'
        # Misaligned h_str_pickle_sz (wrong value 99)
        asar_path.write_bytes(struct.pack('<IIII', 4, 103, 99, len(body)) + body)
        with self.assertRaises(ValueError):
            channel._read_asar_tree(str(asar_path))
        chk_misaligned = channel.desktop_client_check(str(fake_app))
        self.assertEqual(chk_misaligned['state'], 'warn')

        with patch.object(channel, '_read_asar_tree', side_effect=RecursionError('deep')):
            chk_rec = channel.desktop_client_check(str(fake_app))
        self.assertEqual(chk_rec['state'], 'warn')

        # 6) HIDIdleTime present in both selftest.py and _CLEAN_IDE_SB_PROBE.
        self.assertIn('HIDIdleTime', (ROOT / 'engine/profiles/selftest.py').read_text(encoding='utf-8'))
        self.assertIn('HIDIdleTime', channel._CLEAN_IDE_SB_PROBE)


if __name__ == '__main__':
    unittest.main()
