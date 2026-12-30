import asyncio
import errno
import io
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'engine'))
sys.path.insert(0, str(ROOT / 'daemon'))

import channel
import claude_ip_guard as guard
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

    async def readuntil(self, sep=b'\n'):
        idx = self._buf.find(sep)
        if idx < 0:
            partial = bytes(self._buf)
            self._buf.clear()
            raise asyncio.IncompleteReadError(partial, None)
        end = idx + len(sep)
        data = bytes(self._buf[:end])
        del self._buf[:end]
        return data


class _FakeWriter:
    def __init__(self):
        self.written = bytearray()
        self.closed = False
        self.eof_written = False

    def write(self, data):
        self.written.extend(data)

    async def drain(self):
        pass

    def write_eof(self):
        self.eof_written = True

    def can_write_eof(self):
        return True

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.closed = True

    def get_extra_info(self, key, default=None):
        if key == 'peername':
            return ('127.0.0.1', 54321)
        return default


class V353Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='cc-v353-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / 'home'
        self.cfg_dir = self.home / '.config/alma/claude-channel'
        self.state_dir = self.home / '.local/share/claude-channel'
        self.cfg_dir.mkdir(parents=True)
        self.state_dir.mkdir(parents=True)
        self.cfg_path = self.cfg_dir / 'config.json'
        self.state_path = self.state_dir / 'state.json'
        self.lock_flag = self.state_dir / 'lock.flag'
        self.status_path = self.state_dir / 'status.json'
        self.channel_cfg = self.state_dir / 'channel_config.json'

        self.patches = [
            patch.dict(os.environ, {'HOME': str(self.home), 'CLAUDE_GUARD_DRYRUN': '0'}),
            patch.object(channel, 'HOME', str(self.home)),
            patch.object(channel, 'CFG_DIR', str(self.cfg_dir)),
            patch.object(channel, 'CFG_PATH', str(self.cfg_path)),
            patch.object(channel, 'STATE_DIR', str(self.state_dir)),
            patch.object(channel, 'STATE_PATH', str(self.state_path)),
            patch.object(channel, 'GUARD_DIR', str(self.state_dir)),
            patch.object(channel, 'GUARD_PLIST', str(self.root / 'guard.plist')),
            patch.object(channel, 'PLIST_PATH', str(self.root / 'bridge.plist')),
            patch.object(channel, 'LOCK_FLAG', str(self.lock_flag)),
            patch.object(guard, 'HOME', self.home),
            patch.object(guard, 'GUARD_DIR', self.state_dir),
            patch.object(guard, 'LOCK_FLAG', self.lock_flag),
            patch.object(guard, 'STATUS_PATH', self.status_path),
            patch.object(guard, 'CHANNEL_CFG_PATH', self.channel_cfg),
            patch.object(guard, 'IDE_PROFILE', self.state_dir / 'claude_code_ide.sb'),
            patch.object(guard, 'DESKTOP_PROFILE', self.state_dir / 'claude_desktop.sb'),
            patch.object(guard, 'WRAPPER', self.state_dir / 'claude_cli_sandbox.sh'),
            patch.object(guard, 'DRY_RUN', False),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    # ---- H1 ----
    def test_h1_group_now_secret_real_follow_save_cfg_and_switch_exit(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='America 1 | ATT', bound_ip='192.0.2.1',
                                    listen_port=45123, tz='America/New_York', tz_mode='auto',
                                    follow_group_switch=True))
        # save_cfg returns normalized dict matching load_cfg (tz_valid=True), while disk omits tz_valid.
        self.assertTrue(cfg.get('tz_valid'))
        self.assertEqual(channel.load_cfg(), cfg)
        self.assertNotIn('tz_valid', channel._read_config_file())

        # Real group_now forwards secret to mihomo.request (do NOT mock group_now).
        seen_secrets = []
        def fake_req(_cfg, method, path, body=None, timeout=5, secret=None):
            seen_secrets.append(secret)
            return {'now': 'America 2 | Verizon', 'type': 'Selector', 'all': ['America 1 | ATT', 'America 2 | Verizon']}

        ok_res = {'ok': True, 'group': 'Claude', 'node': 'America 2 | Verizon', 'ip': '192.0.2.9',
                  'loc': 'US', 'colo': 'LAX', 'ip_tz': 'America/Los_Angeles', 'effective_tz': 'America/Los_Angeles',
                  'post_reset_ip_collision': False, 'checks': [], 'reasons': []}
        with patch.object(mihomo, 'request', side_effect=fake_req), \
                patch.object(channel, 'verify', return_value=ok_res), \
                patch.object(channel, '_sync_guard_after_config_change') as sync_mock:
            self.assertEqual(channel.group_now(cfg, secret='tok-secret'), 'America 2 | Verizon')
            followed = channel.try_follow_group_switch(cfg, 'America 2 | Verizon', secret='tok-secret')

        self.assertIsNotNone(followed)
        saved_cfg, res = followed
        self.assertEqual(saved_cfg['bound_node'], 'America 2 | Verizon')
        self.assertNotIn('bound_ip', saved_cfg)
        self.assertEqual(saved_cfg, channel.load_cfg())
        self.assertEqual(res['node'], 'America 2 | Verizon')
        self.assertTrue(all(s == 'tok-secret' for s in seen_secrets) and len(seen_secrets) >= 2)
        self.assertTrue(self.state_path.is_file())
        sync_mock.assert_called_once()

        # cmd_switch returns non-zero (1) when switched node fails verify & cannot auto-follow.
        out = io.StringIO()
        with patch.object(channel, 'api_get', return_value={'type': 'Selector', 'all': ['US-DC-01'], 'now': 'America 2 | Verizon'}), \
                patch.object(channel, 'api_put'), \
                patch.object(channel, 'verify', return_value={'ok': False, 'reasons': ['未绑定']}), \
                redirect_stdout(out):
            rc = channel.cmd_switch(saved_cfg, 'US-DC-01')
        self.assertEqual(rc, 1)

    # ---- H2 ----
    def test_h2_verify_loop_locks_and_closes_tunnels_before_follow_probe(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='America 1 | ATT', listen_port=45123,
                                    follow_group_switch=True, verify_interval=30))
        writer = _FakeWriter()
        invalidated = []
        class _DummyEv:
            def invalidate(self):
                invalidated.append(True)
        old_state = dict(channel.STATE)
        channel.STATE.update({'cfg': cfg, 'ok': True, 'reasons': [], 'tunnels': {writer},
                              'client_evidence': _DummyEv()})
        self.addCleanup(lambda: (channel.STATE.clear(), channel.STATE.update(old_state)))

        observed = {}
        ok_res = {'ok': True, 'group': 'Claude', 'node': 'America 2 | Verizon', 'ip': '192.0.2.8',
                  'loc': 'US', 'colo': 'LAX', 'effective_tz': 'America/Los_Angeles', 'checks': [], 'reasons': []}
        updated = dict(cfg, bound_node='America 2 | Verizon')

        def fake_follow(_cfg, now_node, secret=None):
            observed['ok_during_probe'] = channel.STATE['ok']
            observed['writer_closed_before_probe'] = writer.closed
            observed['now_node'] = now_node
            return (updated, ok_res)

        async def stop_after_one(_delay):
            observed['ok_after_follow'] = channel.STATE['ok']
            observed['node_after_follow'] = channel.STATE['cfg']['bound_node']
            raise asyncio.CancelledError()

        async def run_one():
            try:
                await channel.verify_loop(cfg)
            except asyncio.CancelledError:
                pass

        with patch.object(channel, 'forced_lock', return_value=''), \
                patch.object(channel, 'check_mihomo_mode'), \
                patch.object(channel, 'group_now', return_value='America 2 | Verizon'), \
                patch.object(channel, 'try_follow_group_switch', side_effect=fake_follow), \
                patch.object(channel, '_sync_guard_after_config_change', return_value={}), \
                patch.object(channel.asyncio, 'sleep', side_effect=stop_after_one):
            asyncio.run(run_one())

        self.assertEqual(observed.get('now_node'), 'America 2 | Verizon')
        self.assertIs(observed.get('ok_during_probe'), False)
        self.assertIs(observed.get('writer_closed_before_probe'), True)
        self.assertTrue(invalidated)
        self.assertIs(observed.get('ok_after_follow'), True)
        self.assertEqual(observed.get('node_after_follow'), 'America 2 | Verizon')

    # ---- H3 ----
    def test_h3_transition_window_pauses_stop_sessions_and_port_rollback(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='America 1 | ATT', listen_port=45123))
        st = guard.PolicyState()
        st.config = guard._static_cfg_snapshot(dict(cfg, saved_tz='America/New_York'))

        with channel._guard_transition('port', ttl=10.0):
            self.assertEqual(channel.active_transition(), 'port')
            with patch.object(guard, 'read_cfg', return_value=dict(cfg, saved_tz='America/New_York')), \
                    patch.object(guard, 'enforce_wrappers'), \
                    patch.object(guard, 'check_route', side_effect=ValueError('端口正在切换')), \
                    patch.object(guard, 'stop_sessions') as stop_mock, \
                    patch.object(guard, 'user_sessions', return_value=[(99999, '/bin/claude', 'cli')]):
                ok, _, reason = guard.enforce_policy(st)
            self.assertFalse(ok)
            self.assertIn('正在切换通道端口或节点', reason)
            self.assertTrue(self.lock_flag.is_file())
            stop_mock.assert_not_called()

        # After transition exits, active_transition is empty and failures stop sessions.
        self.assertEqual(channel.active_transition(), '')
        with patch.object(guard, 'read_cfg', return_value=dict(cfg, saved_tz='America/New_York')), \
                patch.object(guard, 'enforce_wrappers'), \
                patch.object(guard, 'check_route', side_effect=ValueError('出口异常')), \
                patch.object(guard, 'stop_sessions') as stop_mock, \
                patch.object(guard, 'user_sessions', return_value=[(99999, '/bin/claude', 'cli')]):
            ok, _, _ = guard.enforce_policy(st)
        self.assertFalse(ok)
        stop_mock.assert_called_once()

        # cmd_port rolls back config.json to old port when bridge restart fails on new port.
        out = io.StringIO()
        with patch.object(channel, '_bridge_running', return_value=(True, True, True, 100)), \
                patch.object(channel, 'cmd_autostart', return_value=1), \
                patch.object(channel, '_is_port_free', return_value=True), \
                patch.object(channel, '_sync_guard_after_config_change', return_value={}), \
                redirect_stdout(out):
            rc = channel.cmd_port(cfg, set_port=49999, as_json=True)
        self.assertEqual(rc, 1)
        self.assertEqual(channel.load_cfg()['listen_port'], 45123)

    # ---- H4 ----
    def test_h4_handle_http_rejects_non_http_te_pipeline_and_closes_single_request(self):
        cfg = dict(channel.DEFAULTS, bound_node='America 1 | ATT', bridge_allow_third_party=True)
        old_state = dict(channel.STATE)
        channel.STATE.update({'cfg': cfg, 'ok': True, 'reasons': [], 'tunnels': set()})
        self.addCleanup(lambda: (channel.STATE.clear(), channel.STATE.update(old_state)))

        async def run_case(raw_bytes, dial_mock=None):
            reader = _FakeReader([raw_bytes[1:]])
            writer = _FakeWriter()
            with patch.object(channel, 'upstream_dial', side_effect=dial_mock) as dm:
                await channel.handle_http(cfg, reader, writer, raw_bytes[:1], ('127.0.0.1', 54321))
                return bytes(writer.written), dm

        # 1) Non-http scheme rejected (400)
        resp, dm = asyncio.run(run_case(b'GET https://claude.ai/a HTTP/1.1\r\nHost: claude.ai\r\n\r\n'))
        self.assertIn(b'400 Bad Request', resp)
        dm.assert_not_called()

        # 2) Transfer-Encoding rejected (400)
        resp, dm = asyncio.run(run_case(
            b'POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'))
        self.assertIn(b'400 Bad Request', resp)
        dm.assert_not_called()

        # 3) Pipelined 2nd request rejected (400)
        resp, dm = asyncio.run(run_case(
            b'GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\nGET http://evil.com/b HTTP/1.1\r\n\r\n'))
        self.assertIn(b'400 Bad Request', resp)
        dm.assert_not_called()

        # 4) Valid single HTTP request passes client, rewrites Host + Connection: close, strips hop-by-hop, write_eof
        captured = {}
        u_writer = _FakeWriter()
        u_reader = _FakeReader([b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'])

        async def fake_dial(_cfg, host, port, client=None):
            captured['host'] = host
            captured['port'] = port
            captured['client'] = client
            return u_reader, u_writer

        raw_ok = (b'GET http://example.com/hello?x=1 HTTP/1.1\r\n'
                  b'Host: spoofed.internal\r\n'
                  b'Proxy-Connection: keep-alive\r\n'
                  b'Connection: keep-alive\r\n'
                  b'X-Custom: ok\r\n\r\n')
        # Note: handle_http receives first byte already read by caller (`first = await reader.readexactly(1)`).
        reader = _FakeReader([raw_ok[1:]])
        writer = _FakeWriter()
        with patch.object(channel, 'upstream_dial', side_effect=fake_dial):
            asyncio.run(channel.handle_http(cfg, reader, writer, raw_ok[:1], ('127.0.0.1', 54321)))

        self.assertEqual(captured['host'], 'example.com')
        self.assertEqual(captured['port'], 80)
        self.assertEqual(captured['client'], ('127.0.0.1', 54321))
        sent = bytes(u_writer.written)
        self.assertTrue(sent.startswith(b'GET /hello?x=1 HTTP/1.1\r\n'))
        self.assertIn(b'Host: example.com\r\n', sent)
        self.assertIn(b'Connection: close\r\n', sent)
        self.assertNotIn(b'spoofed.internal', sent)
        self.assertNotIn(b'Proxy-Connection', sent)
        self.assertIn(b'X-Custom: ok\r\n', sent)
        self.assertTrue(u_writer.eof_written)
        self.assertTrue(u_writer.closed)
        self.assertIn(b'200 OK', bytes(writer.written))

    # ---- H5 ----
    def test_h5_jsonc_preserves_comments_and_guard_isolates_corrupt_ide_settings(self):
        vs_settings = self.home / 'Library/Application Support/Code/User/settings.json'
        vs_settings.parent.mkdir(parents=True)
        original_jsonc = (
            '{\n'
            '  // User comment preserved\n'
            '  "editor.fontSize": 14,\n'
            '  /* block comment */\n'
            '  "files.autoSave": "afterDelay",\n'
            '}\n'
        )
        vs_settings.write_text(original_jsonc, encoding='utf-8')
        channel.apply_guard_settings(str(vs_settings), {'claudeCode.claudeProcessWrapper': '/tmp/wrap.sh'}, jsonc=True)
        updated = vs_settings.read_text(encoding='utf-8')
        self.assertIn('// User comment preserved', updated)
        self.assertIn('/* block comment */', updated)
        parsed = json.loads(channel._strip_jsonc(updated))
        self.assertEqual(parsed['claudeCode.claudeProcessWrapper'], '/tmp/wrap.sh')
        self.assertEqual(parsed['editor.fontSize'], 14)

        # Restore removes only injected key and keeps comments.
        channel._restore_guard_settings(str(vs_settings), jsonc=True)
        restored = vs_settings.read_text(encoding='utf-8')
        self.assertIn('// User comment preserved', restored)
        restored_obj = json.loads(channel._strip_jsonc(restored))
        self.assertNotIn('claudeCode.claudeProcessWrapper', restored_obj)
        self.assertEqual(restored_obj['editor.fontSize'], 14)

        # Corrupt VS Code settings.json is isolated and skipped without crashing guard.enforce_wrappers.
        (self.home / '.vscode/extensions/anthropic.claude-code-1.0').mkdir(parents=True)
        (self.home / '.cursor/extensions/anthropic.claude-code-1.0').mkdir(parents=True)
        vs_settings.write_text('{ broken jsonc !!!', encoding='utf-8')
        cursor_settings = self.home / 'Library/Application Support/Cursor/User/settings.json'
        cursor_settings.parent.mkdir(parents=True)
        cursor_settings.write_text('{"editor.tabSize": 2}\n', encoding='utf-8')
        (self.state_dir / 'claude_cli_sandbox.sh').write_text('#!/bin/sh\n', encoding='utf-8')
        cfg = dict(channel.DEFAULTS, listen_port=45123, tz='America/New_York')
        with patch.object(channel, '_CLI_WRAPPER_LOCATIONS', ()):
            guard.enforce_wrappers(cfg)
        self.assertEqual(json.loads(cursor_settings.read_text())['claudeCode.claudeProcessWrapper'],
                         str(self.state_dir / 'claude_cli_sandbox.sh'))
        self.assertTrue((self.home / '.claude/settings.json').is_file())

    # ---- M2 / M3 / M6 / M7 / M9 / M12 / M14 ----
    def test_m_series_readonly_status_geoip_guard_off_socks5_asar_policy_evidence(self):
        cfg = channel.save_cfg(dict(channel.DEFAULTS, bound_node='America 1 | ATT', listen_port=45123))
        # M2: cmd_status is read-only and does not overwrite existing state.json last_colo/last_ip_tz.
        seed = {'ok': True, 'group': 'Claude', 'node': 'America 1 | ATT', 'ip': '192.0.2.1',
                'colo': 'LAX', 'ip_tz': 'America/Los_Angeles', 'last_colo': 'LAX', 'last_ip_tz': 'America/Los_Angeles'}
        channel.save_state(seed)
        with patch.object(channel, 'verify', return_value={'ok': False, 'reasons': ['down']}) as verify_mock, \
                patch.object(channel, '_bridge_running', return_value=(False, False, False, 0)), \
                patch.object(channel, '_launchd_pid', return_value=0), \
                redirect_stdout(io.StringIO()):
            channel.cmd_status(cfg, as_json=True)
        self.assertEqual(verify_mock.call_args.kwargs.get('persist'), False)
        self.assertEqual(channel.read_state().get('last_ip_tz'), 'America/Los_Angeles')

        # M3: lookup_ip_geo rejects mismatched payload IP and persists nothing when persist=False.
        class _Resp:
            status = 200
            def __init__(self, body):
                self._body = body
            def read(self, _n=None):
                return self._body

        class _Conn:
            def __init__(self, body):
                self._body = body
            def request(self, *_a, **_kw):
                pass
            def getresponse(self):
                return _Resp(self._body)
            def close(self):
                pass

        mismatch = json.dumps({'ip': '8.8.4.4', 'timezone': 'America/Chicago'}).encode()
        with patch.object(channel, 'VerifiedHTTPSConnection', return_value=_Conn(mismatch)):
            self.assertEqual(channel.lookup_ip_geo(cfg, '1.1.1.1', persist=True), {})
        self.assertFalse((self.state_dir / 'geoip_cache.json').exists())

        matched = json.dumps({'ip': '1.1.1.1', 'timezone': 'America/Chicago', 'org': 'AS7018 AT&T'}).encode()
        with patch.object(channel, 'VerifiedHTTPSConnection', return_value=_Conn(matched)):
            got = channel.lookup_ip_geo(cfg, '1.1.1.1', persist=False)
        self.assertEqual(got.get('tz'), 'America/Chicago')
        self.assertFalse((self.state_dir / 'geoip_cache.json').exists())

        # M6 / M7: guard off marks inactive so late bridge sync won't re-inject settings.json; repair warns when guard running.
        settings_path = self.home / '.claude/settings.json'
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(json.dumps({'env': {'USER_KEEP': '1'}}))
        channel.apply_guard_settings(str(settings_path), {'HTTP_PROXY': 'http://127.0.0.1:45123'}, env=True)
        with patch.object(channel, '_bootout'), patch.object(channel, '_restore_cli_wrappers'), \
                patch.object(channel, '_restore_ide_wrappers'), redirect_stdout(io.StringIO()):
            channel.cmd_guard(cfg, 'off')
        self.assertNotIn('HTTP_PROXY', json.loads(settings_path.read_text()).get('env', {}))
        # Late bridge sync after guard off must NOT re-write HTTP_PROXY/TZ into ~/.claude/settings.json.
        channel._sync_guard_after_config_change(cfg, guard_running=True)
        self.assertNotIn('HTTP_PROXY', json.loads(settings_path.read_text()).get('env', {}))

        repair_out = io.StringIO()
        with patch.object(channel, '_launchd_pid', return_value=4321), \
                patch.object(channel, '_restore_cli_wrappers'), \
                patch.object(channel, '_restore_ide_wrappers'), \
                redirect_stdout(repair_out):
            channel.cmd_repair(cfg)
        self.assertIn('guard off', repair_out.getvalue())

        # M9: SOCKS5 rejects missing 0x00 auth method and non-zero RSV.
        old_state = dict(channel.STATE)
        channel.STATE.update({'cfg': cfg, 'ok': True, 'reasons': [], 'tunnels': set()})
        self.addCleanup(lambda: (channel.STATE.clear(), channel.STATE.update(old_state)))

        r1 = _FakeReader([b'\x01\x02'])  # nmethods=1, method=0x02 (no 0x00)
        w1 = _FakeWriter()
        asyncio.run(channel.handle_socks5(cfg, r1, w1, ('127.0.0.1', 54321)))
        self.assertEqual(bytes(w1.written), b'\x05\xff')

        r2 = _FakeReader([b'\x01\x00' + b'\x05\x01\x01\x01\x01\x01\x01\x01\x00\x50'])  # RSV=0x01
        w2 = _FakeWriter()
        asyncio.run(channel.handle_socks5(cfg, r2, w2, ('127.0.0.1', 54321)))
        self.assertTrue(bytes(w2.written).startswith(b'\x05\x00\x05\x07'))

        # M12 + 20.3155.2 probe symbols: strict ASAR tree & native probe symbol inspection.
        fake_app = self.root / 'Claude.app'
        res_dir = fake_app / 'Contents/Resources'
        res_dir.mkdir(parents=True)
        (fake_app / 'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleShortVersionString': '20.3155.2'}))
        # 1) Clean valid ASAR -> ok
        (res_dir / 'app.asar').write_bytes(_build_asar({'package.json': {'size': 10, 'offset': '0'}}))
        chk_ok = channel.desktop_client_check(app_path=str(fake_app))
        self.assertEqual(chk_ok['state'], 'ok')
        # 2) Corrupt/truncated ASAR -> warn (not ok)
        (res_dir / 'app.asar').write_bytes(b'\x04\x00\x00\x00\xff\xff')
        chk_bad = channel.desktop_client_check(app_path=str(fake_app))
        self.assertEqual(chk_bad['state'], 'warn')
        # 3) Valid ASAR with umber-finch.bin + native probe symbols -> warn listing symbols
        (res_dir / 'app.asar').write_bytes(_build_asar({'resources': {'files': {'umber-finch.bin': {'size': 4, 'offset': '0'}}}}))
        native_bin = res_dir / 'app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node'
        native_bin.parent.mkdir(parents=True)
        native_bin.write_bytes(b'\x00readMacPlatformUuid\x00listTcpListeners\x00currentInputAgeMs\x00hardwareKeyGetOrCreate\x00')
        chk_probe = channel.desktop_client_check(app_path=str(fake_app))
        self.assertEqual(chk_probe['state'], 'warn')
        for sym in ('umber-finch.bin', 'readMacPlatformUuid', 'listTcpListeners', 'currentInputAgeMs', 'hardwareKeyGetOrCreate'):
            self.assertIn(sym, chk_probe['detail'])

        # M14: policy_evidence hashes guard-network.sb and warns on tampering.
        ide_profile = self.state_dir / project_permissions.PROFILE_NAME
        with patch.object(project_permissions, 'GUARD_DIR', self.state_dir), \
                patch.object(channel, 'active_listeners', return_value=[]):
            ide_profile.write_text(project_permissions.guard_profile_text(ROOT / 'engine/profiles/claude_strict.sb'), encoding='utf-8')
            project_permissions.install_for_guard(cfg=cfg)
            self.assertTrue((self.state_dir / 'guard-network.sb').is_file())
            rows_clean = {r['key']: r for r in policy_evidence.profile_rows(channel, cfg, None, profile='strict')}
            self.assertEqual(rows_clean['policy_managed']['state'], 'ok', rows_clean['policy_managed'])
            self.assertIn('guard-network.sb SHA-256', rows_clean['policy_managed']['detail'])
            (self.state_dir / 'guard-network.sb').write_text('; tampered\n', encoding='utf-8')
            rows_tampered = {r['key']: r for r in policy_evidence.profile_rows(channel, cfg, None, profile='strict')}
            self.assertEqual(rows_tampered['policy_managed']['state'], 'warn', rows_tampered['policy_managed'])

    # ---- XNU Kernel Hardening (3 items) ----
    @unittest.skipUnless(sys.platform == 'darwin', 'requires macOS Seatbelt')
    def test_xnu_hardening_gethostuuid_hid_and_claude_json_atomic_write(self):
        cfg = dict(channel.DEFAULTS, listen_port=45123, sandbox_profile='paranoid')
        project_permissions.install_for_guard(cfg=cfg)
        (self.home / 'ClaudeWorkspace').mkdir(exist_ok=True)
        (self.home / 'Desktop').mkdir(exist_ok=True)
        (self.home / 'Pictures').mkdir(exist_ok=True)
        net_sb = str(self.state_dir / 'guard-network.sb')
        proj_sb = str(self.state_dir / 'project-permissions.sb')

        profiles = [
            (ROOT / 'engine/profiles/claude_daily.sb', [
                '-D', f'HOME_DIR={self.home}', '-D', f'PROJECT_DIR={self.home}/ClaudeWorkspace',
                '-D', f'SCREENSHOT_DIR={self.home}/Desktop', '-D', f'NETWORK_RULES={net_sb}',
                '-D', f'PROJECT_RULES={proj_sb}',
            ]),
            (ROOT / 'engine/profiles/claude_strict.sb', [
                '-D', f'HOME_DIR={self.home}', '-D', f'PROJECT_DIR={self.home}/ClaudeWorkspace',
                '-D', f'SCREENSHOT_DIR={self.home}/Desktop', '-D', f'NETWORK_RULES={net_sb}',
                '-D', f'PROJECT_RULES={proj_sb}',
            ]),
            (ROOT / 'engine/profiles/claude_paranoid.sb', [
                '-D', f'HOME_DIR={self.home}', '-D', f'PROJECT_DIR={self.home}/ClaudeWorkspace',
                '-D', f'PROJECT_P1={self.home}', '-D', f'PROJECT_P2={self.home}', '-D', f'PROJECT_P3={self.home}',
                '-D', f'EXT_P1={self.home}', '-D', f'EXT_P2={self.home}', '-D', f'EXT_P3={self.home}',
                '-D', f'SCREENSHOT_DIR={self.home}/Desktop', '-D', f'NETWORK_RULES={net_sb}',
                '-D', f'PROJECT_RULES={proj_sb}',
            ]),
            (ROOT / 'daemon/profiles/claude_desktop.sb', [
                '-D', f'HOME_DIR={self.home}', '-D', f'SCREENSHOT_DIR={self.home}/Desktop',
                '-D', f'NETWORK_RULES={net_sb}', '-D', f'PROJECT_RULES={proj_sb}',
            ]),
            (ROOT / 'daemon/profiles/claude_updater.sb', ['-D', f'HOME_DIR={self.home}']),
        ]

        # 1) All 5 profiles block SYS_gethostuuid (142) with EPERM
        uuid_probe = (
            'import ctypes, errno; '
            'libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True); '
            'buf = ctypes.create_string_buffer(16); '
            'ts = ctypes.create_string_buffer(16); '
            'rc = libc.gethostuuid(buf, ts); '
            'err = ctypes.get_errno(); '
            'assert rc == -1 and err == errno.EPERM, (rc, err)'
        )
        # 2) All 5 profiles block IOHIDSystem HIDIdleTime property via direct IOKit C API
        hid_probe = (
            'import ctypes; '
            'iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit"); '
            'cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"); '
            'iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]; '
            'iokit.IOServiceMatching.restype = ctypes.c_void_p; '
            'iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint32, ctypes.c_void_p]; '
            'iokit.IOServiceGetMatchingService.restype = ctypes.c_uint32; '
            'iokit.IORegistryEntryCreateCFProperty.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]; '
            'iokit.IORegistryEntryCreateCFProperty.restype = ctypes.c_void_p; '
            'cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]; '
            'cf.CFStringCreateWithCString.restype = ctypes.c_void_p; '
            'svc = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOHIDSystem")); '
            'key = cf.CFStringCreateWithCString(None, b"HIDIdleTime", 0x08000100); '
            'prop = iokit.IORegistryEntryCreateCFProperty(svc, key, None, 0) if svc else None; '
            'assert not prop, f"HIDIdleTime leaked: {prop}"'
        )

        for sb_path, flags in profiles:
            with self.subTest(profile=sb_path.name):
                r_uuid = subprocess.run(
                    ['/usr/bin/sandbox-exec', *flags, '-f', str(sb_path), '--', sys.executable, '-I', '-B', '-c', uuid_probe],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r_uuid.returncode, 0, f'{sb_path.name} gethostuuid: {r_uuid.stderr}')

                r_hid = subprocess.run(
                    ['/usr/bin/sandbox-exec', *flags, '-f', str(sb_path), '--', sys.executable, '-I', '-B', '-c', hid_probe],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r_hid.returncode, 0, f'{sb_path.name} HIDIdleTime: {r_hid.stderr}')

        # 3) paranoid and desktop profiles allow atomic write ~/.claude.json.tmp.<pid>.<ts> -> ~/.claude.json
        atomic_probe = (
            'import os; h = os.environ["HOME"]; '
            'tmp = os.path.join(h, ".claude.json.tmp.12345.9999"); '
            'dst = os.path.join(h, ".claude.json"); '
            'open(tmp, "w", encoding="utf-8").write("{\\"oauthAccount\\":\\"ok\\"}"); '
            'os.replace(tmp, dst); '
            'assert "oauthAccount" in open(dst, encoding="utf-8").read()'
        )
        for sb_path, flags in (profiles[2], profiles[3]):
            with self.subTest(atomic_profile=sb_path.name):
                r_atom = subprocess.run(
                    ['/usr/bin/sandbox-exec', *flags, '-f', str(sb_path), '--', sys.executable, '-I', '-B', '-c', atomic_probe],
                    capture_output=True, text=True, timeout=10, env={'HOME': str(self.home), 'PATH': '/usr/bin:/bin'},
                )
                self.assertEqual(r_atom.returncode, 0, f'{sb_path.name} atomic .claude.json: {r_atom.stderr}')


if __name__ == '__main__':
    unittest.main()
