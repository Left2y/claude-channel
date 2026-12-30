"""v3.51 security hardening, CFLocale alignment, IP GeoIP TZ, auto-follow & umber-finch inspection tests."""
import ctypes
import errno
import importlib.util
import io
import json
import os
import plistlib
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import channel
import client_evidence
import project_permissions as permissions


class V351Tests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / 'home'
        self.project = self.home / 'Desktop/v351_proj'
        self.project.mkdir(parents=True)
        self.state = self.home / '.local/share/claude-channel'
        self.state.mkdir(parents=True)
        self.config = self.root / 'config.json'
        stack.enter_context(patch.dict(os.environ, HOME=str(self.home), CLAUDE_GUARD_DRYRUN='0',
                                      CLAUDE_CHANNEL_CONFIG=str(self.config), CLAUDE_CHANNEL_STATE=str(self.state)))
        stack.enter_context(patch.multiple(permissions, HOME=self.home, GUARD_DIR=self.state))
        stack.enter_context(patch.multiple(channel, HOME=str(self.home), GUARD_DIR=str(self.state),
                                           STATE_DIR=str(self.state), CFG_PATH=str(self.config),
                                           STATE_PATH=str(self.state / 'state.json')))

    @unittest.skipUnless(sys.platform == 'darwin', 'requires Seatbelt')
    def test_all_five_sandbox_profiles_block_tcp_udp_pcblist_and_allow_proxy_socket(self):
        repo_root = Path(__file__).resolve().parents[1]
        profiles = [
            repo_root / 'engine/profiles/claude_daily.sb',
            repo_root / 'engine/profiles/claude_strict.sb',
            repo_root / 'engine/profiles/claude_paranoid.sb',
            repo_root / 'daemon/profiles/claude_desktop.sb',
            repo_root / 'daemon/profiles/claude_updater.sb',
        ]
        probe = """import ctypes, errno, json, socket, sys
libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
out = {}
for mib in ('net.inet.tcp.pcblist_n', 'net.inet.tcp.pcblist64', 'net.inet.udp.pcblist_n'):
    sz = ctypes.c_size_t(0)
    ctypes.set_errno(0)
    rc = libc.sysctlbyname(mib.encode('ascii'), None, ctypes.byref(sz), None, 0)
    out[mib] = [rc, ctypes.get_errno()]
port = int(sys.argv[1])
if port > 0:
    with socket.socket() as sock:
        out['proxy_connect'] = sock.connect_ex(('127.0.0.1', port))
print(json.dumps(out))
"""
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            proxy_port = listener.getsockname()[1]
            for profile in profiles:
                with self.subTest(profile=profile.name):
                    rendered = self.state / f'pcb_{profile.name}'
                    if profile.name in ('claude_paranoid.sb', 'claude_desktop.sb'):
                        rendered.write_text(permissions.guard_profile_text(profile))
                    else:
                        rendered.write_text(profile.read_text(encoding='utf-8'))
                    if profile.name == 'claude_updater.sb':
                        py_real = Path(sys.executable).resolve()
                        cmd = ['/usr/bin/sandbox-exec', '-f', str(rendered), '-D', f'HOME_DIR={self.home}',
                               '--', str(py_real), '-IBS', '-c', probe, '0']
                    else:
                        cmd = permissions.sandbox_args(rendered, self.project, proxy_port=proxy_port,
                                                       executable=sys.executable)
                        cmd.extend(['--', sys.executable, '-IBS', '-c', probe, str(proxy_port)])
                    res = subprocess.run(cmd, cwd=self.project, capture_output=True, text=True, timeout=10)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    data = json.loads(res.stdout)
                    for mib in ('net.inet.tcp.pcblist_n', 'net.inet.tcp.pcblist64', 'net.inet.udp.pcblist_n'):
                        self.assertEqual(data[mib][0], -1, f'{profile.name} {mib}')
                        self.assertEqual(data[mib][1], errno.EPERM, f'{profile.name} {mib}')
                    if profile.name != 'claude_updater.sb':
                        self.assertEqual(data['proxy_connect'], 0, profile.name)

    @unittest.skipUnless(sys.platform == 'darwin', 'requires CoreFoundation')
    def test_apple_locale_args_align_cflocale_in_subprocess(self):
        self.assertEqual(
            channel._apple_locale_args('en_US.UTF-8'),
            ['--lang=en-US', '-AppleLocale', 'en_US', '-AppleLanguages', '(en-US)'],
        )
        self.assertEqual(
            channel._apple_locale_args('en_GB.UTF-8'),
            ['--lang=en-GB', '-AppleLocale', 'en_GB', '-AppleLanguages', '(en-GB)'],
        )
        self.assertEqual(
            channel._apple_locale_args('bad!locale'),
            ['--lang=en-US', '-AppleLocale', 'en_US', '-AppleLanguages', '(en-US)'],
        )
        cf_probe = """import ctypes, json
cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
cf.CFLocaleCopyCurrent.restype = ctypes.c_void_p
cf.CFLocaleGetIdentifier.argtypes = [ctypes.c_void_p]
cf.CFLocaleGetIdentifier.restype = ctypes.c_void_p
cf.CFLocaleGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
cf.CFLocaleGetValue.restype = ctypes.c_void_p
cf.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
cf.CFStringGetCString.restype = ctypes.c_bool
cf.CFRelease.argtypes = [ctypes.c_void_p]
k_country = ctypes.c_void_p.in_dll(cf, 'kCFLocaleCountryCode')
def to_str(ref):
    buf = ctypes.create_string_buffer(128)
    assert cf.CFStringGetCString(ref, buf, 128, 0x08000100)
    return buf.value.decode('utf-8')
loc = cf.CFLocaleCopyCurrent()
try:
    ident = to_str(cf.CFLocaleGetIdentifier(loc))
    country = to_str(cf.CFLocaleGetValue(loc, k_country))
    print(json.dumps({'id': ident, 'country': country}))
finally:
    cf.CFRelease(loc)
"""
        args = channel._apple_locale_args('en_US.UTF-8')
        # Pass -AppleLocale / -AppleLanguages as process argv via Swift-free python3 -c ... <args>.
        env = dict(os.environ, LANG='en_US.UTF-8', LC_ALL='en_US.UTF-8')
        res = subprocess.run([sys.executable, '-IBS', '-c', cf_probe, *args],
                             capture_output=True, text=True, env=env, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data['id'], 'en_US')
        self.assertEqual(data['country'], 'US')

    def test_geoip_tz_cache_priority_and_silent_fallback(self):
        cfg = dict(channel.DEFAULTS, bound_node='US-ATT', tz='America/New_York', tz_mode='auto')
        # 1. Verified ipinfo.io lookup caches per IP and avoids repeat calls.
        fake_reply = Mock(status=200)
        fake_reply.read.return_value = json.dumps({
            'ip': '8.8.8.8', 'timezone': 'America/Chicago', 'org': 'AS7018 AT&T Services'
        }).encode('utf-8')
        fake_conn = Mock()
        fake_conn.getresponse.return_value = fake_reply
        with patch.object(channel, 'VerifiedHTTPSConnection', return_value=fake_conn) as conn_cls:
            first = channel.lookup_ip_geo(cfg, '8.8.8.8')
            second = channel.lookup_ip_geo(cfg, '8.8.8.8')
        self.assertEqual(first['tz'], 'America/Chicago')
        self.assertFalse(first['cached'])
        self.assertEqual(second['tz'], 'America/Chicago')
        self.assertTrue(second['cached'])
        conn_cls.assert_called_once()

        # 2. Failed ipinfo.io lookup degrades silently without failing verify().
        with patch.object(channel, 'VerifiedHTTPSConnection', side_effect=OSError('timeout')):
            self.assertEqual(channel.lookup_ip_geo(cfg, '1.1.1.1'), {})

        # 3. resolve_tz prioritizes ip_tz > colo_tz > saved_tz.
        st_both = {'ok': True, 'group': 'Claude', 'node': 'US-ATT', 'colo': 'LAX', 'ip_tz': 'America/Chicago'}
        info_ip = channel.resolve_tz(cfg, state=st_both)
        self.assertEqual(info_ip['tz'], 'America/Chicago')
        self.assertEqual(info_ip['tz_source'], 'ip')
        self.assertFalse(info_ip['tz_mismatch'])

        st_colo = {'ok': True, 'group': 'Claude', 'node': 'US-ATT', 'colo': 'LAX', 'ip_tz': ''}
        info_colo = channel.resolve_tz(cfg, state=st_colo)
        self.assertEqual(info_colo['tz'], 'America/Los_Angeles')
        self.assertEqual(info_colo['tz_source'], 'colo')

        # Manual mode mismatch checks ip_tz first.
        cfg_manual = dict(cfg, tz_mode='manual', tz='America/Los_Angeles')
        info_mismatch = channel.resolve_tz(cfg_manual, state=st_both)
        self.assertTrue(info_mismatch['tz_mismatch'])
        self.assertEqual(info_mismatch['inferred_tz'], 'America/Chicago')

        # All expanded COLO_TZ_MAP entries are valid IANA zones.
        for tz in channel.COLO_TZ_MAP.values():
            self.assertTrue(channel.is_valid_tz(tz), tz)

    def test_follow_group_switch_safe_follow_fail_closed_and_instant_sync(self):
        cfg = dict(channel.DEFAULTS, bound_node='America 1 | ATT', bound_ip='192.0.2.1',
                   listen_port=45123, tz='America/New_York', tz_mode='auto', follow_group_switch=True)
        self.config.write_text(json.dumps(cfg))

        # Recommended node matching covers expanded US residential carriers & US-PC-Elite, rejects generic DC/non-US.
        for good in ('美国家宽 01', 'US-PC-Elite', 'America 2 | Verizon', 'America | Comcast', 'US | Xfinity',
                     'US Spectrum Residential', 'America 3 | 洛杉矶家宽'):
            self.assertTrue(channel.is_recommended_node(cfg, good), good)
        for bad in ('US-DC-01', 'JP1 Tokyo', 'HK 01', 'DIRECT', 'REJECT', 'DE1 Frankfurt'):
            self.assertFalse(channel.is_recommended_node(cfg, bad), bad)

        # Generic datacenter node is refused (fail-closed) even when follow_group_switch is True.
        with patch.object(channel, 'verify') as mock_verify:
            self.assertIsNone(channel.try_follow_group_switch(cfg, 'US-DC-01'))
            mock_verify.assert_not_called()

        # Disabled follow_group_switch refuses even a valid US residential node.
        with patch.object(channel, 'verify') as mock_verify:
            self.assertIsNone(channel.try_follow_group_switch(dict(cfg, follow_group_switch=False), 'America 2 | Verizon'))
            mock_verify.assert_not_called()

        # Post-reset IP collision refuses auto-follow.
        colliding = {'ok': True, 'group': 'Claude', 'node': 'America 2 | Verizon', 'ip': '192.0.2.2',
                     'loc': 'US', 'colo': 'LAX', 'ip_tz': 'America/Los_Angeles', 'effective_tz': 'America/Los_Angeles',
                     'post_reset_ip_collision': True, 'checks': [], 'reasons': []}
        with patch.object(channel, 'verify', return_value=colliding):
            self.assertIsNone(channel.try_follow_group_switch(cfg, 'America 2 | Verizon'))

        # Compliant US residential node auto-follows, clears stale bound_ip, syncs channel_config & settings.json.
        (self.state / 'channel_config.json').write_text(json.dumps({'listen_port': 45123, 'target_timezone': 'America/New_York'}))
        settings_path = self.home / '.claude/settings.json'
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(json.dumps({'env': {'HTTP_PROXY': 'http://127.0.0.1:45123', 'KEEP': 'yes'}}))
        (self.state / 'originals').mkdir(parents=True, exist_ok=True)
        (self.state / 'originals/settings.json').write_text(json.dumps({
            str(settings_path): {'HTTP_PROXY': {'applied': 'http://127.0.0.1:45123'}}
        }))
        ok_res = {'ok': True, 'group': 'Claude', 'node': 'America 2 | Verizon', 'ip': '192.0.2.9',
                  'loc': 'US', 'colo': 'LAX', 'ip_tz': 'America/Los_Angeles', 'effective_tz': 'America/Los_Angeles',
                  'post_reset_ip_collision': False, 'checks': [], 'reasons': []}
        with patch.object(channel, 'verify', return_value=ok_res), \
                patch.object(channel, 'group_now', return_value='America 2 | Verizon'):
            followed = channel.try_follow_group_switch(cfg, 'America 2 | Verizon')
        self.assertIsNotNone(followed)
        saved_cfg, _ = followed
        self.assertEqual(saved_cfg['bound_node'], 'America 2 | Verizon')
        self.assertNotIn('bound_ip', saved_cfg)
        self.assertEqual(json.loads((self.state / 'channel_config.json').read_text())['target_timezone'],
                         'America/Los_Angeles')
        env_after = json.loads(settings_path.read_text())['env']
        self.assertEqual(env_after['TZ'], 'America/Los_Angeles')
        self.assertEqual(env_after['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'], '1')
        self.assertEqual(env_after['KEEP'], 'yes')

        # CLI follow-switch toggle works.
        with patch.object(sys, 'argv', ['channel.py', 'follow-switch', 'off']):
            self.assertEqual(channel.main(), 0)
        self.assertFalse(json.loads(self.config.read_text())['follow_group_switch'])
        with patch.object(sys, 'argv', ['channel.py', 'follow-switch', 'on']):
            self.assertEqual(channel.main(), 0)
        self.assertTrue(json.loads(self.config.read_text())['follow_group_switch'])

        # Desktop restart detection catches TZ drift.
        with patch.object(client_evidence.runtime_evidence, 'process_start', return_value='3.03'), \
                patch.object(client_evidence.mihomo, '_process_path', return_value=client_evidence._DESKTOP):
            client_evidence.record_desktop(channel, 800, 'America/New_York', 45123)
            self.assertTrue(client_evidence.desktop_restart_required(channel, saved_cfg))
            client_evidence.record_desktop(channel, 800, 'America/Los_Angeles', 45123)
            self.assertFalse(client_evidence.desktop_restart_required(channel, saved_cfg))

    def test_nonessential_traffic_env_and_clean_restore(self):
        repo_root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location('guard_v351_test', repo_root / 'daemon/claude_ip_guard.py')
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)

        settings_path = self.home / '.claude/settings.json'
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(json.dumps({'env': {'USER_KEEP': 'ok'}}))
        cfg = dict(channel.DEFAULTS, listen_port=45123, tz='America/New_York', tz_mode='manual')
        with patch.multiple(guard, HOME=self.home, GUARD_DIR=self.state, WRAPPER=self.state / 'w.sh'), \
                patch.multiple(guard.core, HOME=str(self.home), GUARD_DIR=str(self.state),
                               STATE_DIR=str(self.state), _CLI_WRAPPER_LOCATIONS=()):
            guard.enforce_wrappers(cfg)
            applied = json.loads(settings_path.read_text())['env']
            self.assertEqual(applied['CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'], '1')
            self.assertEqual(applied['DISABLE_TELEMETRY'], '1')
            guard.core._restore_settings_env(cfg)
            restored = json.loads(settings_path.read_text())['env']
            self.assertEqual(restored, {'USER_KEEP': 'ok'})

    def test_desktop_client_umber_finch_readonly_inspection(self):
        # Missing app -> na
        missing = channel.desktop_client_check(str(self.root / 'NoClaude.app'))
        self.assertEqual(missing['state'], 'na')

        def make_app(name, version, header_json):
            app = self.root / name
            (app / 'Contents/Resources').mkdir(parents=True)
            (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({
                'CFBundleShortVersionString': version,
                'CFBundleVersion': version,
            }))
            header_bytes = json.dumps(header_json).encode('utf-8')
            lead = struct.pack('<IIII', 4, len(header_bytes) + 8, len(header_bytes) + 4, len(header_bytes))
            asar = app / 'Contents/Resources/app.asar'
            asar.write_bytes(lead + header_bytes + b'PAYLOAD')
            return app, asar

        clean_app, _ = make_app('CleanClaude.app', '20.3155.2', {'files': {'index.js': {'size': 10}}})
        res_ok = channel.desktop_client_check(str(clean_app))
        self.assertEqual(res_ok['state'], 'ok')
        self.assertIn('20.3155.2', res_ok['detail'])

        warn_app, asar = make_app('OldClaude.app', '1.1.0', {'files': {'umber-finch.bin': {'size': 99}}})
        before = asar.read_bytes()
        res_warn = channel.desktop_client_check(str(warn_app))
        self.assertEqual(res_warn['state'], 'warn')
        self.assertIn('umber-finch.bin', res_warn['detail'])
        self.assertIn('20.3155.2+', res_warn['detail'])
        self.assertEqual(asar.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
