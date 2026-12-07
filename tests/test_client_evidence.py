import asyncio
import json
import os
import stat
import struct
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import channel
import client_evidence as evidence


class ClientEvidence(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(channel, STATE_DIR=str(self.root), GUARD_DIR=str(self.root),
                                          HOME=str(self.root)))
        self.start = stack.enter_context(patch.object(evidence.runtime_evidence, 'process_start', return_value='20.000012'))
        self.running = stack.enter_context(patch.object(channel, '_bridge_running', return_value=(True, True, False, os.getpid())))
        self.health = stack.enter_context(patch.object(channel, 'fresh_state', return_value={'ok': True}))
        self.lock = stack.enter_context(patch.object(channel, 'forced_lock', return_value=''))
        self.clock = stack.enter_context(patch.object(evidence.time, 'time', return_value=1000))
        self.cfg = dict(channel.DEFAULTS, bound_node='private-node', bound_ip='192.0.2.9')
        self.client = (45, ('127.0.0.1', 50501), ('127.0.0.1', 10808))
        self.chrome_helper = ('/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/'
                              'Versions/123.0.0.1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper')

    def test_argv_uses_exact_unambiguous_process_switch_without_environment(self):
        wanted = {b'--user-data-dir': b'/private/tmp/profile containing spaces'}
        switch = next(iter(wanted)) + b'=' + next(iter(wanted.values()))
        for args, env, matches in [([switch], [], True), ([switch + b'-other'], [], False),
                                   ([switch, switch], [], False), ([b'--', switch], [], False),
                                   ([b'https://invalid/?' + switch], [], False), ([], [switch], False),
                                   ([b'--user-data-dir', b'/different', switch], [], False)]:
            argv = [b'Google Chrome'] + args
            data = bytearray(struct.pack('=i', len(argv)) + b'/executable\0\0' + b'\0'.join(argv + env) + b'\0')
            with self.subTest(args=args, env=env):
                self.assertEqual(evidence._switches_match(data, len(data), wanted), matches)

    def classify(self, path, parent_path='', network=True, profile=True, signed=True, owner=45):
        def switches(pid, expected):
            if b'--user-data-dir' in expected:
                self.assertEqual(expected[b'--user-data-dir'], os.fsencode(self.root / 'claude-web-profile'))
                return profile
            self.assertEqual(expected, evidence._NETWORK_SERVICE)
            return network
        with patch.object(evidence.mihomo, '_process_path', side_effect={45: path, 44: parent_path}.__getitem__), \
                patch.object(evidence, '_parent', return_value=44), patch.object(evidence, '_signed', return_value=signed), \
                patch.object(evidence, '_has_switches', side_effect=switches), \
                patch.object(channel, '_same_user_client_pid', return_value=owner):
            return evidence.identify(channel, self.client, set())

    def test_kernel_executable_signature_profile_and_socket_gate_attribution(self):
        self.assertEqual(self.classify(evidence._CHROME), 'chrome')
        self.assertEqual(self.classify(self.chrome_helper, evidence._CHROME), 'chrome')
        aperitif = self.chrome_helper.replace('Google Chrome Helper', 'Google Chrome Helper (Aperitif)')
        self.assertEqual(self.classify(aperitif, evidence._CHROME), 'chrome')
        self.assertEqual(self.classify(evidence._DESKTOP_HELPER, evidence._DESKTOP), 'desktop')
        self.assertEqual(self.classify(evidence._DESKTOP), 'desktop')
        cli = '/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe'
        self.assertEqual(self.classify(cli), 'code')
        ide = self.root / '.vscode/extensions/anthropic.claude-code-2.1.0-darwin-arm64/resources/native-binary/claude'
        self.assertEqual(self.classify(str(ide)), 'code')
        for path in ('/usr/bin/curl', '/opt/homebrew/bin/node', '/tmp/claude', cli + '-fake',
                     '/tmp' + evidence._DESKTOP, self.chrome_helper.replace('Helpers/', 'Unrelated/'),
                     str(ide).replace('resources/native-binary', 'resources/other')):
            self.assertIsNone(self.classify(path))
        self.assertIsNone(self.classify(self.chrome_helper, evidence._CHROME, profile=False))
        self.assertIsNone(self.classify(self.chrome_helper, evidence._CHROME, network=False))
        self.assertIsNone(self.classify(self.chrome_helper, '/tmp/Chrome'))
        self.assertIsNone(self.classify(evidence._DESKTOP_HELPER, evidence._CHROME))
        self.assertIsNone(self.classify(cli, signed=False))
        self.assertIsNone(self.classify(cli, owner=46))

    def test_rows_bind_to_cfg_actual_listener_start_and_fresh_time(self):
        session = evidence.Session(channel)
        session.observe('chrome', self.cfg)
        states = lambda cfg: [r['state'] for r in evidence.rows(channel, cfg)]
        self.assertEqual(states(self.cfg), ['na', 'ok', 'na'])
        path = self.root / 'client-chrome.json'
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        record = json.loads(path.read_text())
        self.assertEqual(set(record), {'version', 'current', 'pid', 'start', 'binding', 'at'})
        for text in ('private-node', self.cfg['bound_ip'], 'claude.ai', '127.0.0.1', str(self.root)):
            self.assertNotIn(text, path.read_text())
        self.clock.return_value += 2
        session.observe('chrome', self.cfg)
        self.assertEqual(json.loads(path.read_text()), record)
        for k in ('listen_port', 'upstream_port', 'bound_ip', 'bound_node', 'controller_endpoint'):
            self.assertEqual(states(dict(self.cfg, **{k: 'changed'})), ['na'] * 3)
        for now in (999, 1301):
            self.clock.return_value = now
            self.assertEqual(states(self.cfg), ['na'] * 3)
        self.clock.return_value = 1010
        self.start.return_value = '20.000013'
        self.assertEqual(states(self.cfg), ['na'] * 3)
        self.start.return_value = '20.000012'
        self.running.return_value = (True, False, False, 0)
        self.assertEqual(states(self.cfg), ['na'] * 3)
        self.running.return_value = (True, True, True, os.getpid())
        self.lock.return_value = 'locked'
        self.assertEqual(states(self.cfg), ['na'] * 3)
        self.lock.return_value = ''
        self.health.return_value = None
        self.assertEqual(states(self.cfg), ['na'] * 3)
        self.health.return_value = {'ok': True}
        session.invalidate()
        item = evidence.rows(channel, self.cfg)[1]
        self.assertEqual((item['state'], item['label']), ('na', '历史记录'))
        session.observe('code', self.cfg)
        self.assertEqual(states(self.cfg), ['ok', 'na', 'na'])
        session.observe('chrome', self.cfg)
        self.assertEqual(states(self.cfg), ['ok', 'ok', 'na'])

    def test_corrupt_or_redirected_record_never_claims_a_client(self):
        path = self.root / 'client-code.json'
        path.write_bytes(b'junk')
        path.chmod(0o600)
        (self.root / 'client-desktop.json').symlink_to(path)
        self.assertEqual([r['state'] for r in evidence.rows(channel, self.cfg)], ['warn', 'na', 'warn'])
        self.running.assert_not_called()

    def test_background_jobs_are_bounded_and_cannot_publish_after_invalidation(self):
        async def run():
            session = evidence.Session(channel)
            state = {'ok': True, 'cfg': self.cfg}
            with patch.object(channel, 'STATE', state), patch.object(evidence, 'identify', return_value='code'):
                for _ in range(10):
                    session.schedule(self.client, self.cfg)
                self.assertEqual(len(session.pending), 4)
                session.invalidate()
                await asyncio.gather(*session.pending)
                self.assertFalse(session.records)
                session.schedule(self.client, self.cfg)
                state['cfg'] = dict(self.cfg)
                await asyncio.gather(*session.pending)
                self.assertFalse(session.records)
        asyncio.run(run())

    def test_unknown_socket_ownership_closes_connection_before_protocol_dispatch(self):
        async def run():
            reader = Mock(read=AsyncMock(return_value=b'\x05'))
            writer = Mock()
            writer.get_extra_info.side_effect = [self.client[1], self.client[2]]
            with patch.object(channel, '_same_user_client_pid', return_value=0), \
                    patch.object(channel, 'handle_socks5', AsyncMock()) as socks, \
                    patch.object(channel, 'handle_http', AsyncMock()) as http:
                await channel.handle_conn(self.cfg, reader, writer, asyncio.Semaphore(1))
                socks.assert_not_awaited()
                http.assert_not_awaited()
                writer.close.assert_called_once()
        asyncio.run(run())

    def test_record_only_after_route_and_upstream_reply_for_specific_service_tunnel(self):
        async def dial(host, port, fail, recognized):
            order = []
            writer = Mock()
            session = evidence.Session(channel)
            writer.get_extra_info.return_value = ('127.0.0.1', 50999)
            def step(name):
                order.append(name)
                if name == fail:
                    raise ValueError('rejected')
            def identity(core, client, skipped):
                self.assertEqual(client, self.client)
                step('identify')
                return recognized
            state = {'ok': True, 'cfg': self.cfg, 'tunnels': set(), 'client_evidence': session}
            with patch.object(channel, 'STATE', state), patch.object(channel, '_pre_dial_check'), \
                    patch.object(channel.asyncio, 'open_connection', AsyncMock(return_value=(Mock(), writer))), \
                    patch.object(channel, '_socks_send_connect', AsyncMock()), \
                    patch.object(channel, 'check_proxy_chain', side_effect=lambda *a, **kw: step('route')), \
                    patch.object(channel, '_socks_read_reply', AsyncMock(side_effect=lambda *a: step('reply'))), \
                    patch.object(evidence, 'identify', side_effect=identity), \
                    patch.object(session, 'observe', side_effect=lambda *args: step('record')):
                if fail:
                    with self.assertRaises(ValueError):
                        await channel.upstream_dial(self.cfg, host, port, self.client)
                else:
                    await channel.upstream_dial(self.cfg, host, port, self.client)
                    self.assertEqual(order, ['route', 'reply'])
                    await asyncio.gather(*session.pending)
            return order
        for host in ('claude.ai', 'API.ANTHROPIC.COM.'):
            self.assertEqual(asyncio.run(dial(host, 443, None, 'desktop')), ['route', 'reply', 'identify', 'record'])
        self.assertEqual(asyncio.run(dial('claude.ai', 443, 'route', 'chrome')), ['route'])
        self.assertEqual(asyncio.run(dial('claude.ai', 443, 'reply', 'code')), ['route', 'reply'])
        self.assertEqual(asyncio.run(dial('claude.ai', 443, None, None)), ['route', 'reply', 'identify'])
        for host, port in (('unrelated.test', 443), ('claude.ai.invalid', 443), ('claude.ai', 80), ('127.0.0.1', 443)):
            self.assertEqual(asyncio.run(dial(host, port, None, 'chrome')), ['route', 'reply'])
