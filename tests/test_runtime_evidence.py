import asyncio
import importlib.util
import json
import os
import plistlib
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import channel
import runtime_evidence as evidence


class RuntimeEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.bundle = self.root / 'Fixture.app/Contents/Resources'
        self.bundle.mkdir(parents=True)
        self.plist = self.bundle.parent / 'Info.plist'
        self.plist.write_bytes(plistlib.dumps({'CFBundleIdentifier': evidence.BUNDLE_ID,
                                               'CFBundleShortVersionString': '4.2.1', 'CFBundleVersion': '421'}))
        for name in evidence.ENGINE_MODULES:
            (self.bundle / name).write_text('original ' + name)
        (self.bundle / 'daemon').mkdir()
        (self.bundle / 'daemon' / evidence.GUARD_SCRIPT).write_text('original guard')
        (self.bundle / 'profiles').mkdir()
        for level in ('daily', 'strict', 'paranoid'):
            (self.bundle / f'profiles/claude_{level}.sb').write_text('fixture IDE policy')
        (self.bundle / 'daemon/profiles').mkdir()
        for name in ('claude_desktop.sb', 'claude_updater.sb'):
            (self.bundle / 'daemon/profiles' / name).write_text('fixture ' + name)
        (self.bundle / 'daemon' / evidence.WRAPPER).write_text('#!/bin/sh\nexit 0\n')
        self.state = self.root / 'private state'
        self.installed = self.state / 'engine'
        self.daemon = self.state / 'daemon'
        self.core = SimpleNamespace(__file__=str(self.bundle / 'channel.py'), STATE_DIR=self.state,
                                    INSTALLED_ENGINE_DIR=self.installed, GUARD_DIR=self.state, GUARD_LABEL='test.guard',
                                    _bridge_running=Mock(return_value=(False, False, False, 0)),
                                    PLIST_LABEL='test.bridge', _standalone_pid=Mock(return_value=0),
                                    _launchd_pid=Mock(return_value=0), _ensure_private_dir=channel._ensure_private_dir,
                                    write_json=channel.write_json)

    def install(self):
        self.state.mkdir(mode=0o700)
        shutil.copytree(self.bundle, self.installed)
        shutil.copytree(self.bundle / 'daemon', self.daemon)
        wrapper = self.state / evidence.WRAPPER
        shutil.copyfile(self.daemon / evidence.WRAPPER, wrapper)
        wrapper.chmod(0o700)
        ns = time.time_ns()
        start = f'{ns // 1000000000}.{ns % 1000000000 // 1000:06d}'
        held = patch.object(evidence, 'process_start', return_value=start)
        self.start = held.start()
        self.addCleanup(held.stop)
        self.service = SimpleNamespace(**vars(self.core))
        self.service.__file__ = str(self.installed / 'channel.py')

    def report(self, **options):
        return {item['key']: item for item in evidence.rows(self.core, {}, **options)}

    def record(self, path, pid, identity):
        channel.write_json(path, dict(pid=pid, updated_at=int(time.time()), runtime=identity))

    def test_app_metadata_stopped_and_missing_are_read_only(self):
        result = self.report()
        self.assertIn('v4.2.1', result['runtime_app']['detail'])
        self.assertIn('421', result['runtime_app']['detail'])
        self.assertIn(evidence.BUNDLE_ID, result['runtime_app']['detail'])
        for key in ('runtime_guard_disk', 'runtime_engine_disk', 'runtime_ide_policy'):
            self.assertEqual(result[key]['label'], '未安装')
        for key in ('runtime_guard', 'runtime_bridge'):
            self.assertEqual(result[key]['state'], 'na')
        self.assertFalse(self.state.exists())
        self.plist.write_text('<?xml version="1.0"?><plist><dict>')
        self.assertEqual(self.report()['runtime_app']['label'], '未知')
        self.core.__file__ = str(self.root / 'checkout/engine/channel.py')
        self.assertEqual(self.report()['runtime_app']['label'], '源码 CLI')

    def test_dependency_update_on_disk_keeps_both_running_snapshots_old(self):
        self.install()
        self.core._bridge_running.return_value = True, True, False, 5012
        self.core._launchd_pid.return_value = 5013
        bridge = evidence.startup_identity(self.service)
        guard = evidence.startup_identity(self.service, self.daemon)
        self.assertNotEqual(bridge['digest'], guard['digest'])
        self.record(self.state / evidence.BRIDGE_RECORD, 5012, bridge)
        self.record(self.state / 'status.json', 5013, guard)
        for key in ('runtime_engine_disk', 'runtime_guard_disk', 'runtime_bridge', 'runtime_guard'):
            self.assertEqual(self.report()[key]['state'], 'ok')
        (self.bundle / 'mihomo.py').write_text('updated dependency')
        self.assertEqual(self.report()['runtime_engine_disk']['state'], 'warn')
        shutil.copyfile(self.bundle / 'mihomo.py', self.installed / 'mihomo.py')
        updated = self.report()
        for key, old in (('runtime_bridge', bridge), ('runtime_guard', guard)):
            self.assertEqual(updated[key]['state'], 'warn')
            self.assertIn(old['digest'][:12], updated[key]['detail'])
            self.assertIn('磁盘已更新', updated[key]['detail'])
        for key in ('runtime_engine_disk', 'runtime_guard_disk'):
            self.assertEqual(updated[key]['state'], 'ok')

    def test_persistent_cli_compares_running_guard_with_its_executed_copy(self):
        self.install()
        (self.installed / 'daemon' / evidence.GUARD_SCRIPT).write_text('unused staging copy')
        self.core.__file__ = self.service.__file__
        self.core._launchd_pid.return_value = 5013
        self.record(self.state / 'status.json', 5013, evidence.startup_identity(self.service, self.daemon))
        result = self.report()
        self.assertEqual(result['runtime_app']['label'], '已安装 CLI')
        self.assertEqual(result['runtime_engine_disk']['label'], '待比对')
        self.assertEqual(result['runtime_guard']['state'], 'ok')
        self.assertEqual(result['runtime_guard_disk']['state'], 'warn')

    def test_guard_resources_and_actual_executable_wrapper_are_required_on_disk(self):
        self.install()
        self.core._launchd_pid.side_effect = lambda label: 5013 if label == self.core.GUARD_LABEL else 0
        self.record(self.state / 'status.json', 5013, evidence.startup_identity(self.service, self.daemon))
        wrapper = self.state / evidence.WRAPPER
        files = [self.installed / 'profiles/claude_paranoid.sb', self.daemon / 'profiles/claude_desktop.sb',
                 self.daemon / 'profiles/claude_updater.sb', self.daemon / evidence.WRAPPER, wrapper]
        for file in files:
            with self.subTest(file=file.name):
                content, mode = file.read_bytes(), file.stat().st_mode
                file.unlink()
                self.assertEqual(self.report()['runtime_guard_disk']['state'], 'warn')
                file.write_bytes(content + b'# changed\n')
                file.chmod(mode)
                report = self.report()
                self.assertEqual(report['runtime_guard_disk']['state'], 'warn')
                self.assertEqual(report['runtime_guard']['state'], 'ok')
                file.write_bytes(content)
        wrapper.chmod(0o600)
        self.assertEqual(self.report()['runtime_guard_disk']['state'], 'warn')
        wrapper.chmod(0o700)
        self.assertEqual(self.report()['runtime_guard_disk']['state'], 'ok')

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin process ownership')
    def test_live_standalone_at_old_listener_survives_configured_port_change(self):
        get_start = evidence.process_start
        self.install()
        script = self.installed / 'channel.py'
        script.write_text('import socket, sys\ns = socket.socket()\ns.bind(("127.0.0.1", 0))\ns.listen()\n'
                          'print(s.getsockname()[1], flush=True)\nsys.stdin.readline()\n')
        with socket.socket() as unused, subprocess.Popen([sys.executable, '-I', '-B', '-S', str(script), '_serve'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as listener:
            unused.bind(('127.0.0.1', 0))
            old_port = int(listener.stdout.readline())
            cfg = dict(listen_host='127.0.0.1', listen_port=unused.getsockname()[1])
            self.assertNotEqual(old_port, cfg['listen_port'])
            pidfile = self.state / 'bridge.pid'
            pidfile.write_text(str(listener.pid))
            self.core._bridge_running = channel._bridge_running
            self.core._standalone_pid = channel._standalone_pid
            with patch.multiple(channel, INSTALLED_ENGINE_DIR=str(self.installed), PID_PATH=str(pidfile)), \
                    patch.object(evidence, 'process_start', get_start):
                def bridge():
                    return next(row for row in evidence.rows(self.core, cfg) if row['key'] == 'runtime_bridge')
                unknown = bridge()
                self.assertEqual(unknown['state'], 'warn')
                self.assertIn(str(listener.pid), unknown['detail'])
                self.assertIn('缺少', unknown['detail'])
                digest = evidence._digest(self.installed, evidence.ENGINE_MODULES)
                self.record(self.state / evidence.BRIDGE_RECORD, listener.pid,
                            {'start': get_start(listener.pid), 'digest': digest})
                row = bridge()
                self.assertEqual(row['label'], '监听待核对')
                self.assertIn(digest[:12], row['detail'])

    def test_launchd_pid_is_reported_when_endpoint_ownership_is_unknown(self):
        self.install()
        self.core._launchd_pid.side_effect = lambda label: 5012 if label == self.core.PLIST_LABEL else 0
        self.core._bridge_running.return_value = True, False, False, 0
        self.record(self.state / evidence.BRIDGE_RECORD, 5012, evidence.startup_identity(self.service))
        row = self.report()['runtime_bridge']
        self.assertEqual(row['state'], 'warn')
        self.assertIn('PID 5012', row['detail'])
        self.assertIn('监听', row['detail'])

    def test_old_reused_stale_or_unverified_pids_never_promote_disk_to_live(self):
        self.install()
        self.core._bridge_running.return_value = True, True, False, 5012
        path = self.state / evidence.BRIDGE_RECORD
        identity = evidence.startup_identity(self.service)
        now = int(time.time())
        good = dict(pid=5012, updated_at=now, runtime=identity)
        bad = [dict(good, pid=5014), dict(good, runtime={}), dict(good, updated_at=now-evidence.MAX_AGE-1),
               dict(good, updated_at=now+60), dict(good, runtime=dict(identity, start='1.000000')),
               dict(good, runtime=dict(identity, digest='fixture-secret'))]
        for record in bad:
            with self.subTest(record=record):
                channel.write_json(path, record)
                item = self.report()['runtime_bridge']
                self.assertEqual(item['label'], '未知')
                self.assertNotIn('fixture-secret', item['detail'])
        channel.write_json(path, good)
        path.chmod(0o644)
        self.assertEqual(self.report()['runtime_bridge']['label'], '未知')
        path.chmod(0o600)
        other = self.state / 'different-file'
        path.rename(other)
        path.symlink_to(other)
        self.assertEqual(self.report()['runtime_bridge']['label'], '未知')
        self.core._bridge_running.return_value = True, False, False, 0
        self.assertEqual(self.report()['runtime_bridge']['label'], '未知')
        self.core._bridge_running.return_value = False, False, False, 0
        self.assertEqual(self.report()['runtime_bridge']['state'], 'na')

    def test_bridge_heartbeat_reuses_startup_capture_and_stores_only_public_identity(self):
        self.install()
        written = []

        async def collect():
            ready = asyncio.Event()
            loop = asyncio.get_running_loop()
            def save(path, record):
                channel.write_json(path, record)
                written.append(record)
                loop.call_soon_threadsafe(ready.set)
            self.service.write_json = save
            async with evidence.bridge_heartbeat(self.service):
                await asyncio.wait_for(ready.wait(), 2)
                ready.clear()
                (self.installed / 'channel.py').write_text('changed after listener started')
                await asyncio.wait_for(ready.wait(), 2)

        with patch.object(evidence, 'HEARTBEAT_INTERVAL', .01), \
                patch.object(evidence, 'startup_identity', wraps=evidence.startup_identity) as capture:
            asyncio.run(collect())
            capture.assert_called_once_with(self.service)
        self.assertEqual(written[0]['runtime'], written[-1]['runtime'])
        self.assertEqual(set(written[-1]), {'pid', 'updated_at', 'runtime'})
        self.assertEqual(set(written[-1]['runtime']), {'start', 'digest'})
        self.assertEqual(stat.S_IMODE((self.state / evidence.BRIDGE_RECORD).stat().st_mode), 0o600)

    def test_slow_heartbeat_allows_forwarding_and_keeps_only_one_write_outstanding(self):
        self.install()
        async def exercise():
            loop = asyncio.get_running_loop()
            started = asyncio.Event()
            release = threading.Event()
            calls = []
            def slow_write(*args):
                calls.append(threading.get_ident())
                loop.call_soon_threadsafe(started.set)
                release.wait(2)
            self.service.write_json = slow_write
            async with evidence.bridge_heartbeat(self.service):
                try:
                    await asyncio.wait_for(started.wait(), 2)
                    await asyncio.sleep(.03)
                    self.assertEqual(len(calls), 1)
                    self.assertNotEqual(calls[0], threading.get_ident())
                finally:
                    release.set()
        with patch.object(evidence, 'HEARTBEAT_INTERVAL', .001):
            asyncio.run(exercise())

    def test_guard_publishes_its_startup_snapshot_on_lock_and_unlock(self):
        self.install()
        file = Path(__file__).resolve().parents[1] / 'daemon' / evidence.GUARD_SCRIPT
        spec = importlib.util.spec_from_file_location('guard_fixture_for_evidence', file)
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        path = self.state / 'status.json'
        reports = []
        def once(_):
            reports.append(json.loads(path.read_bytes()))
            (self.daemon / evidence.GUARD_SCRIPT).write_text('replacement script')
            guard.write_status(True, '')
            reports.append(json.loads(path.read_bytes()))
            return True, '', ''
        with patch.multiple(guard, DRY_RUN=False, GUARD_DIR=self.state, STATUS_PATH=path,
                            HERE=self.daemon, LOCK_FLAG=self.state / 'lock.flag'), \
                patch.object(guard.core, '__file__', self.service.__file__), patch.object(guard.signal, 'signal'), \
                patch.object(guard.sys, 'argv', ['guard', '--once']), patch.object(guard, 'enforce_policy', once), \
                patch('builtins.print'):
            self.assertEqual(guard.main(), 0)
        self.assertEqual([r['unlocked'] for r in reports], [False, True])
        self.assertEqual(reports[0]['runtime'], reports[1]['runtime'])
        self.assertEqual(set(reports[0]['runtime']), {'start', 'digest'})
        self.assertEqual(reports[0]['pid'], os.getpid())

    def test_effective_disk_policy_requires_installed_snapshot_and_managed_match(self):
        self.install()
        (self.state / 'claude_code_ide.sb').write_text('fixture policy')
        source = dict(key='policy_source', state='ok', installed=True)
        base = dict(key='policy_base', state='ok')
        managed = dict(key='policy_managed', state='ok')
        def label():
            return self.report(policy_rows=[source, base, managed])['runtime_ide_policy']['label']
        self.assertEqual(label(), '一致')
        managed['state'] = 'warn'
        self.assertEqual(label(), '待核对')
        source['installed'] = False
        self.assertEqual(label(), '未知')

    def test_concurrent_replacement_or_symlink_is_not_a_startup_snapshot(self):
        self.install()
        self.start.return_value = '1.000000'
        self.assertEqual(evidence.startup_identity(self.service), {})
        path = self.installed / 'channel.py'
        path.unlink()
        path.symlink_to(self.bundle / 'channel.py')
        self.assertEqual(self.report()['runtime_engine_disk']['label'], '待刷新')

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin libproc')
    def test_kernel_start_identifies_current_macos_process(self):
        start = evidence.process_start(os.getpid())
        self.assertRegex(start, r'^\d+\.\d{6}$')
        self.assertEqual(evidence.process_start(os.getpid()), start)
        self.assertEqual(evidence.process_start(-1), '')
