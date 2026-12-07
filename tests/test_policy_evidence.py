import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import policy_evidence as evidence
import project_permissions as permissions


class PolicyEvidenceTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.guard = self.home / '.local/share/claude-channel'
        self.guard.mkdir(parents=True)
        self.project = self.home / 'sample'
        self.project.mkdir()
        self.other_project = self.home / 'another'
        self.bundle = Path(__file__).resolve().parents[1] / 'engine/profiles/claude_paranoid.sb'
        for name in ('Documents', 'Downloads', '.config/alma/claude-channel'):
            (self.home / name).mkdir(parents=True)
        (self.home / '.config/alma/claude-channel/config.json').touch()
        self.profile = self.guard / permissions.PROFILE_NAME
        self.core = SimpleNamespace(HOME=self.home, GUARD_DIR=self.guard, PROFILE_DIR=self.bundle.parent,
                                    CFG_PATH=self.home / '.config/alma/claude-channel/config.json')
        self.cfg = {'listen_port': 10808}
        for change in (patch.multiple(permissions, HOME=self.home, GUARD_DIR=self.guard),
                       patch.dict(os.environ, {'CLAUDE_CHANNEL_CONFIG': str(self.core.CFG_PATH)})):
            change.start()
            self.addCleanup(change.stop)

    def install(self, extra=''):
        self.profile.write_text(permissions.guard_profile_text(self.bundle) + extra, encoding='utf-8')
        permissions._attach(self.profile, cfg=self.cfg)

    def static(self):
        return {row['key']: row for row in evidence.profile_rows(self.core, self.cfg, self.project)}

    def test_shipped_fallback_and_hash(self):
        items = self.static()
        self.assertIn('源码 CLI', items['policy_source']['detail'])
        self.assertIs(items['policy_source']['installed'], False)
        self.assertIn(hashlib.sha256(self.bundle.read_bytes()).hexdigest(), items['policy_source']['detail'])
        self.assertEqual(items['policy_base']['state'], 'ok')
        self.assertEqual(items['policy_managed']['state'], 'ok')

    def test_renderer_and_other_projects_managed_grants_do_not_change_base(self):
        self.install()
        entry = dict(permissions._blank(self.other_project), ego=True)
        permissions._write_projects({str(self.other_project): entry}, self.cfg)
        items = self.static()
        self.assertEqual(items['policy_base']['state'], 'ok')
        self.assertEqual(items['policy_managed']['state'], 'ok')
        self.assertIn('所选项目无授权记录', items['policy_managed']['detail'])
        self.assertIn(str(self.profile), items['policy_source']['detail'])
        self.assertIs(items['policy_source']['installed'], True)
        managed = items['policy_managed']['detail']
        self.assertNotIn('SHA-256', managed)
        self.assertNotIn(str(self.other_project), managed)

    def test_daily_and_strict_use_only_their_own_engine_profile(self):
        self.install()
        for level in ('daily', 'strict'):
            with self.subTest(level=level), patch.object(evidence, '_query', return_value=([[0, 0]] * 5, '')) as query:
                items = {r['key']: r for r in evidence.rows(self.core, self.cfg, self.project, profile=level)}
                query.assert_called_once()
                self.assertEqual(query.call_args.args[0], self.bundle.with_name('claude_' + level + '.sb'))
                self.assertIs(items['policy_source']['installed'], False)
                self.assertEqual(items['policy_managed']['state'], 'ok')
                for key in ('policy_config', 'policy_guard'):
                    self.assertEqual(items[key]['state'], 'warn')
                    self.assertEqual(items[key]['current'], items[key]['baseline'])

    def test_engine_baseline_labels_follow_resource_directory(self):
        for engine, label in [(self.guard / 'engine', '持久化 CLI 副本'),
                              (self.home / 'Example.app/Contents/Resources', '当前 App 包')]:
            with self.subTest(label=label):
                profiles = engine / 'profiles'
                profiles.mkdir(parents=True)
                (profiles / 'claude_strict.sb').write_text('(version 1)\n')
                self.core.PROFILE_DIR = profiles
                source = evidence.profile_rows(self.core, self.cfg, None, profile='strict')[0]
                self.assertIn(label, source['detail'])
                self.assertIn('间接导入', source['detail'])

    def test_file_generation_changes_invalidate_report(self):
        profiles = self.home / 'engine/profiles'
        profiles.mkdir(parents=True)
        baseline = profiles / self.bundle.name
        baseline.write_bytes(self.bundle.read_bytes())
        self.core.PROFILE_DIR = profiles
        self.install()
        for path in (self.profile, baseline, self.guard / permissions.RULES_NAME):
            def query(*_):
                replacement = path.with_suffix('.replacement')
                replacement.write_bytes(path.read_bytes())
                replacement.replace(path)
                return [[0, 0]] * 5, ''

            with self.subTest(path=path), patch.object(evidence, '_query', side_effect=query):
                items = evidence.rows(self.core, self.cfg, self.project)
                self.assertTrue(all(item['state'] == 'na' for item in items))
                self.assertIsNone(items[0]['installed'])
                for item in items[3:]:
                    self.assertEqual(item['current'], {'read': None, 'write': None})
                    self.assertEqual(item['baseline'], item['current'])

    def test_wrong_target_types_are_unknown(self):
        self.core.CFG_PATH.unlink()
        self.core.CFG_PATH.mkdir()
        docs = self.home / 'Documents'
        docs.rmdir()
        docs.touch()
        with patch.object(evidence, '_query', return_value=([[0, 0]] * 5, '')):
            items = {r['key']: r for r in evidence.rows(self.core, self.cfg, self.project)}
        for key in ('policy_config', 'policy_documents'):
            self.assertEqual(items[key]['state'], 'na')
            self.assertEqual(items[key]['current'], {'read': None, 'write': None})

    def test_symlink_selected_by_launcher_has_unknown_fingerprint(self):
        self.profile.symlink_to(self.bundle)
        items = self.static()
        self.assertIs(items['policy_source']['installed'], True)
        self.assertEqual(items['policy_source']['state'], 'na')
        self.assertEqual(items['policy_base']['state'], 'na')

    def test_snapshot_rejects_nonregular_and_oversized_files(self):
        fifo = self.guard / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(OSError):
            evidence._snapshot(fifo)
        with self.profile.open('wb') as stream:
            stream.truncate(4 * 1024 * 1024 + 1)
        self.assertEqual(self.static()['policy_base']['state'], 'na')

    def test_old_installed_additions_are_reported_without_grants(self):
        self.install('(allow file-read* (subpath (string-append (param "HOME_DIR") "/Documents")))\n'
                     '(allow file-write* (subpath (string-append (param "HOME_DIR") "/Downloads")))\n')
        items = self.static()
        self.assertEqual(items['policy_base']['state'], 'warn')
        for name in ('Documents', 'Downloads'):
            self.assertIn(name, items['policy_base']['detail'])
        self.assertEqual(items['policy_managed']['state'], 'ok')

    def test_managed_body_and_attachment_differences(self):
        self.install()
        rules = self.guard / permissions.RULES_NAME
        with rules.open('a', encoding='utf-8') as stream:
            stream.write('(allow file-write* (subpath (string-append (param "HOME_DIR") "/Downloads")))\n')
        items = self.static()
        self.assertEqual(items['policy_base']['state'], 'ok')
        self.assertEqual(items['policy_managed']['state'], 'warn')
        self.assertIn('Downloads', items['policy_managed']['detail'])
        with self.profile.open('a', encoding='utf-8') as stream:
            stream.write('(allow file-read*)\n')
        self.assertIn('托管段', self.static()['policy_managed']['detail'])

    def test_bad_include_and_probe_failures_stay_unknown(self):
        self.install()
        (self.guard / permissions.RULES_NAME).write_bytes(b'\xff')
        self.assertEqual(self.static()['policy_managed']['state'], 'na')
        with patch.object(evidence, '_query', side_effect=[(None, '不可用'), ([[1, 0]] * 5, '')]):
            items = {row['key']: row for row in evidence.rows(self.core, self.cfg, self.project)}
        self.assertEqual(items['policy_project']['state'], 'na')
        self.assertIn('当前未知 / 基线限制', items['policy_project']['detail'])
        self.assertIn('不可用', items['policy_project']['detail'])

    def test_partial_query_reports_expansion_and_restriction(self):
        self.install()
        current = [[0, 1], [-1, 0], [1, 1], [1, 1], [1, 1]]
        clean = [[1, 0], [0, 0], [1, 1], [1, 1], [1, 1]]
        with patch.object(evidence, '_query', side_effect=[(current, ''), (clean, '')]):
            items = {row['key']: row for row in evidence.rows(self.core, self.cfg, self.project)}
        self.assertEqual(items['policy_project']['state'], 'warn')
        self.assertIn('扩大', items['policy_project']['detail'])
        self.assertIn('收紧', items['policy_project']['detail'])
        self.assertEqual(items['policy_documents']['state'], 'na')
        self.assertEqual(items['policy_guard']['state'], 'ok')

    @unittest.skipUnless(sys.platform == 'darwin', 'requires macOS Seatbelt')
    def test_seatbelt_compares_existing_objects_without_creating_personal_files(self):
        self.install('(deny file-read* (subpath (string-append (param "HOME_DIR") "/Documents")))\n'
                     '(deny file-write* (subpath (string-append (param "HOME_DIR") "/Downloads")))\n')
        items = {row['key']: row for row in evidence.rows(self.core, self.cfg, self.project)}
        self.assertIn('读：当前限制 / 基线允许', items['policy_documents']['detail'])
        self.assertIn('写：当前限制 / 基线允许', items['policy_downloads']['detail'])
        self.assertIn('写：当前允许 / 基线允许', items['policy_project']['detail'])
        self.assertIn('写：当前限制 / 基线限制', items['policy_config']['detail'])
        self.assertIn('写：当前限制 / 基线限制', items['policy_guard']['detail'])
        self.assertEqual(list((self.home / 'Downloads').iterdir()), [])
        self.assertEqual(list((self.home / 'Documents').iterdir()), [])
        self.assertEqual(list(self.project.iterdir()), [])

    def test_absent_directory_cannot_be_reported_as_restricted(self):
        (self.home / 'Downloads').rmdir()
        items = {row['key']: row for row in evidence.rows(self.core, self.cfg, self.project)}
        self.assertEqual(items['policy_downloads']['state'], 'na')
        self.assertIn('未知', items['policy_downloads']['detail'])
