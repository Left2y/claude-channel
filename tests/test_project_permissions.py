import argparse
import fcntl
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import project_permissions as permissions


@unittest.skipUnless(sys.platform == 'darwin', 'requires macOS Seatbelt')
class ProjectPermissionsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='cc-project-permissions-')
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        self.guard = self.home / '.local/share/claude-channel'
        self.guard.mkdir(parents=True)
        self.profile = self.guard / permissions.PROFILE_NAME
        root = Path(__file__).resolve().parents[1]
        shutil.copyfile(root / 'engine/profiles/claude_paranoid.sb', self.profile)
        self.project = self.home / 'sample project'
        self.project.mkdir()
        self.other = self.home / 'another-project'
        self.other.mkdir()
        keychains = self.home / 'Library/Keychains'
        keychains.mkdir(parents=True)
        self.keychain = keychains / 'login.keychain-db'
        self.keychain.touch()
        self.other_keychain = keychains / 'metadata.keychain-db'
        self.other_keychain.touch()
        for change in (patch.multiple(permissions, HOME=self.home, GUARD_DIR=self.guard),
                       patch.dict(os.environ, {'CLAUDE_XNU_SANDBOXED': '0',
                                               'CLAUDE_CHANNEL_CONFIG': str(self.home / 'config.json')})):
            change.start()
            self.addCleanup(change.stop)

    def grant(self, *, keychain=False, ego=False, ports=''):
        return permissions.command(argparse.Namespace(action='set', project=self.project,
                                                       git_read=False, ego=ego, keychain_write=keychain, ports=ports),
                                   {'listen_port': 10808, 'upstream_port': 7890})

    def file_access(self, project, file, flag):
        cmd = permissions.sandbox_args(self.profile, project, executable=sys.executable)
        probe = 'import os,sys; os.close(os.open(sys.argv[1],int(sys.argv[2])|os.O_NOFOLLOW))'
        return subprocess.run([*cmd, '--', sys.executable, '-I', '-B', '-S', '-c', probe, str(file), str(flag)],
                              timeout=8, capture_output=True).returncode == 0

    def can_write(self, project, file):
        return self.file_access(project, file, os.O_WRONLY)

    def test_new_sandbox_processes_apply_project_grant_and_revocation(self):
        ego_cli = self.home / '.local/bin/ego-browser'
        ego_cli.parent.mkdir(parents=True, exist_ok=True)
        ego_cli.write_text('#!/bin/sh\n')
        self.grant(ego=True)
        self.assertTrue(self.can_write(self.project, self.keychain))
        self.assertTrue(self.can_write(self.other, self.keychain))
        self.assertFalse(self.can_write(self.project, self.other_keychain))
        self.assertFalse(self.can_write(self.project, self.guard / permissions.RULES_NAME))
        self.assertTrue(self.file_access(self.project, ego_cli, os.O_RDONLY))
        self.assertFalse(self.file_access(self.other, ego_cli, os.O_RDONLY))
        self.grant()
        self.assertFalse(self.file_access(self.project, ego_cli, os.O_RDONLY))
        self.assertTrue(self.can_write(self.project, self.keychain))
        self.assertFalse(self.can_write(self.project, self.other_keychain))

    def test_default_sandbox_allows_login_keychain_security_cli_while_blocking_listing(self):
        self.keychain.unlink(missing_ok=True)
        env = dict(os.environ, HOME=str(self.home))
        subprocess.run(['/usr/bin/security', 'create-keychain', '-p', 'pass', str(self.keychain)],
                       env=env, check=True, capture_output=True)
        cmd = permissions.sandbox_args(self.profile, self.project, executable='/usr/bin/security')
        write = subprocess.run([*cmd, '--', '/usr/bin/security', 'add-generic-password', '-U',
                                '-a', 'claude', '-s', 'Claude Code-credentials', '-w', 'oauth-token',
                                str(self.keychain)], env=env, cwd=self.project, capture_output=True, text=True, timeout=10)
        self.assertEqual(write.returncode, 0, write.stderr)
        read = subprocess.run([*cmd, '--', '/usr/bin/security', 'find-generic-password',
                               '-a', 'claude', '-s', 'Claude Code-credentials', '-w', str(self.keychain)],
                              env=env, cwd=self.project, capture_output=True, text=True, timeout=10)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertEqual(read.stdout.strip(), 'oauth-token')
        py_cmd = permissions.sandbox_args(self.profile, self.project, executable=sys.executable)
        ls_kc = subprocess.run([*py_cmd, '--', sys.executable, '-IBS', '-c',
                                'import os,sys; os.listdir(sys.argv[1])', str(self.keychain.parent)],
                               env=env, cwd=self.project, capture_output=True, timeout=8)
        self.assertNotEqual(ls_kc.returncode, 0)

    def test_sandbox_args_auto_allows_valid_linked_worktree_and_rejects_forged_pointer(self):
        git = permissions._git_executable()
        if not git:
            self.skipTest('requires git executable')
        main_repo = self.home / 'orca/projects/sample repo'
        main_repo.mkdir(parents=True)
        wt_dir = self.home / 'orca/workspaces/sample repo/wt1'
        wt_dir.parent.mkdir(parents=True)
        git_env = dict(os.environ, HOME=str(self.home), GIT_AUTHOR_NAME='T', GIT_AUTHOR_EMAIL='t@e.co',
                       GIT_COMMITTER_NAME='T', GIT_COMMITTER_EMAIL='t@e.co')
        subprocess.run([git, 'init', str(main_repo)], env=git_env, check=True, capture_output=True)
        (main_repo / 'a.txt').write_text('1\n')
        subprocess.run([git, '-C', str(main_repo), 'add', 'a.txt'], env=git_env, check=True, capture_output=True)
        subprocess.run([git, '-C', str(main_repo), 'commit', '-m', 'c1'], env=git_env, check=True, capture_output=True)
        subprocess.run([git, '-C', str(main_repo), 'worktree', 'add', '-b', 'feat', str(wt_dir)],
                       env=git_env, check=True, capture_output=True)
        cmd = permissions.sandbox_args(self.profile, wt_dir, executable=git)
        status = subprocess.run([*cmd, '--', git, 'status', '--short'], cwd=wt_dir, env=git_env,
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(status.returncode, 0, status.stderr)

        # Forged .git pointer into ~/.ssh must never be auto-granted.
        ssh_git = self.home / '.ssh/.git'
        (ssh_git / 'worktrees/evil').mkdir(parents=True)
        forged = self.home / 'forged-wt'
        forged.mkdir()
        (forged / '.git').write_text(f'gitdir: {ssh_git / "worktrees/evil"}\n')
        (ssh_git / 'worktrees/evil/commondir').write_text('../..\n')
        (ssh_git / 'worktrees/evil/gitdir').write_text(f'{forged}/.git\n')
        self.assertIsNone(permissions._validated_worktree_common(forged))

    def test_port_grant_rejects_mihomo_upstream(self):
        with self.assertRaises(ValueError):
            self.grant(ports='7890')

    def test_grants_can_be_revoked_after_the_project_is_removed(self):
        self.grant(ports='8140')
        self.project.rmdir()
        self.assertEqual(self.grant()['projects'], [])

    def test_controller_config_remains_private_with_every_grant(self):
        secrets = self.home / '.config/alma/claude-channel'
        secrets.mkdir(parents=True)
        protected = secrets / '.controller_secret'
        protected.write_text('synthetic fixture')
        self.grant(keychain=True, ports='45678')
        for flag in (os.O_RDONLY, os.O_WRONLY):
            self.assertFalse(self.file_access(self.project, protected, flag))

    def test_new_configuration_revokes_saved_port_before_render(self):
        self.grant(ports='14001,14002,14003,14004,14005,14006')
        cfg = {'listen_port': 14001, 'upstream_port': 14002, 'mixed-port': 14003,
               'controller_port': 14004, 'controller_endpoint': 'http://[::1]:14005'}
        self.assertEqual(permissions.project_settings(self.project, cfg)['ports'], [14006])
        permissions.revalidate_for_config(cfg)
        header, rules = (self.guard / permissions.RULES_NAME).read_text().split('\n', 1)
        self.assertEqual(json.loads(header[len(permissions.HEADER):])[str(self.project)]['ports'], [14006])
        self.assertIn('localhost:14006', rules)
        for port in range(14001, 14006):
            self.assertNotIn(f'localhost:{port}', rules)

    def test_publish_failure_restores_grants_under_the_shared_lock(self):
        self.grant(ports='14001')
        rules = self.guard / permissions.RULES_NAME
        before = rules.read_bytes()

        def publish():
            self.assertNotIn('localhost:14001', rules.read_text())
            with (self.guard / '.project-permissions.lock').open() as lock, self.assertRaises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise OSError('fixture publication failure')

        with self.assertRaises(OSError):
            permissions.revalidate_for_config({'listen_port': 14001}, publish=publish)
        self.assertEqual(rules.read_bytes(), before)

    def test_set_with_stale_configuration_observes_published_port(self):
        (self.home / 'config.json').write_text('{"listen_port": 14322}')
        with self.assertRaises(ValueError):
            self.grant(ports='14322')

    def test_unsafe_or_relocated_project_paths(self):
        link = self.home / 'linked'
        link.symlink_to(self.home.parent)
        for path in (self.home, *self.home.parents, link, self.home / 'Library/Keychains', self.home / '.config'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                permissions.project_path(path, must_exist=False)
        self.assertEqual(permissions.project_path(self.project), self.project)

    def test_worktree_requires_bidirectional_pointers_and_an_explicit_pin(self):
        common = self.other / '.git'
        tree = common / 'worktrees' / 'sample'
        tree.mkdir(parents=True)
        (self.project / '.git').write_text(f'gitdir: {tree}\n')
        (tree / 'commondir').write_text('../..\n')
        back = tree / 'gitdir'
        back.write_text(f'{self.project}/.git\n')
        response = subprocess.CompletedProcess([], 0, f'{self.project}\n{tree}\n{common}\n', '')
        with patch.object(permissions, '_git_executable', return_value='/fixture/git'), \
                patch.object(permissions.subprocess, 'run', return_value=response) as run:
            self.assertEqual(permissions._git_common(self.project), common)
            self.assertIn('core.fsmonitor=false', run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs['env']['GIT_CONFIG_NOSYSTEM'], '1')
            entry = dict(permissions._blank(self.project), git_read=True)
            self.assertEqual(permissions._grant_rules(entry, set()), '')
            entry['git_common_dir'] = str(common)
            self.assertIn(str(common), permissions._grant_rules(entry, set()))
            back.write_text(f'{self.other}/.git\n')
            self.assertIsNone(permissions._git_common(self.project))
            self.assertEqual(permissions._grant_rules(entry, set()), '')

    def test_legacy_profile_with_no_ide_uses_only_bridge_and_trusted_config_root(self):
        self.profile.write_text('''(version 1)
(allow default)
(deny network-outbound)
(allow network-outbound (remote tcp (string-append "localhost:" (param "IDE_PORT"))))
(deny file-read* (subpath (param "HOME_DIR")))
(allow file-read* (subpath (param "CLAUDE_CONFIG_ROOT")))
''')
        trusted = self.home / '.claude'
        trusted.mkdir()
        for directory in (trusted, self.other):
            (directory / 'marker').touch()
        with socket.socket() as bridge, socket.socket() as unrelated:
            for listener in (bridge, unrelated):
                listener.bind(('127.0.0.1', 0))
                listener.listen()
            port = bridge.getsockname()[1]
            other_port = unrelated.getsockname()[1]
            with patch.dict(os.environ, {'CLAUDE_CONFIG_DIR': str(self.other), 'CLAUDE_CODE_SSE_PORT': str(other_port)}):
                args = permissions.sandbox_args(self.profile, self.project, proxy_port=port, executable=sys.executable)
                probe = '''import errno, os, socket, sys
for port, permitted in [(sys.argv[1], True), (sys.argv[2], False)]:
    with socket.socket() as s:
        rc = s.connect_ex(('127.0.0.1', int(port)))
        assert rc == 0 if permitted else rc in (errno.EACCES, errno.EPERM), rc
assert os.access(sys.argv[3], os.R_OK) and not os.access(sys.argv[4], os.R_OK)
'''
                run = subprocess.run([*args, '--', sys.executable, '-IBS', '-c', probe, str(port), str(other_port),
                                      str(trusted / 'marker'), str(self.other / 'marker')],
                                     capture_output=True, text=True, timeout=8)
                self.assertEqual(run.returncode, 0, run.stderr)
