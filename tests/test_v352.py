"""Regression tests for v3.52 cross-timezone guard/bridge lock oscillation hotfix."""
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

import channel
import project_permissions as permissions

ROOT = Path(__file__).resolve().parents[1]
GUARD_PATH = ROOT / 'daemon/claude_ip_guard.py'
WRAPPER_PATH = ROOT / 'daemon/claude_cli_sandbox.sh'
_spec = importlib.util.spec_from_file_location('guard_v352_test', GUARD_PATH)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)


class V352CrossTzStabilityTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / 'home'
        self.state = self.home / '.local/share/claude-channel'
        self.state.mkdir(parents=True)
        self.config = self.home / '.config/alma/claude-channel/config.json'
        self.config.parent.mkdir(parents=True)
        self.wrapper = self.state / WRAPPER_PATH.name
        shutil.copy2(WRAPPER_PATH, self.wrapper)
        self.wrapper.chmod(0o700)
        stack.enter_context(patch.dict(os.environ, HOME=str(self.home),
                                      CLAUDE_CHANNEL_CONFIG=str(self.config), CLAUDE_CHANNEL_STATE=str(self.state)))
        stack.enter_context(patch.multiple(permissions, HOME=self.home, GUARD_DIR=self.state))
        stack.enter_context(patch.multiple(channel, HOME=str(self.home), GUARD_DIR=str(self.state),
                                           STATE_DIR=str(self.state), CFG_PATH=str(self.config),
                                           STATE_PATH=str(self.state / 'state.json'),
                                           LOCK_FLAG=str(self.state / 'lock.flag')))
        stack.enter_context(patch.multiple(guard, DRY_RUN=False, HOME=self.home, GUARD_DIR=self.state,
                                           LOCK_FLAG=self.state / 'lock.flag',
                                           STATUS_PATH=self.state / 'status.json',
                                           CHANNEL_CFG_PATH=self.state / 'channel_config.json',
                                           IDE_PROFILE=self.state / 'claude_code_ide.sb',
                                           DESKTOP_PROFILE=self.state / 'claude_desktop.sb',
                                           WRAPPER=self.wrapper))
        stack.enter_context(patch.multiple(guard.core, HOME=str(self.home), GUARD_DIR=str(self.state),
                                           STATE_DIR=str(self.state), CFG_PATH=str(self.config),
                                           STATE_PATH=str(self.state / 'state.json'),
                                           LOCK_FLAG=str(self.state / 'lock.flag'),
                                           _CLI_WRAPPER_LOCATIONS=()))

    def test_cross_timezone_guard_and_bridge_never_oscillate_or_relock(self):
        # Reproduce MacBook Pro (2): config saved_tz=America/New_York, tz_mode=auto, real egress colo=LAX.
        self.config.write_text(json.dumps({
            'group': 'Claude',
            'bound_node': 'US-Frontier-LAX',
            'listen_host': '127.0.0.1',
            'listen_port': 45123,
            'upstream_host': '127.0.0.1',
            'upstream_port': 7890,
            'tz': 'America/New_York',
            'tz_mode': 'auto',
            'lang': 'en_US.UTF-8',
            'sandbox_profile': 'strict',
            'verify_interval': 30,
        }))
        verify_result = {
            'ok': True,
            'ts': 1700000000,
            'group': 'Claude',
            'node': 'US-Frontier-LAX',
            'ip': '198.51.100.42',
            'family': 'v4',
            'loc': 'US',
            'colo': 'LAX',
            'ip_tz': '',
            'ip_org': '',
            'effective_tz': 'America/Los_Angeles',
            'reasons': [],
            'checks': [],
        }

        lock_calls = []
        orig_lock = guard.lock

        def spy_lock(reason, node=''):
            lock_calls.append(reason)
            orig_lock(reason, node)
            # Simulate bridge verify_loop reacting to forced_lock() and overwriting state.json with ok=False.
            bridge_state = {'ok': True, 'cfg': channel.load_cfg(), 'tunnels': set()}
            with patch.object(channel, 'STATE', bridge_state), patch.object(channel, 'log'):
                channel.apply_bridge_verification({'ok': False, 'ts': 1700000001, 'reasons': [reason]})

        tracker = guard.PolicyState()
        with patch.object(guard, 'lock', side_effect=spy_lock), \
                patch.object(guard, 'log'), \
                patch.object(guard, 'user_sessions', return_value=[]), \
                patch.object(guard.core, 'active_listeners', return_value=[7890]), \
                patch.object(guard.core, '_bridge_running', return_value=(True, True, True, 42)), \
                patch.object(guard.core, 'selected_node', return_value='US-Frontier-LAX'), \
                patch.object(guard.core, 'verify', return_value=verify_result):
            # Round 1: initial config load locks once, verifies, saves ok=True state, unlocks, syncs LAX TZ.
            unlocked, node, reason = guard.enforce_policy(tracker)
            self.assertTrue(unlocked, reason)
            self.assertEqual(node, 'US-Frontier-LAX')
            self.assertEqual(lock_calls, ['正在应用通道配置'])
            self.assertFalse((self.state / 'lock.flag').exists())
            self.assertEqual(tracker.effective_tz, 'America/Los_Angeles')
            self.assertEqual(tracker.config['tz'], 'America/New_York')
            self.assertTrue(json.loads((self.state / 'state.json').read_text())['ok'])
            self.assertEqual(json.loads((self.state / 'channel_config.json').read_text())['target_timezone'],
                             'America/Los_Angeles')
            self.assertEqual(json.loads((self.home / '.claude/settings.json').read_text())['env']['TZ'],
                             'America/Los_Angeles')

            # Rounds 2, 3, 4: must stay unlocked and NEVER re-trigger lock('正在应用通道配置').
            for round_idx in (2, 3, 4):
                if round_idx == 3:
                    # Even if bridge transiently writes ok=False for the same node, last_colo preserves LAX TZ.
                    bridge_state = {'ok': True, 'cfg': channel.load_cfg(), 'tunnels': set()}
                    with patch.object(channel, 'STATE', bridge_state), patch.object(channel, 'log'):
                        channel.apply_bridge_verification({'ok': False, 'ts': 1700000010, 'reasons': ['重核验中']})
                    transient = json.loads((self.state / 'state.json').read_text())
                    self.assertFalse(transient['ok'])
                    self.assertEqual(transient['last_colo'], 'LAX')
                    self.assertEqual(channel.effective_tz(channel.load_cfg()), 'America/Los_Angeles')
                    # Force verify on round 3 to restore ok=True state.
                    tracker.last_verify = None

                unlocked, node, reason = guard.enforce_policy(tracker)
                self.assertTrue(unlocked, f'round {round_idx}: {reason}')
                self.assertEqual(lock_calls, ['正在应用通道配置'], f'unexpected relock on round {round_idx}')
                self.assertFalse((self.state / 'lock.flag').exists())
                self.assertEqual(tracker.effective_tz, 'America/Los_Angeles')
                self.assertTrue(json.loads((self.state / 'state.json').read_text())['ok'])

        # Switching to a different bound_node must NOT inherit stale last_colo from the old node.
        other_cfg = dict(channel.load_cfg(), bound_node='US-Other-NYC')
        bridge_state = {'ok': True, 'cfg': other_cfg, 'tunnels': set()}
        with patch.object(channel, 'STATE', bridge_state), patch.object(channel, 'log'):
            channel.apply_bridge_verification({'ok': False, 'ts': 1700000020, 'reasons': ['切换节点']})
        self.assertEqual(channel.effective_tz(other_cfg), 'America/New_York')

    def test_user_sessions_ps_timeout_is_relaxed(self):
        fake = Mock(stdout='')
        with patch.object(guard.subprocess, 'run', return_value=fake) as run_mock:
            self.assertEqual(guard.user_sessions(), [])
        self.assertEqual(run_mock.call_args.kwargs['timeout'], 8)


if __name__ == '__main__':
    unittest.main()
