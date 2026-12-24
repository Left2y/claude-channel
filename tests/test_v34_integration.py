import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import channel
import exit_history


class V34IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.root = root
        self.home = root / "home"
        self.home.mkdir()
        self.state = self.home / ".local/share/claude-channel"
        self.config = self.home / ".config/alma/claude-channel"
        self.config_file = self.config / "config.json"
        self.stack.enter_context(
            patch.multiple(
                channel,
                HOME=str(self.home),
                STATE_DIR=str(self.state),
                GUARD_DIR=str(self.state),
                CFG_DIR=str(self.config),
                CFG_PATH=str(self.config_file),
                STATE_PATH=str(self.state / "state.json"),
                PID_PATH=str(self.state / "bridge.pid"),
                LOCK_FLAG=str(self.state / "lock.flag"),
                CHECK_CACHE_PATH=str(self.state / "checks.json"),
                LOG_PATH=str(self.state / "bridge.log"),
                INSTALLED_ENGINE_DIR=str(self.state / "engine"),
            )
        )
        self.cfg = dict(channel.DEFAULTS, group="Claude", bound_node="US-Home-1")

    def test_cmd_conf_contains_202612_additions_and_respects_redlines(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            channel.cmd_conf(self.cfg)
        conf = buf.getvalue()
        for expected in (
            "DOMAIN-SUFFIX,datadoghq.com,REJECT",
            "DOMAIN-SUFFIX,usefathom.com,REJECT",
            "DOMAIN-SUFFIX,yoti.com,Claude住宅专线",
            "DOMAIN-SUFFIX,siftscience.com,Claude住宅专线",
            "DOMAIN-SUFFIX,withpersona.com,Claude住宅专线",
            "DOMAIN-SUFFIX,frompersona.com,Claude住宅专线",
            "DOMAIN-SUFFIX,intercomassets.com,Claude住宅专线",
            "DOMAIN-SUFFIX,intercom-messenger.com,Claude住宅专线",
            "DOMAIN-SUFFIX,claude.app,Claude住宅专线",
            "DOMAIN-SUFFIX,claude.dev,Claude住宅专线",
            "DOMAIN-SUFFIX,claude.site,Claude住宅专线",
            "DOMAIN-SUFFIX,claude.new,Claude住宅专线",
            "DOMAIN-SUFFIX,ant.dev,Claude住宅专线",
            "DOMAIN-SUFFIX,claudemcpclient.com,Claude住宅专线",
            "DOMAIN-SUFFIX,stripe.com,Claude住宅专线",
            "DOMAIN-SUFFIX,stripe.network,Claude住宅专线",
            "DOMAIN-SUFFIX,stripecdn.com,Claude住宅专线",
            "IP-CIDR,160.79.104.0/21,Claude住宅专线,no-resolve",
            "IP-CIDR,153.61.208.0/20,Claude住宅专线,no-resolve",
            "IP-CIDR,153.61.224.0/22,Claude住宅专线,no-resolve",
        ):
            self.assertIn(expected, conf)
        self.assertNotIn("34.8.0.0/16", conf)
        self.assertNotIn("fcmtoken.googleapis.com", conf)
        self.assertLess(conf.index("160.79.104.0/21"), conf.index("GEOIP,CN,DIRECT"))

    def test_override_cli_formats_and_group_validation(self):
        for fmt in ("yaml", "js", "json"):
            out = io.StringIO()
            with patch.object(sys, "argv", ["channel", "override", "--format", fmt, "--group", "MyClaude"]), \
                    redirect_stdout(out):
                self.assertEqual(channel.main(), 0)
            text = out.getvalue()
            self.assertIn("MyClaude", text)
            self.assertNotIn("34.8.0.0/16", text)
            if fmt == "json":
                obj = json.loads(text)
                self.assertTrue(obj["ok"])
                self.assertGreater(obj["rule_count"], 40)

        for bad_group in ("DIRECT", "REJECT", "Bad,Group", "Bad\nGroup", 'Bad"Group'):
            out = io.StringIO()
            err = io.StringIO()
            with patch.object(sys, "argv", ["channel", "override", "--format", "json", "--group", bad_group]), \
                    redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(channel.main(), 1)
            self.assertFalse(json.loads(out.getvalue())["ok"])

    def test_status_verify_and_checks_report_post_reset_ip_collision(self):
        # Record an exit IP within the active 48h window and snapshot it before reset.
        now = int(time.time())
        exit_history.record_exit(self.state, "198.51.100.25", loc="US", ts=now - 120)
        out = io.StringIO()
        with patch.object(sys, "argv", ["channel", "reset-snapshot", "create", "--reason", "wipe_web", "--json"]), \
                redirect_stdout(out):
            self.assertEqual(channel.main(), 0)
        created = json.loads(out.getvalue())
        self.assertTrue(created["ok"])
        self.assertEqual(created["snapshot"]["ip_count"], 1)

        # status --json sees collision when current verified IP matches snapshot.
        record = {
            "ok": True,
            "node": "US-Home-1",
            "group": "Claude",
            "ip": "198.51.100.25",
            "family": "IPv4",
            "loc": "US",
            "colo": "SJC",
            "ts": now - 10,
            "reasons": [],
        }
        channel.save_state(record)
        out = io.StringIO()
        with patch.object(channel, "_bridge_running", return_value=(True, True, True, 42)), \
                patch.object(channel, "fresh_state", return_value=record), \
                patch.object(channel, "selected_node", return_value="US-Home-1"), \
                patch.object(channel, "routes_watch_running", return_value=0), \
                patch.object(channel, "_launchd_pid", return_value=0), \
                redirect_stdout(out):
            self.assertEqual(channel.cmd_status(self.cfg, as_json=True), 0)
        st = json.loads(out.getvalue())
        self.assertTrue(st["post_reset_ip_collision"])
        self.assertEqual(st["exit_history"]["unique_ips"], 1)

        # checks --json upgrades egress to warn on post_reset_ip_collision even with cached checks.
        cache = {
            "version": 3,
            "ts": now - 10,
            "items": [
                {"key": k, "title": k, "state": "ok", "detail": "ok"}
                for k in (
                    "desktop_sandbox",
                    "ide_sandbox",
                    "updater_sandbox",
                    "egress",
                    "stripe",
                    "telemetry",
                    "cli_takeover",
                )
            ],
        }
        channel.write_json(channel.CHECK_CACHE_PATH, cache, mode=0o600)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = channel.cmd_checks(self.cfg, as_json=True, cached=True)
        self.assertEqual(rc, 1)
        chk = json.loads(out.getvalue())
        self.assertTrue(chk["post_reset_ip_collision"])
        egress = next(i for i in chk["items"] if i["key"] == "egress")
        self.assertEqual(egress["state"], "warn")
        self.assertIn("post_reset_ip_collision", egress["detail"])

        # Clear snapshot via CLI -> collision disappears.
        out = io.StringIO()
        with patch.object(sys, "argv", ["channel", "reset-snapshot", "clear", "--json"]), redirect_stdout(out):
            self.assertEqual(channel.main(), 0)
        self.assertTrue(json.loads(out.getvalue())["cleared"])

        out = io.StringIO()
        with redirect_stdout(out):
            rc = channel.cmd_checks(self.cfg, as_json=True, cached=True)
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(out.getvalue())["post_reset_ip_collision"])

    def test_verify_cli_surfaces_post_reset_collision_even_without_state_file(self):
        now = int(time.time())
        exit_history.create_reset_snapshot(self.state, extra_ips=["203.0.113.50"], reason="wipe_desktop", ts=now - 30)
        out = io.StringIO()
        fake_verify = {"ok": True, "ip": "203.0.113.50", "node": "US-Home-1", "loc": "US", "reasons": [], "checks": []}
        with patch.object(sys, "argv", ["channel", "verify", "--json"]), \
                patch.object(channel, "verify", return_value=fake_verify), redirect_stdout(out):
            self.assertEqual(channel.main(), 0)
        res = json.loads(out.getvalue())
        self.assertEqual(res["egress_ip"], "203.0.*.*")
        self.assertTrue(res["post_reset_ip_collision"])
        self.assertTrue(res["reset_snapshot"]["post_reset_ip_collision"])

    def test_probe_report_and_check_update_cli_commands(self):
        fake_probes = {
            "ok": True,
            "ts": 1700000000,
            "timeout_sec": 1.5,
            "summary": {"blocked": 3, "exposed": 0, "untested": 0},
            "items": [
                {
                    "key": "probe_udp53",
                    "title": "直连 UDP/53 DNS",
                    "exposure": "blocked",
                    "state": "ok",
                    "label": "已阻断",
                    "detail": "超时",
                    "elapsed_ms": 50,
                    "target": "1.1.1.1:53",
                }
            ],
        }
        out = io.StringIO()
        with patch.object(sys, "argv", ["channel", "probe", "--json"]), \
                patch("negative_probe.run_probes", return_value=fake_probes), redirect_stdout(out):
            self.assertEqual(channel.main(), 0)
        self.assertEqual(json.loads(out.getvalue())["summary"]["blocked"], 3)

        fake_report = {"ok": True, "ts": 1700000000, "markdown": "# 诊断报告\n- OK\n"}
        out = io.StringIO()
        with patch.object(sys, "argv", ["channel", "report", "--markdown"]), \
                patch("diag_report.collect_report", return_value=fake_report), redirect_stdout(out):
            self.assertEqual(channel.main(), 0)
        self.assertIn("# 诊断报告", out.getvalue())

        fake_update = {
            "ok": True,
            "cached": False,
            "current_version": "3.40",
            "latest_version": "v3.41",
            "update_available": True,
            "release_url": "https://github.com/Left2y/claude-channel/releases/tag/v3.41",
            "error": "",
        }
        out = io.StringIO()
        with patch.object(sys, "argv", ["channel", "check-update", "--json", "--current", "3.40"]), \
                patch("update_check.check_update", return_value=fake_update), redirect_stdout(out):
            self.assertEqual(channel.main(), 0)
        self.assertTrue(json.loads(out.getvalue())["update_available"])


if __name__ == "__main__":
    unittest.main()
