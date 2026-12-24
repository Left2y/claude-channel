import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import diag_report


class DiagReportTests(unittest.TestCase):
    def test_redact_text_masks_ips_usernames_and_secrets(self):
        sample = (
            "2026-12-23 18:30:05 egress=198.51.100.42 ipv6=2001:db8:85a3:0:0:8a2e:370:7334\n"
            "loopback=127.0.0.1:10808 cidr=160.79.104.0/21 path=/Users/alice/ClaudeWorkspace/app.py\n"
            "Authorization: Bearer super_secret_token_12345 secret=myctrlkey999 api_key=sk-ant-api03-abcdef123456\n"
            "proxy=http://bob:hunter2@127.0.0.1:7890\n"
        )
        redacted = diag_report.redact_text(sample, extra_usernames=("alice",))
        self.assertNotIn("198.51.100.42", redacted)
        self.assertIn("198.*.*.42", redacted)
        self.assertNotIn("85a3", redacted)
        self.assertIn("2001:0db8:****:7334", redacted)
        self.assertIn("127.0.0.1:10808", redacted)
        self.assertIn("160.79.104.0/21", redacted)
        self.assertNotIn("/Users/alice/", redacted)
        self.assertIn("/Users/<user>/", redacted)
        self.assertNotIn("super_secret_token_12345", redacted)
        self.assertNotIn("myctrlkey999", redacted)
        self.assertNotIn("sk-ant-api03-abcdef123456", redacted)
        self.assertNotIn("bob:hunter2", redacted)
        # Timestamps must remain intact.
        self.assertIn("18:30:05", redacted)

    def test_read_redacted_log_tail_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real.log"
            target.write_text("egress 203.0.113.9 /Users/charlie/file\n", encoding="utf-8")
            link = root / "link.log"
            link.symlink_to(target)
            self.assertEqual(diag_report._read_redacted_log_tail(str(link)), [])
            lines = diag_report._read_redacted_log_tail(str(target))
            self.assertEqual(len(lines), 1)
            self.assertIn("203.*.*.9", lines[0])
            self.assertIn("/Users/<user>/file", lines[0])

    def test_collect_and_render_markdown_aggregates_all_eight_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            (state_dir / "bridge.log").write_text(
                "2026-12-23 12:00:01 ok ip=198.51.100.77 token=abc123456\n", encoding="utf-8"
            )
            (state_dir / "guard.log").write_text(
                "2026-12-23 12:00:02 path=/Users/secretuser/work\n", encoding="utf-8"
            )
            core = SimpleNamespace(
                APP_VERSION="3.40",
                HOME=str(root / "home"),
                STATE_DIR=str(state_dir),
                GUARD_DIR=str(state_dir),
                LOG_PATH=str(state_dir / "bridge.log"),
                CHECK_CACHE_PATH=str(state_dir / "checks.json"),
                collect_checks=lambda cfg: {
                    "ts": 1700000000,
                    "items": [{"key": "egress", "title": "住宅出口实时核验", "state": "ok", "detail": "198.51.*.* US/SJC"}],
                },
                audit_routes=lambda cfg, with_hits=True: [
                    {"domain": "claude.ai", "class": "Core", "expect": "Claude", "rule": "DomainSuffix(claude.ai)", "target": "Claude", "status": "pass", "hits": 5},
                    {"domain": "yoti.com", "class": "Verify", "expect": "Claude", "rule": "Match", "target": "PROXY", "status": "fail", "hits": 1},
                ],
                read_state=lambda: {"ip": "198.51.100.77"},
                _json_object=lambda p: {},
            )
            cfg = {"group": "Claude", "bound_node": "US-Home-1", "listen_host": "127.0.0.1", "listen_port": 10808, "tz": "America/New_York"}

            fake_probes = {
                "ok": True,
                "ts": 1700000000,
                "items": [
                    {"key": "probe_udp53", "title": "直连 UDP/53 DNS", "exposure": "blocked", "state": "ok", "label": "已阻断", "elapsed_ms": 120, "detail": "超时"},
                ],
            }
            fake_history = {
                "window_hours": 48,
                "unique_ips": 2,
                "drift_count": 1,
                "locs": ["US"],
                "recent": [],
                "post_reset_ip_collision": True,
                "snapshot": {
                    "active_snapshot": True,
                    "snapshot_ip_count": 1,
                    "post_reset_ip_collision": True,
                    "message": "命中清理前快照 IP 碰撞",
                },
            }
            fake_evidence = {
                "ok": True,
                "ts": 1700000000,
                "profile": "paranoid",
                "project": "/Users/secretuser/proj",
                "policy": [{"key": "policy_source", "title": "规则来源", "state": "ok", "detail": "已安装"}],
                "clients": [{"key": "cli", "title": "Claude Code", "state": "ok", "label": "近期观测", "detail": "已通过通道"}],
                "components": [{"key": "runtime_app", "title": "App 发行版本", "state": "ok", "label": "应用包", "detail": "v3.40"}],
            }

            import doctor
            with patch.dict("sys.modules", {
                "negative_probe": SimpleNamespace(run_probes=lambda timeout=1.5: fake_probes),
                "exit_history": SimpleNamespace(get_summary=lambda *a, **kw: fake_history),
            }), patch.object(doctor, "evidence_report", return_value=fake_evidence):
                rep = diag_report.collect_report(core, cfg)

            md = rep["markdown"]
            for heading in (
                "## 1. 七项全链路安全核验",
                "## 2. 主动负向探测",
                "## 3. 出口 48 小时历史与清理前 IP 碰撞状态",
                "## 4. 沙盒规则基线对比",
                "## 5. 客户端连接归属",
                "## 6. 路由审计摘要",
                "## 7. 运行组件指纹",
                "## 8. 脱敏日志摘要",
            ):
                self.assertIn(heading, md)
            self.assertIn("post_reset_ip_collision", md)
            self.assertIn("yoti.com", md)
            self.assertNotIn("198.51.100.77", md)
            self.assertNotIn("secretuser", md)
            self.assertNotIn("abc123456", md)


if __name__ == "__main__":
    unittest.main()
