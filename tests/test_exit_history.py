import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

import exit_history


class ExitHistoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"

    def test_mask_ip_ipv4_and_ipv6(self):
        self.assertEqual(exit_history.mask_ip("203.0.113.45"), "203.0.*.*")
        self.assertEqual(exit_history.mask_ip(" 198.51.100.7 "), "198.51.*.*")
        self.assertEqual(
            exit_history.mask_ip("2001:0db8:85a3::8a2e:370:7334"),
            "2001:db8:*:*",
        )
        self.assertEqual(exit_history.mask_ip("2601:646:8a00::1"), "2601:646:*:*")
        self.assertEqual(exit_history.mask_ip("::1"), "0:0:*:*")
        self.assertEqual(exit_history.mask_ip(""), "")

    def test_permissions_and_minimal_stored_fields(self):
        summary = exit_history.record_exit(
            self.state_dir, "203.0.113.10", loc="US", ts=1_700_000_000
        )
        history_path = self.state_dir / exit_history.HISTORY_FILENAME
        self.assertTrue(history_path.is_file())
        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(history_path.stat().st_mode), 0o600)

        raw_history = json.loads(history_path.read_text(encoding="utf-8"))
        self.assertEqual(set(raw_history.keys()), {"entries"})
        self.assertEqual(len(raw_history["entries"]), 1)
        self.assertEqual(set(raw_history["entries"][0].keys()), {"ip", "ts", "loc"})
        self.assertEqual(
            raw_history["entries"][0],
            {"ip": "203.0.113.10", "ts": 1_700_000_000, "loc": "US"},
        )

        # 返回摘要不包含完整明文 IP
        self.assertNotIn("203.0.113.10", json.dumps(summary, ensure_ascii=False))
        self.assertEqual(summary["current_ip_masked"], "203.0.*.*")

        snap = exit_history.create_reset_snapshot(
            self.state_dir, reason="account-reset", ts=1_700_000_100
        )
        snap_path = self.state_dir / exit_history.SNAPSHOT_FILENAME
        self.assertEqual(stat.S_IMODE(snap_path.stat().st_mode), 0o600)
        raw_snap = json.loads(snap_path.read_text(encoding="utf-8"))
        self.assertEqual(set(raw_snap.keys()), {"created_at", "reason", "ips"})
        self.assertEqual(
            set(snap.keys()), {"created_at", "reason", "ip_count", "ips_masked"}
        )
        self.assertNotIn("203.0.113.10", json.dumps(snap, ensure_ascii=False))

    def test_invalid_ip_ignored_without_writing(self):
        summary = exit_history.record_exit(self.state_dir, "not-an-ip", loc="US", ts=1000)
        self.assertFalse(self.state_dir.exists())
        self.assertEqual(summary["unique_ips"], 0)
        self.assertEqual(summary["drift_count"], 0)
        self.assertIsNone(summary["last_ts"])

        summary2 = exit_history.record_exit(self.state_dir, "", loc="US", ts=1000)
        self.assertFalse(self.state_dir.exists())
        self.assertEqual(summary2["unique_ips"], 0)

    def test_48h_sliding_window_expiration(self):
        t0 = 1_700_000_000
        exit_history.record_exit(self.state_dir, "198.51.100.1", loc="US", ts=t0)
        exit_history.record_exit(self.state_dir, "203.0.113.2", loc="CA", ts=t0 + 100)

        # 正好在 48h 边界时仍保留
        at_boundary = exit_history.get_summary(
            self.state_dir, now_ts=t0 + exit_history.WINDOW_SECONDS
        )
        self.assertEqual(at_boundary["unique_ips"], 2)
        self.assertEqual(at_boundary["drift_count"], 1)
        self.assertEqual(at_boundary["locs"], ["CA", "US"])

        # 超过 48h 1 秒后第一条被淘汰
        after_first = exit_history.record_exit(
            self.state_dir,
            "192.0.2.3",
            loc="US",
            ts=t0 + exit_history.WINDOW_SECONDS + 1,
        )
        self.assertEqual(after_first["window_hours"], 48)
        self.assertEqual(after_first["unique_ips"], 2)
        self.assertEqual(after_first["drift_count"], 1)
        self.assertEqual(after_first["locs"], ["CA", "US"])

        # 两条均过期后，只剩最新记录
        stored = json.loads(
            (self.state_dir / exit_history.HISTORY_FILENAME).read_text(encoding="utf-8")
        )["entries"]
        self.assertEqual([e["ip"] for e in stored], ["203.0.113.2", "192.0.2.3"])

    def test_drift_count_and_coalescing(self):
        # A -> A -> B -> A: 唯一 IP=2，漂移次数=2，且连续相同 IP+loc 合并为一条
        t = 1_700_000_000
        exit_history.record_exit(self.state_dir, "198.51.100.1", loc="US", ts=t)
        exit_history.record_exit(self.state_dir, "198.51.100.1", loc="US", ts=t + 60)
        exit_history.record_exit(self.state_dir, "203.0.113.2", loc="US", ts=t + 120)
        summary = exit_history.record_exit(
            self.state_dir, "198.51.100.1", loc="US", ts=t + 180
        )

        stored = json.loads(
            (self.state_dir / exit_history.HISTORY_FILENAME).read_text(encoding="utf-8")
        )["entries"]
        self.assertEqual(len(stored), 3)
        self.assertEqual(stored[0]["ts"], t + 60)
        self.assertEqual(summary["unique_ips"], 2)
        self.assertEqual(summary["drift_count"], 2)
        self.assertEqual(summary["last_ts"], t + 180)
        self.assertEqual(
            [item["ip_masked"] for item in summary["recent"]],
            ["198.51.*.*", "203.0.*.*", "198.51.*.*"],
        )
        self.assertEqual([item["ts"] for item in summary["recent"]], [t + 180, t + 120, t + 60])

    def test_max_entries_and_recent_cap(self):
        t = 1_700_000_000
        for i in range(exit_history.MAX_ENTRIES + 20):
            ip = f"198.51.{i // 256}.{i % 256}"
            exit_history.record_exit(self.state_dir, ip, loc="US", ts=t + i)

        stored = json.loads(
            (self.state_dir / exit_history.HISTORY_FILENAME).read_text(encoding="utf-8")
        )["entries"]
        self.assertEqual(len(stored), exit_history.MAX_ENTRIES)

        summary = exit_history.get_summary(self.state_dir, now_ts=t + exit_history.MAX_ENTRIES + 20)
        self.assertEqual(len(summary["recent"]), 12)
        self.assertEqual(summary["drift_count"], exit_history.MAX_ENTRIES - 1)

    def test_snapshot_merge_collision_and_clear(self):
        t = 1_700_000_000
        exit_history.record_exit(self.state_dir, "198.51.100.1", loc="US", ts=t)
        exit_history.record_exit(self.state_dir, "2001:0db8::0001", loc="US", ts=t + 10)

        snap1 = exit_history.create_reset_snapshot(
            self.state_dir,
            extra_ips=["203.0.113.9", "not-an-ip", "198.51.100.1"],
            reason="first-wipe",
            ts=t + 20,
        )
        self.assertEqual(snap1["ip_count"], 3)
        self.assertEqual(
            snap1["ips_masked"], ["198.51.*.*", "2001:db8:*:*", "203.0.*.*"]
        )

        # 第二次清理：即使 48h 历史已全部过期，仍应保留第一次快照里的旧 IP
        snap2 = exit_history.create_reset_snapshot(
            self.state_dir,
            extra_ips=["192.0.2.88"],
            reason="second-wipe",
            ts=t + exit_history.WINDOW_SECONDS + 500,
        )
        self.assertEqual(snap2["ip_count"], 4)
        self.assertEqual(
            snap2["ips_masked"],
            ["192.0.*.*", "198.51.*.*", "2001:db8:*:*", "203.0.*.*"],
        )

        # 命中 IPv4 碰撞
        hit_v4 = exit_history.check_collision(self.state_dir, "203.0.113.9")
        self.assertTrue(hit_v4["active_snapshot"])
        self.assertTrue(hit_v4["post_reset_ip_collision"])
        self.assertEqual(hit_v4["matched_ip_masked"], "203.0.*.*")
        self.assertEqual(hit_v4["snapshot_reason"], "second-wipe")
        self.assertIn("数据清理前快照 IP 相同", hit_v4["message"])

        # 命中 IPv6 规范化碰撞
        hit_v6 = exit_history.check_collision(self.state_dir, "2001:db8:0:0::1")
        self.assertTrue(hit_v6["post_reset_ip_collision"])
        self.assertEqual(hit_v6["matched_ip_masked"], "2001:db8:*:*")

        # 未命中新 IP
        miss = exit_history.check_collision(self.state_dir, "198.51.100.99")
        self.assertTrue(miss["active_snapshot"])
        self.assertFalse(miss["post_reset_ip_collision"])
        self.assertEqual(miss["matched_ip_masked"], "")
        self.assertEqual(miss["message"], "")

        # get_summary 同步暴露碰撞状态
        summary_hit = exit_history.get_summary(
            self.state_dir,
            current_ip="203.0.113.9",
            now_ts=t + exit_history.WINDOW_SECONDS + 600,
        )
        self.assertTrue(summary_hit["post_reset_ip_collision"])
        self.assertTrue(summary_hit["snapshot"]["post_reset_ip_collision"])

        # 清除快照后不再碰撞
        cleared = exit_history.clear_reset_snapshot(self.state_dir)
        self.assertEqual(cleared, {"ok": True, "cleared": True})
        after_clear = exit_history.check_collision(self.state_dir, "203.0.113.9")
        self.assertFalse(after_clear["active_snapshot"])
        self.assertFalse(after_clear["post_reset_ip_collision"])
        self.assertIsNone(after_clear["snapshot_created_at"])

        # 重复清除安全返回 cleared=False
        cleared_again = exit_history.clear_reset_snapshot(self.state_dir)
        self.assertEqual(cleared_again, {"ok": True, "cleared": False})

        # 快照 IP 超过 10 个时 snapshot_ips_masked 截断为 10 条，但 snapshot_ip_count 保留全量
        many_ips = [f"198.51.100.{i}" for i in range(1, 13)]
        exit_history.create_reset_snapshot(
            self.state_dir,
            extra_ips=many_ips,
            ts=t + exit_history.WINDOW_SECONDS + 999,
        )
        many_check = exit_history.check_collision(self.state_dir, "198.51.100.12")
        self.assertEqual(many_check["snapshot_ip_count"], 12)
        self.assertEqual(len(many_check["snapshot_ips_masked"]), 10)
        self.assertTrue(many_check["post_reset_ip_collision"])

    def test_symlink_protection(self):
        self.state_dir.mkdir(mode=0o700)
        victim = self.root / "victim.json"
        victim.write_text('{"sentinel": true}\n', encoding="utf-8")

        # 1. exit_history.json 为符号链接：读写均拒绝且不改动目标文件
        hist_link = self.state_dir / exit_history.HISTORY_FILENAME
        hist_link.symlink_to(victim)
        with self.assertRaises(PermissionError):
            exit_history.record_exit(self.state_dir, "198.51.100.5", loc="US", ts=1000)
        with self.assertRaises(PermissionError):
            exit_history.get_summary(self.state_dir, now_ts=1000)
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"sentinel": true}\n')
        hist_link.unlink()

        # 2. pre_reset_exits.json 为符号链接：写入、读取、删除均拒绝且不改动目标文件
        snap_link = self.state_dir / exit_history.SNAPSHOT_FILENAME
        snap_link.symlink_to(victim)
        with self.assertRaises(PermissionError):
            exit_history.create_reset_snapshot(
                self.state_dir, extra_ips=["198.51.100.5"], ts=1000
            )
        with self.assertRaises(PermissionError):
            exit_history.check_collision(self.state_dir, "198.51.100.5")
        with self.assertRaises(PermissionError):
            exit_history.clear_reset_snapshot(self.state_dir)
        self.assertTrue(victim.exists())
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"sentinel": true}\n')
        snap_link.unlink()

        # 3. state_dir 本身为符号链接：拒绝写入与读取
        real_target_dir = self.root / "real_target"
        real_target_dir.mkdir(mode=0o700)
        dir_link = self.root / "state_link"
        dir_link.symlink_to(real_target_dir)
        with self.assertRaises(PermissionError):
            exit_history.record_exit(dir_link, "198.51.100.5", loc="US", ts=1000)
        with self.assertRaises(PermissionError):
            exit_history.create_reset_snapshot(dir_link, extra_ips=["198.51.100.5"], ts=1000)
        with self.assertRaises(PermissionError):
            exit_history.check_collision(dir_link, "198.51.100.5")
        with self.assertRaises(PermissionError):
            exit_history.clear_reset_snapshot(dir_link)
        self.assertEqual(list(real_target_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
