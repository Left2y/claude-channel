"""Unit tests for engine/update_check.py (100% offline, mocked fetcher)."""

from __future__ import annotations

import json
import os
import socket
import stat
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import update_check


class UpdateCheckVersionTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(update_check.REPO, "Left2y/claude-channel")
        self.assertEqual(
            update_check.API_URL,
            "https://api.github.com/repos/Left2y/claude-channel/releases/latest",
        )
        self.assertEqual(
            update_check.RELEASE_URL_PREFIX,
            "https://github.com/Left2y/claude-channel/",
        )
        self.assertEqual(update_check.CACHE_FILENAME, "update_check.json")
        self.assertEqual(update_check.CACHE_TTL_SECONDS, 6 * 3600)

    def test_parse_version(self):
        self.assertEqual(update_check.parse_version("v3.40"), (3, 40))
        self.assertEqual(update_check.parse_version("V3.33"), (3, 33))
        self.assertEqual(update_check.parse_version("3.33"), (3, 33))
        self.assertEqual(update_check.parse_version("v3.40.1"), (3, 40, 1))
        self.assertEqual(update_check.parse_version("v3.40.0-rc.1"), (3, 40, 0))
        self.assertEqual(update_check.parse_version("3.40-beta+build42"), (3, 40))
        self.assertEqual(update_check.parse_version("not-a-version"), ())
        self.assertEqual(update_check.parse_version(""), ())

    def test_is_newer(self):
        self.assertTrue(update_check.is_newer("v3.40", "3.33"))
        self.assertTrue(update_check.is_newer("v3.40.1", "v3.40"))
        self.assertTrue(update_check.is_newer("v3.40", "v3.40-rc.1"))
        self.assertFalse(update_check.is_newer("v3.33", "3.33"))
        self.assertFalse(update_check.is_newer("v3.33.0", "3.33"))
        self.assertFalse(update_check.is_newer("v3.32", "3.33"))
        self.assertFalse(update_check.is_newer("v3.40", "v3.40.1"))
        self.assertFalse(update_check.is_newer("v3.40-alpha", "3.40"))
        self.assertFalse(update_check.is_newer("v3.40-beta.2", "v3.40.0"))
        self.assertFalse(update_check.is_newer("v3.40-rc.1", "3.40"))
        self.assertFalse(update_check.is_newer("invalid", "3.33"))


class UpdateCheckBehaviorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"

    def _release_payload(self, **overrides):
        base = {
            "tag_name": "v3.40",
            "name": "Claude Channel v3.40",
            "body": "Release highlights",
            "html_url": "https://github.com/Left2y/claude-channel/releases/tag/v3.40",
            "published_at": "2026-12-24T00:00:00Z",
        }
        base.update(overrides)
        return base

    def test_fetch_caches_with_secure_permissions_and_truncates_notes(self):
        long_body = "x" * 2000
        fetcher = Mock(return_value=self._release_payload(body=long_body))

        res = update_check.check_update(
            self.state_dir,
            "3.33",
            timeout=4.0,
            now_ts=1_700_000_000,
            fetcher=fetcher,
        )

        fetcher.assert_called_once_with(
            update_check.API_URL,
            {
                "Accept": "application/vnd.github+json",
                "User-Agent": "claude-channel/3.33",
            },
            4.0,
        )
        self.assertTrue(res["ok"])
        self.assertFalse(res["cached"])
        self.assertTrue(res["update_available"])
        self.assertEqual(res["current_version"], "3.33")
        self.assertEqual(res["latest_version"], "v3.40")
        self.assertEqual(res["release_name"], "Claude Channel v3.40")
        self.assertEqual(len(res["release_notes"]), 1200)
        self.assertEqual(
            res["release_url"],
            "https://github.com/Left2y/claude-channel/releases/tag/v3.40",
        )
        self.assertEqual(res["published_at"], "2026-12-24T00:00:00Z")
        self.assertEqual(res["error"], "")

        cache_file = self.state_dir / update_check.CACHE_FILENAME
        self.assertTrue(cache_file.is_file())
        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o600)

    def test_cache_hit_within_6h_skips_fetcher_and_recomputes_update_flag(self):
        fetcher = Mock(return_value=self._release_payload(tag_name="v3.40"))
        t0 = 1_700_000_000

        first = update_check.check_update(self.state_dir, "3.33", now_ts=t0, fetcher=fetcher)
        self.assertFalse(first["cached"])
        self.assertTrue(first["update_available"])
        self.assertEqual(fetcher.call_count, 1)

        # Within 6 hours (5h59m59s later): cached hit, fetcher not called again.
        second = update_check.check_update(
            self.state_dir,
            "3.33",
            now_ts=t0 + update_check.CACHE_TTL_SECONDS - 1,
            fetcher=fetcher,
        )
        self.assertTrue(second["ok"])
        self.assertTrue(second["cached"])
        self.assertTrue(second["update_available"])
        self.assertEqual(fetcher.call_count, 1)

        # User upgraded to 3.40 locally: cached entry still reused, update_available recomputed to False.
        third = update_check.check_update(
            self.state_dir,
            "3.40",
            now_ts=t0 + 60,
            fetcher=fetcher,
        )
        self.assertTrue(third["cached"])
        self.assertEqual(third["current_version"], "3.40")
        self.assertFalse(third["update_available"])
        self.assertEqual(fetcher.call_count, 1)

    def test_cache_expiry_clock_skew_and_force_refresh(self):
        t0 = 1_700_000_000
        fetcher = Mock(
            side_effect=[
                self._release_payload(tag_name="v3.40"),
                self._release_payload(tag_name="v3.41"),
                self._release_payload(tag_name="v3.42"),
                self._release_payload(tag_name="v3.43"),
            ]
        )

        r1 = update_check.check_update(self.state_dir, "3.33", now_ts=t0, fetcher=fetcher)
        self.assertEqual(r1["latest_version"], "v3.40")

        # Expired at exact TTL boundary -> re-fetches.
        r2 = update_check.check_update(
            self.state_dir,
            "3.33",
            now_ts=t0 + update_check.CACHE_TTL_SECONDS,
            fetcher=fetcher,
        )
        self.assertFalse(r2["cached"])
        self.assertEqual(r2["latest_version"], "v3.41")

        # Future clock skew (now < checked_at) -> ignores cache and re-fetches.
        r3 = update_check.check_update(
            self.state_dir,
            "3.33",
            now_ts=t0 + update_check.CACHE_TTL_SECONDS - 10,
            fetcher=fetcher,
        )
        self.assertFalse(r3["cached"])
        self.assertEqual(r3["latest_version"], "v3.42")

        # force=True ignores fresh cache.
        r4 = update_check.check_update(
            self.state_dir,
            "3.33",
            force=True,
            now_ts=t0 + update_check.CACHE_TTL_SECONDS,
            fetcher=fetcher,
        )
        self.assertFalse(r4["cached"])
        self.assertEqual(r4["latest_version"], "v3.43")
        self.assertEqual(fetcher.call_count, 4)

    def test_non_github_release_url_is_sanitized_to_fallback(self):
        bad_urls = [
            "https://evil.example.com/Left2y/claude-channel/releases/v3.40",
            "https://github.com/other-owner/claude-channel/releases/tag/v3.40",
            "http://github.com/Left2y/claude-channel/releases/tag/v3.40",
            "https://github.com/Left2y/claude-channel/../other/releases/tag/v3.40",
            "javascript:alert(1)",
            "",
            None,
        ]
        for idx, bad_url in enumerate(bad_urls):
            with self.subTest(bad_url=bad_url):
                fetcher = Mock(return_value=self._release_payload(html_url=bad_url))
                res = update_check.check_update(
                    self.state_dir,
                    "3.33",
                    force=True,
                    now_ts=1_700_000_000 + idx,
                    fetcher=fetcher,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(
                    res["release_url"],
                    "https://github.com/Left2y/claude-channel/releases/latest",
                )

    def test_network_and_parse_errors_degrade_gracefully_without_clobbering_cache(self):
        t0 = 1_700_000_000
        ok_fetcher = Mock(return_value=self._release_payload(tag_name="v3.40"))
        update_check.check_update(self.state_dir, "3.33", now_ts=t0, fetcher=ok_fetcher)
        cache_file = self.state_dir / update_check.CACHE_FILENAME
        before_cache = cache_file.read_text(encoding="utf-8")

        failures = [
            urllib.error.URLError("offline"),
            urllib.error.HTTPError(update_check.API_URL, 403, "rate limited", {}, None),
            socket.timeout("timed out"),
            ValueError("broken json"),
        ]
        for err in failures:
            with self.subTest(err=repr(err)):
                failing = Mock(side_effect=err)
                res = update_check.check_update(
                    self.state_dir,
                    "3.33",
                    force=True,
                    now_ts=t0 + 100,
                    fetcher=failing,
                )
                self.assertFalse(res["ok"])
                self.assertFalse(res["update_available"])
                self.assertEqual(res["current_version"], "3.33")
                self.assertEqual(
                    res["release_url"],
                    "https://github.com/Left2y/claude-channel/releases/latest",
                )
                self.assertTrue(res["error"])

        # Corrupted JSON string / missing tag_name also degrade gracefully.
        for bad_payload in ("{not valid json", {"name": "no tag"}):
            with self.subTest(bad_payload=bad_payload):
                res = update_check.check_update(
                    self.state_dir,
                    "3.33",
                    force=True,
                    now_ts=t0 + 200,
                    fetcher=Mock(return_value=bad_payload),
                )
                self.assertFalse(res["ok"])
                self.assertFalse(res["update_available"])

        # Existing cache file was never overwritten by failed requests.
        self.assertEqual(cache_file.read_text(encoding="utf-8"), before_cache)

    def test_symlink_cache_file_is_rejected_on_read_and_write(self):
        t0 = 1_700_000_000
        self.state_dir.mkdir(mode=0o700)
        decoy = self.root / "decoy.json"
        decoy_content = json.dumps(
            {
                "ok": True,
                "checked_at": t0,
                "latest_version": "v9.99",
                "release_name": "spoofed",
                "release_notes": "spoofed",
                "release_url": "https://github.com/Left2y/claude-channel/releases/tag/v9.99",
                "published_at": "2026-12-24T00:00:00Z",
            }
        )
        decoy.write_text(decoy_content, encoding="utf-8")
        cache_link = self.state_dir / update_check.CACHE_FILENAME
        cache_link.symlink_to(decoy)

        fetcher = Mock(return_value=self._release_payload(tag_name="v3.40"))
        res = update_check.check_update(self.state_dir, "3.33", now_ts=t0 + 10, fetcher=fetcher)

        # Must NOT trust spoofed symlink cache; must fetch live instead.
        fetcher.assert_called_once()
        self.assertTrue(res["ok"])
        self.assertFalse(res["cached"])
        self.assertEqual(res["latest_version"], "v3.40")
        # Must NOT overwrite decoy target or replace the symlink.
        self.assertTrue(cache_link.is_symlink())
        self.assertEqual(decoy.read_text(encoding="utf-8"), decoy_content)

        # Direct _write_cache raises OSError on symlink.
        with self.assertRaises(OSError):
            update_check._write_cache(str(self.state_dir), res)
        self.assertEqual(decoy.read_text(encoding="utf-8"), decoy_content)

    def test_symlink_state_dir_is_rejected(self):
        t0 = 1_700_000_000
        real_dir = self.root / "real_dir"
        real_dir.mkdir(mode=0o700)
        link_dir = self.root / "link_state"
        link_dir.symlink_to(real_dir)

        fetcher = Mock(return_value=self._release_payload(tag_name="v3.40"))
        res = update_check.check_update(link_dir, "3.33", now_ts=t0, fetcher=fetcher)
        self.assertTrue(res["ok"])
        self.assertFalse((real_dir / update_check.CACHE_FILENAME).exists())
        with self.assertRaises(OSError):
            update_check._write_cache(str(link_dir), res)

    def test_default_fetcher_uses_expected_request_headers(self):
        payload = self._release_payload(tag_name="v3.45")
        resp_mock = MagicMock()
        resp_mock.read.return_value = json.dumps(payload).encode("utf-8")
        resp_ctx = MagicMock()
        resp_ctx.__enter__.return_value = resp_mock
        resp_ctx.__exit__.return_value = False

        with patch("update_check.urllib.request.urlopen", return_value=resp_ctx) as urlopen_mock:
            res = update_check.check_update(
                self.state_dir,
                "3.33",
                timeout=3.5,
                now_ts=1_700_000_000,
            )

        self.assertTrue(res["ok"])
        self.assertEqual(res["latest_version"], "v3.45")
        self.assertTrue(res["update_available"])
        req = urlopen_mock.call_args[0][0]
        self.assertEqual(req.full_url, update_check.API_URL)
        self.assertEqual(req.get_header("Accept"), "application/vnd.github+json")
        self.assertEqual(req.get_header("User-agent"), "claude-channel/3.33")
        self.assertEqual(urlopen_mock.call_args[1]["timeout"], 3.5)


if __name__ == "__main__":
    unittest.main()
