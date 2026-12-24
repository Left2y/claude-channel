"""Unit tests for engine/negative_probe.py (100% offline, mocked sockets)."""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct
import time
import unittest
from unittest.mock import MagicMock, patch

import negative_probe


def _make_dns_response(txid: int, qr: int = 1) -> bytes:
    flags = (0x8000 if qr else 0x0000) | 0x0180
    return struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, 1, 0, 0) + b"\x00\x00\x01\x00\x01"


def _make_stun_attr(attr_type: int, value: bytes) -> bytes:
    pad = (-len(value)) % 4
    return struct.pack("!HH", attr_type, len(value)) + value + (b"\x00" * pad)


def _make_stun_response(
    txid: bytes,
    *,
    msg_type: int = 0x0101,
    cookie: int = 0x2112A442,
    attrs: list[bytes] | None = None,
) -> bytes:
    body = b"".join(attrs or [])
    header = struct.pack("!HHI12s", msg_type, len(body), cookie, txid)
    return header + body


def _make_xor_mapped_ipv4(ip_str: str, port: int = 54321) -> bytes:
    cookie_bytes = struct.pack("!I", 0x2112A442)
    xport = port ^ 0x2112
    raw_ip = ipaddress.IPv4Address(ip_str).packed
    xip = bytes(a ^ b for a, b in zip(raw_ip, cookie_bytes))
    return _make_stun_attr(0x0020, struct.pack("!BBH4s", 0, 0x01, xport, xip))


def _make_xor_mapped_ipv6(ip_str: str, txid: bytes, port: int = 54321) -> bytes:
    mask = struct.pack("!I", 0x2112A442) + txid
    xport = port ^ 0x2112
    raw_ip = ipaddress.IPv6Address(ip_str).packed
    xip = bytes(a ^ b for a, b in zip(raw_ip, mask))
    return _make_stun_attr(0x0020, struct.pack("!BBH16s", 0, 0x02, xport, xip))


def _make_mapped_ipv4(ip_str: str, port: int = 54321) -> bytes:
    raw_ip = ipaddress.IPv4Address(ip_str).packed
    return _make_stun_attr(0x0001, struct.pack("!BBH4s", 0, 0x01, port, raw_ip))


def _make_mapped_ipv6(ip_str: str, port: int = 54321) -> bytes:
    raw_ip = ipaddress.IPv6Address(ip_str).packed
    return _make_stun_attr(0x0001, struct.pack("!BBH16s", 0, 0x02, port, raw_ip))


class NegativeProbeProtocolTests(unittest.TestCase):
    def test_timeout_clamp_bounds(self):
        self.assertEqual(negative_probe.MAX_TIMEOUT, 1.8)
        self.assertEqual(negative_probe.DEFAULT_TIMEOUT, 1.5)
        self.assertEqual(negative_probe._clamp_timeout(10.0), 1.8)
        self.assertEqual(negative_probe._clamp_timeout(float("inf")), 1.8)
        self.assertEqual(negative_probe._clamp_timeout(1.8), 1.8)
        self.assertEqual(negative_probe._clamp_timeout(1.2), 1.2)
        self.assertEqual(negative_probe._clamp_timeout(0.05), 0.2)
        self.assertEqual(negative_probe._clamp_timeout(-5.0), 0.2)
        self.assertEqual(negative_probe._clamp_timeout(float("nan")), 1.5)

    def test_build_and_parse_dns_rfc1035(self):
        txid, pkt = negative_probe.build_dns_query("cloudflare.com", txid=0x1234)
        self.assertEqual(txid, 0x1234)
        self.assertEqual(len(pkt), 32)
        hdr_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", pkt[:12])
        self.assertEqual((hdr_id, flags, qd, an, ns, ar), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertEqual(pkt[12:-4], b"\x0acloudflare\x03com\x00")
        self.assertEqual(struct.unpack("!HH", pkt[-4:]), (1, 1))

        rand_txid, rand_pkt = negative_probe.build_dns_query("example.org")
        self.assertTrue(0 <= rand_txid <= 0xFFFF)
        self.assertEqual(struct.unpack("!H", rand_pkt[:2])[0], rand_txid)

        self.assertTrue(negative_probe.parse_dns_response(_make_dns_response(0x1234, qr=1), 0x1234))
        self.assertFalse(negative_probe.parse_dns_response(_make_dns_response(0x1234, qr=0), 0x1234))
        self.assertFalse(negative_probe.parse_dns_response(_make_dns_response(0x5678, qr=1), 0x1234))
        self.assertFalse(negative_probe.parse_dns_response(b"\x12\x34\x81", 0x1234))

        with self.assertRaises(ValueError):
            negative_probe.build_dns_query("")
        with self.assertRaises(ValueError):
            negative_probe.build_dns_query("a" * 64 + ".com")

    def test_build_and_parse_stun_rfc5389(self):
        txid = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
        got_txid, pkt = negative_probe.build_stun_request(txid)
        self.assertEqual(got_txid, txid)
        self.assertEqual(len(pkt), 20)
        msg_type, msg_len, cookie, pkt_txid = struct.unpack("!HHI12s", pkt)
        self.assertEqual((msg_type, msg_len, cookie, pkt_txid), (0x0001, 0, 0x2112A442, txid))

        rand_txid, rand_pkt = negative_probe.build_stun_request()
        self.assertEqual(len(rand_txid), 12)
        self.assertEqual(len(rand_pkt), 20)

        with self.assertRaises(ValueError):
            negative_probe.build_stun_request(b"short")

        # XOR-MAPPED-ADDRESS IPv4
        resp_v4 = _make_stun_response(txid, attrs=[_make_xor_mapped_ipv4("203.0.113.42")])
        self.assertEqual(negative_probe.parse_stun_response(resp_v4, txid), "203.0.113.42")

        # XOR-MAPPED-ADDRESS IPv6
        resp_v6 = _make_stun_response(txid, attrs=[_make_xor_mapped_ipv6("2001:db8:abcd::42", txid)])
        self.assertEqual(negative_probe.parse_stun_response(resp_v6, txid), "2001:db8:abcd::42")

        # Fallback MAPPED-ADDRESS IPv4 & IPv6
        resp_mapped_v4 = _make_stun_response(txid, attrs=[_make_mapped_ipv4("198.51.100.9")])
        self.assertEqual(negative_probe.parse_stun_response(resp_mapped_v4, txid), "198.51.100.9")

        resp_mapped_v6 = _make_stun_response(txid, attrs=[_make_mapped_ipv6("2606:4700::6810")])
        self.assertEqual(negative_probe.parse_stun_response(resp_mapped_v6, txid), "2606:4700::6810")

        # Preference: XOR-MAPPED-ADDRESS wins even after MAPPED-ADDRESS and padded unknown attr
        resp_both = _make_stun_response(
            txid,
            attrs=[
                _make_stun_attr(0x8022, b"abc"),  # 3 bytes -> padded to 4
                _make_mapped_ipv4("192.0.2.1"),
                _make_xor_mapped_ipv4("198.51.100.77"),
            ],
        )
        self.assertEqual(negative_probe.parse_stun_response(resp_both, txid), "198.51.100.77")

        # Valid response without mapped address returns ""
        resp_empty = _make_stun_response(txid, attrs=[])
        self.assertEqual(negative_probe.parse_stun_response(resp_empty, txid), "")

        # Invalid responses return None
        self.assertIsNone(negative_probe.parse_stun_response(b"too short", txid))
        self.assertIsNone(negative_probe.parse_stun_response(_make_stun_response(txid, msg_type=0x0111), txid))
        self.assertIsNone(negative_probe.parse_stun_response(_make_stun_response(txid, cookie=0xDEADBEEF), txid))
        self.assertIsNone(negative_probe.parse_stun_response(_make_stun_response(b"\xff" * 12), txid))

    def test_mask_ip(self):
        self.assertEqual(negative_probe.mask_ip("203.0.113.42"), "203.0.*.*")
        self.assertEqual(negative_probe.mask_ip("2001:db8:abcd::42"), "2001:db8:*:*")
        self.assertEqual(negative_probe.mask_ip(""), "")
        self.assertEqual(negative_probe.mask_ip("not-an-ip"), "")


class NegativeProbeExecutionTests(unittest.TestCase):
    def _assert_item_schema(self, item: dict, expected_key: str, exposure: str, state: str, label: str):
        for field in ("key", "title", "exposure", "state", "label", "detail", "elapsed_ms", "target"):
            self.assertIn(field, item)
        self.assertEqual(item["key"], expected_key)
        self.assertEqual(item["exposure"], exposure)
        self.assertEqual(item["state"], state)
        self.assertEqual(item["label"], label)
        self.assertIsInstance(item["elapsed_ms"], int)
        self.assertGreaterEqual(item["elapsed_ms"], 0)

    def test_probe_udp53_exposed(self):
        mock_sock = MagicMock()

        def fake_sendto(pkt, addr):
            txid = struct.unpack("!H", pkt[:2])[0]
            mock_sock.recvfrom.return_value = (_make_dns_response(txid, qr=1), addr)
            return len(pkt)

        mock_sock.sendto.side_effect = fake_sendto
        with patch("negative_probe.socket.socket", return_value=mock_sock) as sock_cls:
            res = negative_probe.probe_udp53(timeout=9.9)

        sock_cls.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
        mock_sock.settimeout.assert_called_once_with(1.8)
        mock_sock.close.assert_called_once()
        self._assert_item_schema(res, "probe_udp53", "exposed", "warn", "存在暴露")
        self.assertEqual(res["target"], "1.1.1.1:53")

    def test_probe_udp53_blocked_variants(self):
        blocked_errors = [
            socket.timeout("timed out"),
            TimeoutError("timed out"),
            ConnectionRefusedError("refused"),
            PermissionError("denied"),
            OSError(errno.ENETUNREACH, "net unreachable"),
            OSError(errno.EHOSTUNREACH, "host unreachable"),
            OSError(errno.EPERM, "eperm"),
            OSError(errno.EACCES, "eacces"),
        ]
        for err in blocked_errors:
            with self.subTest(err=repr(err)):
                mock_sock = MagicMock()
                mock_sock.recvfrom.side_effect = err
                with patch("negative_probe.socket.socket", return_value=mock_sock):
                    res = negative_probe.probe_udp53(timeout=1.5)
                self._assert_item_schema(res, "probe_udp53", "blocked", "ok", "已阻断")
                mock_sock.close.assert_called_once()

    def test_probe_udp53_untested(self):
        with patch("negative_probe.socket.socket", side_effect=OSError(errno.EMFILE, "too many open files")):
            res = negative_probe.probe_udp53()
        self._assert_item_schema(res, "probe_udp53", "untested", "na", "未检测")

        # Non-DNS garbage reply -> untested rather than exposed
        mock_sock = MagicMock()
        mock_sock.recvfrom.return_value = (b"not-dns", ("1.1.1.1", 53))
        with patch("negative_probe.socket.socket", return_value=mock_sock):
            res2 = negative_probe.probe_udp53()
        self._assert_item_schema(res2, "probe_udp53", "untested", "na", "未检测")
        mock_sock.close.assert_called_once()

    def test_probe_stun_exposed_masks_public_ip(self):
        mock_sock = MagicMock()
        leaked_ip = "198.51.100.77"

        def fake_sendto(pkt, addr):
            self.assertEqual(len(pkt), 20)
            txid = pkt[8:20]
            mock_sock.recvfrom.return_value = (
                _make_stun_response(txid, attrs=[_make_xor_mapped_ipv4(leaked_ip)]),
                addr,
            )
            return len(pkt)

        mock_sock.sendto.side_effect = fake_sendto
        fake_infos = [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("162.159.207.0", 3478))]
        with patch("negative_probe.socket.getaddrinfo", return_value=fake_infos), \
             patch("negative_probe.socket.socket", return_value=mock_sock):
            res = negative_probe.probe_stun(timeout=5.0)

        self._assert_item_schema(res, "probe_stun", "exposed", "warn", "存在暴露")
        self.assertIn("198.51.*.*", res["detail"])
        self.assertNotIn(leaked_ip, res["detail"])
        self.assertNotIn("100.77", res["detail"])
        self.assertLessEqual(mock_sock.settimeout.call_args[0][0], 1.8)
        mock_sock.close.assert_called_once()

    def test_probe_stun_exposed_masks_ipv6_and_handles_empty_mapped_addr(self):
        mock_sock = MagicMock()
        leaked_v6 = "2001:db8:abcd:1234::99"

        def fake_sendto_v6(pkt, addr):
            txid = pkt[8:20]
            mock_sock.recvfrom.return_value = (
                _make_stun_response(txid, attrs=[_make_xor_mapped_ipv6(leaked_v6, txid)]),
                addr,
            )
            return len(pkt)

        mock_sock.sendto.side_effect = fake_sendto_v6
        fake_infos = [(socket.AF_INET6, socket.SOCK_DGRAM, 17, "", ("2606:4700::1", 3478, 0, 0))]
        with patch("negative_probe.socket.getaddrinfo", return_value=fake_infos), \
             patch("negative_probe.socket.socket", return_value=mock_sock):
            res = negative_probe.probe_stun(targets=(("stun.example", 3478),), timeout=1.5)

        self._assert_item_schema(res, "probe_stun", "exposed", "warn", "存在暴露")
        self.assertIn("2001:db8:*:*", res["detail"])
        self.assertNotIn("abcd", res["detail"])
        self.assertNotIn("1234", res["detail"])

        # Valid Binding Success without mapped address still counts as exposed
        mock_sock2 = MagicMock()

        def fake_sendto_empty(pkt, addr):
            txid = pkt[8:20]
            mock_sock2.recvfrom.return_value = (_make_stun_response(txid, attrs=[]), addr)
            return len(pkt)

        mock_sock2.sendto.side_effect = fake_sendto_empty
        with patch("negative_probe.socket.getaddrinfo", return_value=fake_infos), \
             patch("negative_probe.socket.socket", return_value=mock_sock2):
            res2 = negative_probe.probe_stun(targets=(("stun.example", 3478),), timeout=1.5)
        self._assert_item_schema(res2, "probe_stun", "exposed", "warn", "存在暴露")

    def test_probe_stun_blocked_when_resolved_but_udp_blocked(self):
        mock_sock = MagicMock()
        mock_sock.recvfrom.side_effect = socket.timeout("timed out")
        fake_infos = [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("162.159.207.0", 3478))]

        # First target fails DNS, second resolves and times out -> still blocked.
        with patch(
            "negative_probe.socket.getaddrinfo",
            side_effect=[socket.gaierror(8, "nodename nor servname"), fake_infos],
        ), patch("negative_probe.socket.socket", return_value=mock_sock):
            res = negative_probe.probe_stun(timeout=1.5)

        self._assert_item_schema(res, "probe_stun", "blocked", "ok", "已阻断")
        mock_sock.close.assert_called_once()

    def test_probe_stun_untested_when_all_dns_fail(self):
        with patch(
            "negative_probe.socket.getaddrinfo",
            side_effect=socket.gaierror(8, "nodename nor servname"),
        ), patch("negative_probe.socket.socket") as sock_cls:
            res = negative_probe.probe_stun()

        self._assert_item_schema(res, "probe_stun", "untested", "na", "未检测")
        sock_cls.assert_not_called()

    def test_probe_ipv6_exposed(self):
        mock_sock = MagicMock()
        with patch("negative_probe.socket.socket", return_value=mock_sock) as sock_cls:
            res = negative_probe.probe_ipv6(timeout=8.0)

        sock_cls.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
        mock_sock.settimeout.assert_called_once_with(1.8)
        mock_sock.connect.assert_called_once_with(("2606:4700:4700::1111", 443))
        mock_sock.close.assert_called_once()
        self._assert_item_schema(res, "probe_ipv6", "exposed", "warn", "存在暴露")

    def test_probe_ipv6_blocked_variants(self):
        blocked_errors = [
            socket.timeout("timed out"),
            TimeoutError("timed out"),
            ConnectionRefusedError("refused"),
            PermissionError("denied"),
            OSError(errno.EAFNOSUPPORT, "no ipv6"),
            OSError(errno.ENETUNREACH, "net unreachable"),
            OSError(errno.EHOSTUNREACH, "host unreachable"),
            OSError(errno.EADDRNOTAVAIL, "no addr"),
            OSError(errno.EPERM, "eperm"),
            OSError(errno.EACCES, "eacces"),
            OSError(errno.ECONNRESET, "reset"),
        ]
        for err in blocked_errors:
            with self.subTest(err=repr(err)):
                mock_sock = MagicMock()
                mock_sock.connect.side_effect = err
                with patch("negative_probe.socket.socket", return_value=mock_sock):
                    res = negative_probe.probe_ipv6(timeout=1.0)
                self._assert_item_schema(res, "probe_ipv6", "blocked", "ok", "已阻断")
                mock_sock.close.assert_called_once()

    def test_probe_ipv6_untested_on_unexpected_init_error(self):
        with patch("negative_probe.socket.socket", side_effect=OSError(errno.EMFILE, "too many files")):
            res = negative_probe.probe_ipv6()
        self._assert_item_schema(res, "probe_ipv6", "untested", "na", "未检测")

    def test_run_probes_concurrent_and_summary(self):
        def slow_udp(timeout=1.5):
            time.sleep(0.12)
            return negative_probe._make_item("probe_udp53", "裸 UDP/53 直连 DNS", "blocked", "ok", 120, "1.1.1.1:53")

        def slow_stun(timeout=1.5):
            time.sleep(0.12)
            return negative_probe._make_item("probe_stun", "STUN UDP 公网反射", "exposed", "warn", 120, "stun.cloudflare.com:3478")

        def slow_v6(timeout=1.5):
            time.sleep(0.12)
            return negative_probe._make_item("probe_ipv6", "IPv6 直连出站", "untested", "na", 120, "[2606:4700:4700::1111]:443")

        start = time.monotonic()
        with patch.object(negative_probe, "probe_udp53", side_effect=slow_udp) as p_udp, \
             patch.object(negative_probe, "probe_stun", side_effect=slow_stun) as p_stun, \
             patch.object(negative_probe, "probe_ipv6", side_effect=slow_v6) as p_v6:
            report = negative_probe.run_probes(timeout=10.0)
        wall = time.monotonic() - start

        # Three 0.12s probes run concurrently should finish well under serial 0.36s.
        self.assertLess(wall, 0.32)
        p_udp.assert_called_once_with(timeout=1.8)
        p_stun.assert_called_once_with(timeout=1.8)
        p_v6.assert_called_once_with(timeout=1.8)

        self.assertTrue(report["ok"])
        self.assertIsInstance(report["ts"], int)
        self.assertEqual(report["timeout_sec"], 1.8)
        self.assertEqual(report["summary"], {"blocked": 1, "exposed": 1, "untested": 1})
        self.assertEqual([item["key"] for item in report["items"]], ["probe_udp53", "probe_stun", "probe_ipv6"])


if __name__ == "__main__":
    unittest.main()
