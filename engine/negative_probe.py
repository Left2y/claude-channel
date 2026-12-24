"""Lightweight active negative probes that bypass local proxy settings.

Probes check whether raw direct outbound channels (UDP/53 DNS, UDP STUN,
direct IPv6 TCP) can bypass the proxy/TUN boundary. Pure Python 3.9+ stdlib.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import errno
import ipaddress
import os
import socket
import struct
import time

MAX_TIMEOUT = 1.8
DEFAULT_TIMEOUT = 1.5
_MIN_TIMEOUT = 0.2

_STUN_BINDING_REQUEST = 0x0001
_STUN_BINDING_SUCCESS = 0x0101
_STUN_MAGIC_COOKIE = 0x2112A442
_STUN_COOKIE_BYTES = struct.pack("!I", _STUN_MAGIC_COOKIE)
_STUN_ATTR_MAPPED_ADDRESS = 0x0001
_STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020

_EXPOSURE_META = {
    "blocked": ("ok", "已阻断"),
    "exposed": ("warn", "存在暴露"),
    "untested": ("na", "未检测"),
}

_UDP_BLOCKED_ERRNOS = frozenset(
    err
    for err in (
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "EPERM", None),
        getattr(errno, "EACCES", None),
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "ENETDOWN", None),
    )
    if err is not None
)

_STUN_BLOCKED_ERRNOS = _UDP_BLOCKED_ERRNOS | frozenset(
    err
    for err in (
        getattr(errno, "EAFNOSUPPORT", None),
        getattr(errno, "EADDRNOTAVAIL", None),
    )
    if err is not None
)

_IPV6_BLOCKED_ERRNOS = frozenset(
    err
    for err in (
        getattr(errno, "EAFNOSUPPORT", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "EADDRNOTAVAIL", None),
        getattr(errno, "EPERM", None),
        getattr(errno, "EACCES", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "ENETDOWN", None),
        getattr(errno, "EPROTONOSUPPORT", None),
    )
    if err is not None
)


def _clamp_timeout(timeout: float) -> float:
    """Clamp per-probe timeout into [0.2, MAX_TIMEOUT]."""
    try:
        value = float(timeout)
    except (TypeError, ValueError):
        value = DEFAULT_TIMEOUT
    if value != value:  # NaN
        value = DEFAULT_TIMEOUT
    return max(_MIN_TIMEOUT, min(value, MAX_TIMEOUT))


def _make_item(
    key: str,
    title: str,
    exposure: str,
    detail: str,
    elapsed_ms: float,
    target: str,
) -> dict:
    state, label = _EXPOSURE_META[exposure]
    return {
        "key": key,
        "title": title,
        "exposure": exposure,
        "state": state,
        "label": label,
        "detail": detail,
        "elapsed_ms": int(max(0, round(elapsed_ms))),
        "target": target,
    }


def mask_ip(ip_str: str) -> str:
    """Mask an IPv4/IPv6 address so full plaintext IPs are never exposed."""
    if not isinstance(ip_str, str) or not ip_str.strip():
        return ""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv4Address):
        parts = str(addr).split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    if addr.ipv4_mapped is not None:
        parts = str(addr.ipv4_mapped).split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    hextets = addr.exploded.split(":")
    return f"{int(hextets[0], 16):x}:{int(hextets[1], 16):x}:*:*"


def build_dns_query(domain: str = "cloudflare.com", txid: int | None = None) -> tuple[int, bytes]:
    """Build a minimal valid RFC 1035 UDP DNS A-record standard query (RD=1)."""
    if not isinstance(domain, str):
        raise ValueError("DNS domain must be a string")
    cleaned = domain.strip().strip(".")
    if not cleaned:
        raise ValueError("DNS domain must not be empty")

    labels = cleaned.split(".")
    qname_parts: list[bytes] = []
    for label in labels:
        raw = label.encode("ascii")
        if not (1 <= len(raw) <= 63):
            raise ValueError(f"Invalid DNS label length: {label!r}")
        qname_parts.append(bytes([len(raw)]) + raw)
    qname = b"".join(qname_parts) + b"\x00"

    if txid is None:
        txid_int = struct.unpack("!H", os.urandom(2))[0]
    else:
        txid_int = int(txid) & 0xFFFF

    # Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack("!HHHHHH", txid_int, 0x0100, 1, 0, 0, 0)
    # Question: QNAME + QTYPE=A(1) + QCLASS=IN(1)
    question = qname + struct.pack("!HH", 1, 1)
    return txid_int, header + question


def parse_dns_response(data: bytes, expected_txid: int) -> bool:
    """Validate minimal RFC 1035 DNS response header (len >= 12, txid match, QR=1)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        return False
    resp_txid = struct.unpack("!H", data[:2])[0]
    if resp_txid != (int(expected_txid) & 0xFFFF):
        return False
    return bool(data[2] & 0x80)


def probe_udp53(
    target: tuple[str, int] = ("1.1.1.1", 53),
    timeout: float = DEFAULT_TIMEOUT,
    domain: str = "cloudflare.com",
) -> dict:
    """Send a raw direct UDP/53 DNS query bypassing proxy settings."""
    key = "probe_udp53"
    title = "裸 UDP/53 直连 DNS"
    effective_timeout = _clamp_timeout(timeout)
    host = str(target[0])
    port = int(target[1])
    target_str = f"{host}:{port}"
    start = time.monotonic()

    try:
        txid, packet = build_dns_query(domain=domain)
    except ValueError as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(key, title, "untested", f"无法构造 DNS 查询报文：{exc}", elapsed, target_str)

    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(effective_timeout)
        sock.sendto(packet, (host, port))
        data, _addr = sock.recvfrom(512)
        elapsed = (time.monotonic() - start) * 1000.0
        if parse_dns_response(data, txid):
            return _make_item(
                key,
                title,
                "exposed",
                f"直连 {target_str} 收到有效 DNS 应答，宿主机裸 UDP/53 未被系统或 TUN 阻断。",
                elapsed,
                target_str,
            )
        return _make_item(
            key,
            title,
            "untested",
            f"向 {target_str} 发起探测后收到非有效 DNS 报文，无法确认暴露状态。",
            elapsed,
            target_str,
        )
    except (socket.timeout, TimeoutError):
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "blocked",
            f"直连 {target_str} 在 {effective_timeout:.1f}s 内超时无应答，裸 UDP/53 已被阻断。",
            elapsed,
            target_str,
        )
    except (ConnectionRefusedError, PermissionError) as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "blocked",
            f"直连 {target_str} 被系统或网络拒绝（{exc.__class__.__name__}），裸 UDP/53 已被阻断。",
            elapsed,
            target_str,
        )
    except socket.gaierror as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "untested",
            f"无法解析目标地址 {target_str}（{exc}），未能发起裸 UDP/53 探测。",
            elapsed,
            target_str,
        )
    except OSError as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        if exc.errno in _UDP_BLOCKED_ERRNOS:
            return _make_item(
                key,
                title,
                "blocked",
                f"直连 {target_str} 不可达或被拒绝（errno={exc.errno}），裸 UDP/53 已被阻断。",
                elapsed,
                target_str,
            )
        return _make_item(
            key,
            title,
            "untested",
            f"本机环境异常导致无法发起裸 UDP/53 探测（{exc}）。",
            elapsed,
            target_str,
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def build_stun_request(txid: bytes | None = None) -> tuple[bytes, bytes]:
    """Build a strict 20-byte RFC 5389 STUN Binding Request."""
    if txid is None:
        txid_bytes = os.urandom(12)
    else:
        if not isinstance(txid, (bytes, bytearray)) or len(txid) != 12:
            raise ValueError("STUN transaction ID must be exactly 12 bytes")
        txid_bytes = bytes(txid)

    packet = struct.pack(
        "!HHI12s",
        _STUN_BINDING_REQUEST,
        0x0000,
        _STUN_MAGIC_COOKIE,
        txid_bytes,
    )
    return txid_bytes, packet


def parse_stun_response(data: bytes, expected_txid: bytes) -> str | None:
    """Parse an RFC 5389 STUN Binding Success Response.

    Returns the mapped public IP string (preferring XOR-MAPPED-ADDRESS 0x0020
    and falling back to MAPPED-ADDRESS 0x0001), an empty string "" when the
    Binding Success Response is valid but omits mapped-address attributes, or
    None if the packet is not a valid matching Binding Success Response.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < 20:
        return None
    if not isinstance(expected_txid, (bytes, bytearray)) or len(expected_txid) != 12:
        return None

    msg_type, msg_len, magic_cookie, resp_txid = struct.unpack("!HHI12s", data[:20])
    if msg_type != _STUN_BINDING_SUCCESS:
        return None
    if magic_cookie != _STUN_MAGIC_COOKIE:
        return None
    if resp_txid != bytes(expected_txid):
        return None

    end = min(len(data), 20 + msg_len)
    offset = 20
    xor_ip: str | None = None
    mapped_ip: str | None = None
    xor_v6_mask = _STUN_COOKIE_BYTES + bytes(expected_txid)

    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        val_start = offset + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        val = data[val_start:val_end]
        # RFC 5389 attributes are aligned to 4-byte boundaries.
        offset = val_start + ((attr_len + 3) & ~3)

        if attr_type == _STUN_ATTR_XOR_MAPPED_ADDRESS and xor_ip is None:
            if len(val) >= 8 and val[1] == 0x01:
                raw_ip = bytes(a ^ b for a, b in zip(val[4:8], _STUN_COOKIE_BYTES))
                xor_ip = str(ipaddress.IPv4Address(raw_ip))
            elif len(val) >= 20 and val[1] == 0x02:
                raw_ip = bytes(a ^ b for a, b in zip(val[4:20], xor_v6_mask))
                xor_ip = str(ipaddress.IPv6Address(raw_ip))
        elif attr_type == _STUN_ATTR_MAPPED_ADDRESS and mapped_ip is None:
            if len(val) >= 8 and val[1] == 0x01:
                mapped_ip = str(ipaddress.IPv4Address(val[4:8]))
            elif len(val) >= 20 and val[1] == 0x02:
                mapped_ip = str(ipaddress.IPv6Address(val[4:20]))

    if xor_ip is not None:
        return xor_ip
    if mapped_ip is not None:
        return mapped_ip
    return ""


def _resolve_stun_target(host: str, port: int) -> tuple[int, tuple]:
    infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    ipv4 = [info for info in infos if info[0] == socket.AF_INET]
    if ipv4:
        return ipv4[0][0], ipv4[0][4]
    ipv6 = [info for info in infos if info[0] == socket.AF_INET6]
    if ipv6:
        return ipv6[0][0], ipv6[0][4]
    raise socket.gaierror(f"No usable UDP address for {host}:{port}")


def probe_stun(
    targets: tuple[tuple[str, int], ...] = (
        ("stun.cloudflare.com", 3478),
        ("stun.l.google.com", 19302),
    ),
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Send direct 20-byte RFC 5389 STUN Binding Requests within the timeout budget."""
    key = "probe_stun"
    title = "STUN UDP 公网反射"
    effective_timeout = _clamp_timeout(timeout)
    target_list = [(str(h), int(p)) for h, p in targets]
    all_targets_str = ", ".join(f"{h}:{p}" for h, p in target_list) if target_list else ""
    start = time.monotonic()

    if not target_list:
        return _make_item(key, title, "untested", "未配置 STUN 探测目标。", 0.0, all_targets_str)

    deadline = start + effective_timeout
    resolved_count = 0
    blocked_count = 0
    last_local_error: Exception | None = None
    unexpected_response = False

    for idx, (host, port) in enumerate(target_list):
        remaining = deadline - time.monotonic()
        if remaining <= 0.02:
            break

        try:
            family, sockaddr = _resolve_stun_target(host, port)
        except socket.gaierror:
            continue

        resolved_count += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0.02:
            blocked_count += 1
            break

        remaining_targets = len(target_list) - idx
        per_target_timeout = min(remaining, max(_MIN_TIMEOUT, remaining / remaining_targets))
        txid, packet = build_stun_request()

        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(per_target_timeout)
            sock.sendto(packet, sockaddr)
            data, _addr = sock.recvfrom(1024)
            mapped = parse_stun_response(data, txid)
            if mapped is not None:
                elapsed = (time.monotonic() - start) * 1000.0
                masked = mask_ip(mapped)
                if masked:
                    detail = (
                        f"直连 STUN ({host}:{port}) 收到有效公网反射应答"
                        f"（脱敏地址：{masked}），裸 UDP 可能暴露真实出口。"
                    )
                else:
                    detail = f"直连 STUN ({host}:{port}) 收到有效 Binding Success 应答，裸 UDP 未被阻断。"
                return _make_item(key, title, "exposed", detail, elapsed, f"{host}:{port}")
            unexpected_response = True
        except (socket.timeout, TimeoutError, ConnectionRefusedError, PermissionError):
            blocked_count += 1
        except OSError as exc:
            if exc.errno in _STUN_BLOCKED_ERRNOS:
                blocked_count += 1
            else:
                last_local_error = exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    elapsed = (time.monotonic() - start) * 1000.0
    if resolved_count == 0:
        return _make_item(
            key,
            title,
            "untested",
            f"全部 STUN 目标均无法解析域名（{all_targets_str}），未能发起探测。",
            elapsed,
            all_targets_str,
        )
    if blocked_count > 0 and last_local_error is None and not unexpected_response:
        return _make_item(
            key,
            title,
            "blocked",
            f"已解析 STUN 目标但直连 UDP 探测超时或被拒绝（{all_targets_str}），STUN 反射已被阻断。",
            elapsed,
            all_targets_str,
        )
    if blocked_count > 0 and not unexpected_response:
        return _make_item(
            key,
            title,
            "blocked",
            f"STUN 直连 UDP 探测已被阻断（{all_targets_str}）。",
            elapsed,
            all_targets_str,
        )
    if unexpected_response:
        return _make_item(
            key,
            title,
            "untested",
            f"向 STUN 目标（{all_targets_str}）发包后收到非标准 STUN 响应，无法确认暴露状态。",
            elapsed,
            all_targets_str,
        )
    return _make_item(
        key,
        title,
        "untested",
        f"本机环境异常导致无法完成 STUN 探测（{last_local_error}）。",
        elapsed,
        all_targets_str,
    )


def probe_ipv6(
    target: tuple[str, int] = ("2606:4700:4700::1111", 443),
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Attempt a direct IPv6 TCP handshake bypassing all proxy environment variables."""
    key = "probe_ipv6"
    title = "IPv6 直连出站"
    effective_timeout = _clamp_timeout(timeout)
    host = str(target[0])
    port = int(target[1])
    target_str = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    start = time.monotonic()

    sock = None
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(effective_timeout)
        sock.connect((host, port))
        try:
            sock.close()
        finally:
            sock = None
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "exposed",
            f"直连 {target_str} TCP 握手成功，IPv6 出站未被阻断，存在绕过 IPv4 代理风险。",
            elapsed,
            target_str,
        )
    except (socket.timeout, TimeoutError):
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "blocked",
            f"直连 {target_str} 在 {effective_timeout:.1f}s 内超时，IPv6 直连已被阻断。",
            elapsed,
            target_str,
        )
    except (ConnectionRefusedError, PermissionError) as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "blocked",
            f"直连 {target_str} 被拒绝（{exc.__class__.__name__}），IPv6 直连已被阻断。",
            elapsed,
            target_str,
        )
    except OSError as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        if exc.errno in _IPV6_BLOCKED_ERRNOS:
            return _make_item(
                key,
                title,
                "blocked",
                f"直连 {target_str} 不可达或本机未启用 IPv6（errno={exc.errno}），IPv6 直连已被阻断。",
                elapsed,
                target_str,
            )
        return _make_item(
            key,
            title,
            "untested",
            f"IPv6 探测初始化异常（{exc}），未能确认状态。",
            elapsed,
            target_str,
        )
    except Exception as exc:
        elapsed = (time.monotonic() - start) * 1000.0
        return _make_item(
            key,
            title,
            "untested",
            f"IPv6 探测发生意外错误（{exc}），未能确认状态。",
            elapsed,
            target_str,
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def run_probes(timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Run UDP/53, STUN, and IPv6 negative probes concurrently."""
    effective_timeout = _clamp_timeout(timeout)
    probe_specs = (
        ("probe_udp53", "裸 UDP/53 直连 DNS", probe_udp53),
        ("probe_stun", "STUN UDP 公网反射", probe_stun),
        ("probe_ipv6", "IPv6 直连出站", probe_ipv6),
    )

    items: list[dict] = []
    with ThreadPoolExecutor(max_workers=len(probe_specs)) as pool:
        futures = [
            (key, title, pool.submit(fn, timeout=effective_timeout))
            for key, title, fn in probe_specs
        ]
        for key, title, fut in futures:
            try:
                items.append(fut.result())
            except Exception as exc:
                items.append(
                    _make_item(
                        key,
                        title,
                        "untested",
                        f"探针执行异常（{exc}），未能确认状态。",
                        0.0,
                        "",
                    )
                )

    summary = {"blocked": 0, "exposed": 0, "untested": 0}
    for item in items:
        exposure = item.get("exposure", "untested")
        if exposure in summary:
            summary[exposure] += 1
        else:
            summary["untested"] += 1

    return {
        "ok": True,
        "ts": int(time.time()),
        "timeout_sec": effective_timeout,
        "summary": summary,
        "items": items,
    }
