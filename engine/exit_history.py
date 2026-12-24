#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
出口 IP 48 小时滑动窗口记录与清理前快照碰撞检测
===============================================
仅记录脱敏所需的最小出口信息（IP、时间戳、地区码），绝不保存账号凭据、
节点名称或其他敏感信息；全部状态文件均采用 0700 目录 + 0600 原子写入，
并在读写及删除环节拒绝跟随符号链接。零第三方依赖。
"""
from __future__ import annotations

import errno
import ipaddress
import json
import os
import stat
import tempfile
import time


WINDOW_SECONDS = 48 * 3600
HISTORY_FILENAME = "exit_history.json"
SNAPSHOT_FILENAME = "pre_reset_exits.json"
MAX_ENTRIES = 512

COLLISION_WARNING_MESSAGE = (
    "警告：当前出口 IP 与数据清理前快照 IP 相同，请更换住宅节点后再使用 Claude，避免账号关联风控。"
)


def _normalize_ip(ip) -> str | None:
    if not isinstance(ip, str):
        return None
    raw = ip.strip()
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _sanitize_loc(loc) -> str:
    if loc is None:
        return ""
    return str(loc).replace("\r", " ").replace("\n", " ").strip()[:16]


def _sanitize_reason(reason) -> str:
    if reason is None:
        return "wipe"
    cleaned = str(reason).replace("\r", " ").replace("\n", " ").strip()[:64]
    return cleaned or "wipe"


def mask_ip(ip: str) -> str:
    """脱敏显示：IPv4 保留前两段 a.b.*.*，IPv6 保留前两组 g1:g2:*:*。"""
    if not isinstance(ip, str):
        return ""
    raw = ip.strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        if ":" in raw:
            groups = raw.split(":")
            if len(groups) >= 2:
                return f"{groups[0]}:{groups[1]}:*:*"
            return raw[:6] + "***"
        parts = raw.split(".")
        return f"{parts[0]}.{parts[1]}.*.*" if len(parts) == 4 else raw[:6] + "***"

    if isinstance(addr, ipaddress.IPv4Address):
        parts = str(addr).split(".")
        return f"{parts[0]}.{parts[1]}.*.*"

    groups = [g.lstrip("0") or "0" for g in addr.exploded.split(":")]
    return f"{groups[0]}:{groups[1]}:*:*"


def _ensure_private_dir(state_dir) -> str:
    directory = os.fspath(state_dir)
    if os.path.islink(directory):
        raise PermissionError(f"状态目录不能是符号链接：{directory}")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    try:
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise PermissionError(f"无法安全打开状态目录：{directory}") from exc
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.getuid():
            raise PermissionError(f"状态目录不属于当前用户：{directory}")
        os.fchmod(dfd, 0o700)
    finally:
        os.close(dfd)
    return directory


def _open_private_dir_readonly(state_dir) -> int | None:
    directory = os.fspath(state_dir)
    if os.path.islink(directory):
        raise PermissionError(f"状态目录不能是符号链接：{directory}")
    try:
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PermissionError(f"无法安全打开状态目录：{directory}") from exc
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.getuid():
            raise PermissionError(f"状态目录不属于当前用户：{directory}")
    except BaseException:
        os.close(dfd)
        raise
    return dfd


def _check_regular_target(path: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"拒绝写入符号链接目标：{path}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"拒绝写入非普通文件：{path}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"目标文件不属于当前用户：{path}")


def _write_private_json(state_dir, filename: str, payload) -> None:
    directory = _ensure_private_dir(state_dir)
    target = os.path.join(directory, filename)
    _check_regular_target(target)

    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=directory,
            prefix=f".{filename}.",
            mode="wb",
            delete=False,
        ) as stream:
            tmp_path = stream.name
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _check_regular_target(target)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _read_private_json(state_dir, filename: str):
    dfd = _open_private_dir_readonly(state_dir)
    if dfd is None:
        return None
    target = os.path.join(os.fspath(state_dir), filename)
    try:
        if os.path.islink(target):
            raise PermissionError(f"拒绝读取符号链接文件：{target}")
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"拒绝读取符号链接文件：{target}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"拒绝读取非普通文件：{target}")
            if st.st_uid != os.getuid():
                raise PermissionError(f"文件不属于当前用户：{target}")
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                fd = -1
                try:
                    return json.load(stream)
                except ValueError:
                    return None
        finally:
            if fd != -1:
                os.close(fd)
    finally:
        os.close(dfd)


def _load_entries(state_dir, now_ts: int) -> list[dict]:
    data = _read_private_json(state_dir, HISTORY_FILENAME)
    if data is None:
        return []
    if isinstance(data, dict):
        raw_entries = data.get("entries", [])
    elif isinstance(data, list):
        raw_entries = data
    else:
        return []
    if not isinstance(raw_entries, list):
        return []

    cutoff = now_ts - WINDOW_SECONDS
    entries: list[dict] = []
    for item in raw_entries:
        if not isinstance(item, dict):
            continue
        norm_ip = _normalize_ip(item.get("ip"))
        raw_ts = item.get("ts")
        if norm_ip is None or isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
            continue
        ts_val = int(raw_ts)
        if ts_val < cutoff:
            continue
        entries.append({
            "ip": norm_ip,
            "ts": ts_val,
            "loc": _sanitize_loc(item.get("loc", "")),
        })
    return entries[-MAX_ENTRIES:]


def _load_snapshot(state_dir) -> tuple[int | None, str, list[str]]:
    data = _read_private_json(state_dir, SNAPSHOT_FILENAME)
    if not isinstance(data, dict):
        return None, "", []

    raw_created = data.get("created_at")
    created_at = (
        int(raw_created)
        if not isinstance(raw_created, bool) and isinstance(raw_created, (int, float))
        else None
    )
    reason = str(data.get("reason") or "").replace("\r", " ").replace("\n", " ").strip()[:64]

    raw_ips = data.get("ips", [])
    ips: list[str] = []
    seen: set[str] = set()
    if isinstance(raw_ips, list):
        for item in raw_ips:
            norm = _normalize_ip(item)
            if norm is not None and norm not in seen:
                seen.add(norm)
                ips.append(norm)
    return created_at, reason, ips


def _build_summary(
    entries: list[dict],
    snapshot: dict,
    current_ip: str = "",
) -> dict:
    unique_ips = len({e["ip"] for e in entries})
    drift_count = sum(
        1 for prev, curr in zip(entries, entries[1:]) if prev["ip"] != curr["ip"]
    )
    locs = sorted({e["loc"] for e in entries if e["loc"]})
    last_ts = max((e["ts"] for e in entries), default=None)
    norm_current = _normalize_ip(current_ip)
    recent = [
        {
            "ip_masked": mask_ip(e["ip"]),
            "ts": e["ts"],
            "loc": e["loc"],
        }
        for e in reversed(entries[-12:])
    ]
    return {
        "window_hours": WINDOW_SECONDS // 3600,
        "unique_ips": unique_ips,
        "drift_count": drift_count,
        "locs": locs,
        "last_ts": last_ts,
        "current_ip_masked": mask_ip(norm_current) if norm_current else "",
        "recent": recent,
        "snapshot": snapshot,
        "post_reset_ip_collision": bool(snapshot["post_reset_ip_collision"]),
    }


def record_exit(state_dir, ip, loc="", ts=None) -> dict:
    """记录一次有效出口 IP，裁剪 48h 过期记录并更新本地私有历史文件。"""
    now = int(time.time()) if ts is None else int(ts)
    norm_ip = _normalize_ip(ip)
    if norm_ip is None:
        return get_summary(state_dir, current_ip="", now_ts=now)

    clean_loc = _sanitize_loc(loc)
    entries = _load_entries(state_dir, now)

    if (
        entries
        and entries[-1]["ip"] == norm_ip
        and entries[-1]["loc"] == clean_loc
        and now >= entries[-1]["ts"]
    ):
        entries[-1]["ts"] = now
    else:
        entries.append({"ip": norm_ip, "ts": now, "loc": clean_loc})
        if len(entries) > MAX_ENTRIES:
            entries = entries[-MAX_ENTRIES:]

    _write_private_json(state_dir, HISTORY_FILENAME, {"entries": entries})
    snapshot = check_collision(state_dir, current_ip=norm_ip)
    return _build_summary(entries, snapshot, current_ip=norm_ip)


def create_reset_snapshot(state_dir, extra_ips=None, reason="wipe", ts=None) -> dict:
    """在数据清理前聚合 48h 历史、额外 IP 与已有快照 IP，持久化碰撞检测快照。"""
    now = int(time.time()) if ts is None else int(ts)
    clean_reason = _sanitize_reason(reason)

    entries = _load_entries(state_dir, now)
    _, _, existing_ips = _load_snapshot(state_dir)

    if extra_ips is None:
        extra_iter = ()
    elif isinstance(extra_ips, str):
        extra_iter = (extra_ips,)
    else:
        extra_iter = extra_ips

    merged_ips: list[str] = []
    seen: set[str] = set()

    def _add(candidate) -> None:
        norm = _normalize_ip(candidate)
        if norm is not None and norm not in seen:
            seen.add(norm)
            merged_ips.append(norm)

    for entry in entries:
        _add(entry["ip"])
    for item in extra_iter:
        _add(item)
    for old_ip in existing_ips:
        _add(old_ip)

    payload = {
        "created_at": now,
        "reason": clean_reason,
        "ips": merged_ips,
    }
    _write_private_json(state_dir, SNAPSHOT_FILENAME, payload)

    return {
        "created_at": now,
        "reason": clean_reason,
        "ip_count": len(merged_ips),
        "ips_masked": [mask_ip(ip) for ip in merged_ips],
    }


def clear_reset_snapshot(state_dir) -> dict:
    """安全删除清理前快照文件（拒绝跟随符号链接）。"""
    dfd = _open_private_dir_readonly(state_dir)
    if dfd is None:
        return {"ok": True, "cleared": False}
    target = os.path.join(os.fspath(state_dir), SNAPSHOT_FILENAME)
    try:
        try:
            st = os.lstat(SNAPSHOT_FILENAME, dir_fd=dfd)
        except FileNotFoundError:
            return {"ok": True, "cleared": False}
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"拒绝删除符号链接：{target}")
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"拒绝删除非普通文件：{target}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"快照文件不属于当前用户：{target}")
        os.unlink(SNAPSHOT_FILENAME, dir_fd=dfd)
        return {"ok": True, "cleared": True}
    finally:
        os.close(dfd)


def check_collision(state_dir, current_ip="") -> dict:
    """检测当前出口 IP 是否命中清理前快照中的任意 IP。"""
    created_at, reason, ips = _load_snapshot(state_dir)
    norm_ip = _normalize_ip(current_ip)
    matched = bool(norm_ip is not None and norm_ip in ips)
    return {
        "active_snapshot": bool(ips),
        "snapshot_created_at": created_at,
        "snapshot_reason": reason,
        "snapshot_ip_count": len(ips),
        "snapshot_ips_masked": [mask_ip(ip) for ip in ips[:10]],
        "post_reset_ip_collision": matched,
        "matched_ip_masked": mask_ip(norm_ip) if matched else "",
        "message": COLLISION_WARNING_MESSAGE if matched else "",
    }


def get_summary(state_dir, current_ip="", now_ts=None) -> dict:
    """返回 48h 窗口内出口 IP 统计摘要与清理后碰撞检测结果。"""
    now = int(time.time()) if now_ts is None else int(now_ts)
    entries = _load_entries(state_dir, now)
    snapshot = check_collision(state_dir, current_ip=current_ip)
    return _build_summary(entries, snapshot, current_ip=current_ip)
