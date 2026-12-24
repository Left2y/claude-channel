"""Lightweight read-only GitHub Release update check with secure local caching.

Never downloads or installs updates. Pure Python 3.9+ standard library.
"""

from __future__ import annotations

import errno
import json
import os
import re
import socket
import stat
import tempfile
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

REPO = "Left2y/claude-channel"
API_URL = "https://api.github.com/repos/Left2y/claude-channel/releases/latest"
RELEASE_URL_PREFIX = "https://github.com/Left2y/claude-channel/"
DEFAULT_RELEASE_URL = "https://github.com/Left2y/claude-channel/releases/latest"
CACHE_FILENAME = "update_check.json"
CACHE_TTL_SECONDS = 6 * 3600
_MAX_NOTES_LEN = 1200
_MAX_RESPONSE_BYTES = 512 * 1024

_VERSION_RE = re.compile(
    r"^\s*[vV]?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$"
)


def _split_version(raw: str) -> tuple[tuple[int, ...], str]:
    if not isinstance(raw, str):
        return (), ""
    match = _VERSION_RE.fullmatch(raw)
    if not match:
        return (), ""
    core = tuple(int(part) for part in match.group(1).split("."))
    prerelease = match.group(2) or ""
    return core, prerelease


def parse_version(raw: str) -> tuple[int, ...]:
    """Parse version strings like 'v3.40', '3.33', 'v3.40.1' into integer tuples."""
    core, _ = _split_version(raw)
    return core


def is_newer(latest: str, current: str) -> bool:
    """Return True if latest is strictly newer than current.

    Pads shorter version tuples with trailing zeros. Ignores leading v/V and
    treats prerelease suffixes (-alpha/-beta/-rc) on an equal base version as
    not newer.
    """
    latest_core, latest_pre = _split_version(latest)
    current_core, current_pre = _split_version(current)
    if not latest_core or not current_core:
        return False

    width = max(len(latest_core), len(current_core))
    latest_padded = latest_core + (0,) * (width - len(latest_core))
    current_padded = current_core + (0,) * (width - len(current_core))

    if latest_padded > current_padded:
        return True
    if latest_padded < current_padded:
        return False
    # Equal base versions: a prerelease latest is never treated as an update;
    # a stable release is newer than a prerelease of the same base version.
    if latest_pre:
        return False
    return bool(current_pre)


def _sanitize_release_url(url: Any) -> str:
    if not isinstance(url, str):
        return DEFAULT_RELEASE_URL
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        return DEFAULT_RELEASE_URL
    if not cleaned.startswith(RELEASE_URL_PREFIX):
        return DEFAULT_RELEASE_URL
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme != "https" or parsed.netloc != "github.com":
        return DEFAULT_RELEASE_URL
    segments = parsed.path.split("/")
    if ".." in segments or "." in segments:
        return DEFAULT_RELEASE_URL
    if not parsed.path.startswith("/Left2y/claude-channel/"):
        return DEFAULT_RELEASE_URL
    return cleaned


def _open_state_dir(state_dir: str, *, create: bool) -> int:
    path = os.fspath(state_dir)
    if os.path.lexists(path):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise OSError(errno.ELOOP, "state_dir must be a real directory, not a symlink", path)
    elif create:
        os.makedirs(path, mode=0o700, exist_ok=True)
    else:
        raise FileNotFoundError(errno.ENOENT, "state_dir does not exist", path)

    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dfd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise PermissionError(errno.EACCES, "state_dir ownership or type invalid", path)
        if create:
            os.fchmod(dfd, 0o700)
        return dfd
    except Exception:
        os.close(dfd)
        raise


def _read_cache(state_dir: str) -> dict | None:
    try:
        dfd = _open_state_dir(state_dir, create=False)
    except OSError:
        return None
    try:
        fd = os.open(CACHE_FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                return None
            data = json.load(stream)
    except (OSError, ValueError):
        return None
    finally:
        os.close(dfd)
    return data if isinstance(data, dict) else None


def _write_cache(state_dir: str, payload: dict) -> None:
    path = os.fspath(state_dir)
    dfd = _open_state_dir(path, create=True)
    tmp_path: str | None = None
    try:
        try:
            existing = os.lstat(CACHE_FILENAME, dir_fd=dfd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
                raise OSError(
                    errno.ELOOP,
                    "Refusing to write cache over symlink or non-regular file",
                    os.path.join(path, CACHE_FILENAME),
                )

        with tempfile.NamedTemporaryFile(
            dir=path,
            prefix=".update_check-",
            suffix=".tmp",
            mode="w",
            encoding="utf-8",
            delete=False,
        ) as stream:
            tmp_path = stream.name
            os.fchmod(stream.fileno(), 0o600)
            json.dump(payload, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())

        # Re-check destination immediately before atomic replace to reject symlinks.
        try:
            existing = os.lstat(CACHE_FILENAME, dir_fd=dfd)
        except FileNotFoundError:
            existing = None
        if existing is not None and (stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode)):
            raise OSError(
                errno.ELOOP,
                "Refusing to replace symlink or non-regular cache file",
                os.path.join(path, CACHE_FILENAME),
            )

        os.replace(tmp_path, os.path.join(path, CACHE_FILENAME))
        tmp_path = None
        try:
            os.fsync(dfd)
        except OSError:
            pass
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        os.close(dfd)


def _default_fetcher(url: str, headers: dict[str, str], timeout: float) -> dict:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(_MAX_RESPONSE_BYTES)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("GitHub Release API response must be a JSON object")
    return data


def _error_result(current_version: str, now: int, message: str) -> dict:
    return {
        "ok": False,
        "cached": False,
        "checked_at": int(now),
        "current_version": str(current_version),
        "latest_version": "",
        "release_name": "",
        "release_notes": "",
        "release_url": DEFAULT_RELEASE_URL,
        "published_at": "",
        "update_available": False,
        "error": message,
    }


def _normalize_timeout(timeout: float) -> float:
    try:
        value = float(timeout)
    except (TypeError, ValueError):
        return 5.0
    if value != value or value <= 0:
        return 5.0
    return value


def check_update(
    state_dir: str | os.PathLike[str],
    current_version: str,
    *,
    force: bool = False,
    timeout: float = 5.0,
    now_ts: int | float | None = None,
    fetcher: Callable[[str, dict[str, str], float], Any] | None = None,
) -> dict:
    """Check GitHub Releases (read-only) with a 6-hour local cache."""
    current_str = str(current_version)
    now = int(time.time() if now_ts is None else now_ts)
    effective_timeout = _normalize_timeout(timeout)

    if not force:
        cached = _read_cache(os.fspath(state_dir))
        if isinstance(cached, dict):
            checked_at = cached.get("checked_at")
            latest_version = cached.get("latest_version")
            if (
                isinstance(checked_at, (int, float))
                and not isinstance(checked_at, bool)
                and isinstance(latest_version, str)
                and latest_version.strip()
                and 0 <= (now - checked_at) < CACHE_TTL_SECONDS
            ):
                latest_tag = latest_version.strip()
                raw_notes = cached.get("release_notes")
                notes = raw_notes[:_MAX_NOTES_LEN] if isinstance(raw_notes, str) else ""
                safe_url = _sanitize_release_url(cached.get("release_url"))
                release_name = cached.get("release_name")
                published_at = cached.get("published_at")
                return {
                    "ok": True,
                    "cached": True,
                    "checked_at": int(checked_at),
                    "current_version": current_str,
                    "latest_version": latest_tag,
                    "release_name": str(release_name).strip() if isinstance(release_name, str) and release_name.strip() else latest_tag,
                    "release_notes": notes,
                    "release_url": safe_url,
                    "published_at": str(published_at).strip() if isinstance(published_at, str) else "",
                    "update_available": is_newer(latest_tag, current_str),
                    "error": "",
                }

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"claude-channel/{current_str}",
    }
    fetch_fn = fetcher if fetcher is not None else _default_fetcher

    try:
        raw_payload = fetch_fn(API_URL, headers, effective_timeout)
        if isinstance(raw_payload, (bytes, bytearray)):
            payload = json.loads(raw_payload.decode("utf-8"))
        elif isinstance(raw_payload, str):
            payload = json.loads(raw_payload)
        else:
            payload = raw_payload
    except urllib.error.HTTPError as exc:
        return _error_result(current_str, now, f"GitHub API 返回 HTTP {exc.code}")
    except urllib.error.URLError as exc:
        return _error_result(current_str, now, f"网络请求失败：{exc.reason}")
    except (socket.timeout, TimeoutError):
        return _error_result(current_str, now, f"请求 GitHub API 超时（{effective_timeout:.1f}s）")
    except (ValueError, UnicodeDecodeError) as exc:
        return _error_result(current_str, now, f"GitHub Release 响应解析失败：{exc}")
    except Exception as exc:
        return _error_result(current_str, now, f"检查更新失败：{exc}")

    if not isinstance(payload, dict):
        return _error_result(current_str, now, "GitHub Release 响应格式无效")

    latest_tag = str(payload.get("tag_name") or "").strip()
    if not latest_tag:
        return _error_result(current_str, now, "GitHub Release 响应缺少 tag_name")

    raw_name = payload.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else latest_tag
    raw_body = payload.get("body")
    notes = raw_body[:_MAX_NOTES_LEN] if isinstance(raw_body, str) else ""
    safe_url = _sanitize_release_url(payload.get("html_url"))
    raw_published = payload.get("published_at")
    published_at = raw_published.strip() if isinstance(raw_published, str) else ""

    result = {
        "ok": True,
        "cached": False,
        "checked_at": now,
        "current_version": current_str,
        "latest_version": latest_tag,
        "release_name": name,
        "release_notes": notes,
        "release_url": safe_url,
        "published_at": published_at,
        "update_available": is_newer(latest_tag, current_str),
        "error": "",
    }

    try:
        _write_cache(os.fspath(state_dir), result)
    except OSError:
        # Never follow/overwrite symlinks or fail an otherwise valid check on cache I/O errors.
        pass

    return result
