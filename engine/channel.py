#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 专属通道（mihomo 版）
===========================
把「Claude 专属通道.app」的设计（住宅 IP 专属隧道 + 出口核验 + fail-closed）
接到本机真实的代理栈上：Clash Party / mihomo。

原 app 硬依赖 v2rayN + Xray（10808 / 10899 / guiNDB.db），本机没有也不需要。
这里用 mihomo 现有的 "Claude" 策略组 + 本机 10808 专属监听，做同样的事：

  1. 127.0.0.1:10808   —— 专属通道监听（HTTP CONNECT + SOCKS5），本脚本提供
  2. 出口核验          —— 策略组当前节点必须是对应住宅节点，且 claude.ai trace 显示 loc=US
  3. fail-closed       —— 核验不过就拒连 + 掐掉在跑的隧道，绝不带着普通节点出境
  4. 启动前核验        —— `run` 子命令核验通过才 exec 目标命令，并注入 TZ / 语言 / 代理环境

用法:
  python3 channel.py status           # 看通道状态
  python3 channel.py up               # 起通道（先核验，默认端口 10808）
  python3 channel.py down             # 关通道
  python3 channel.py run -- claude    # 核验后在通道里跑命令
  python3 channel.py verify --json    # 只核验，输出 JSON
  python3 channel.py repair           # 修复被 "Claude 专属通道.app" 破坏的 claude 命令
  python3 channel.py conf             # 输出小火箭(Shadowrocket)分流配置
"""

import sys
sys.dont_write_bytecode = True

import argparse
import asyncio
import ctypes
import fcntl
import http.client
import io
import ipaddress
import json
import os
import plistlib
import pwd
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from contextlib import contextmanager, redirect_stdout

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

import bridge_policy
import clash_override
import client_evidence
import exit_history
import mihomo
import project_permissions
import runtime_evidence

APP_VERSION = "3.54"

HOME = os.path.expanduser("~")
CFG_DIR = os.path.join(HOME, ".config/alma/claude-channel")
STATE_DIR = os.environ.get("CLAUDE_CHANNEL_STATE") or os.path.join(HOME, ".local/share/claude-channel")
CFG_PATH = os.environ.get("CLAUDE_CHANNEL_CONFIG") or os.path.join(CFG_DIR, "config.json")
STATE_PATH = os.path.join(STATE_DIR, "state.json")
PID_PATH = os.path.join(STATE_DIR, "bridge.pid")
LOG_PATH = os.path.join(STATE_DIR, "bridge.log")
LOCK_FLAG = os.path.join(STATE_DIR, "lock.flag")

DEFAULT_TZ = "America/New_York"
TZ_MODES = ("auto", "manual")
RANDOM_PORT_MIN = 30000
RANDOM_PORT_MAX = 59999
_TZ_RE = re.compile(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$")
_ZONEINFO_DIR = "/usr/share/zoneinfo"

COLO_TZ_MAP = {
    # US Pacific
    **dict.fromkeys(("LAX", "SJC", "SFO", "SEA", "SAN", "PDX", "SMF", "LAS", "OAK", "RNO", "FAT", "SNA",
                     "SBA", "BUR", "ONT", "LGB", "EUG", "GEG"), "America/Los_Angeles"),
    # US Mountain & Arizona
    **dict.fromkeys(("DEN", "SLC", "ABQ", "BOI", "COS", "ELP"), "America/Denver"),
    **dict.fromkeys(("PHX", "TUS"), "America/Phoenix"),
    # US Central
    **dict.fromkeys(("DFW", "IAH", "AUS", "ORD", "MSP", "STL", "MCI", "SAT", "MSY", "MEM", "BNA", "MKE",
                     "OKC", "OMA", "TUL", "DAL", "HOU", "DSM", "LIT", "BHM", "HSV", "MSN", "ICT"), "America/Chicago"),
    # US Eastern
    **dict.fromkeys(("EWR", "JFK", "LGA", "IAD", "DCA", "BWI", "BOS", "MIA", "ATL", "CLT", "PHL", "DTW",
                     "MCO", "TPA", "FLL", "RDU", "PIT", "CLE", "CMH", "IND", "JAX", "BUF", "RIC", "ORF",
                     "CVG", "SDF", "GSP", "CHS", "SAV", "PBI", "RSW", "SRQ", "SYR", "ROC", "ALB", "PVD",
                     "BDL", "MHT", "PWM", "GSO", "BTV", "LEX", "TYS", "DAY", "GRR"), "America/New_York"),
    # US Alaska & Hawaii
    **dict.fromkeys(("ANC", "FAI", "JNU"), "America/Anchorage"),
    **dict.fromkeys(("HNL", "OGG", "KOA"), "Pacific/Honolulu"),
    # Canada & Mexico
    **dict.fromkeys(("YVR", "YYJ", "YXX"), "America/Vancouver"),
    **dict.fromkeys(("YYC", "YEG"), "America/Edmonton"),
    **dict.fromkeys(("YWG", "YQR", "YXE"), "America/Winnipeg"),
    **dict.fromkeys(("YYZ", "YUL", "YOW", "YQB"), "America/Toronto"),
    "YHZ": "America/Halifax",
    **dict.fromkeys(("MEX", "GDL", "MTY"), "America/Mexico_City"),
    # Europe
    **dict.fromkeys(("LHR", "MAN"), "Europe/London"),
    "DUB": "Europe/Dublin",
    "AMS": "Europe/Amsterdam",
    **dict.fromkeys(("FRA", "MUC", "DUS", "HAM", "BER"), "Europe/Berlin"),
    **dict.fromkeys(("CDG", "MRS", "LYS"), "Europe/Paris"),
    **dict.fromkeys(("MAD", "BCN"), "Europe/Madrid"),
    **dict.fromkeys(("MXP", "FCO"), "Europe/Rome"),
    "ZRH": "Europe/Zurich",
    "VIE": "Europe/Vienna",
    "WAW": "Europe/Warsaw",
    "ARN": "Europe/Stockholm",
    "CPH": "Europe/Copenhagen",
    "HEL": "Europe/Helsinki",
    "OSL": "Europe/Oslo",
    "BRU": "Europe/Brussels",
    "LIS": "Europe/Lisbon",
    "PRG": "Europe/Prague",
    "ATH": "Europe/Athens",
    # Asia-Pacific
    **dict.fromkeys(("NRT", "HND", "KIX", "FUK", "OKA"), "Asia/Tokyo"),
    "ICN": "Asia/Seoul",
    "SIN": "Asia/Singapore",
    "HKG": "Asia/Hong_Kong",
    **dict.fromkeys(("TPE", "KHH"), "Asia/Taipei"),
    **dict.fromkeys(("SYD", "MEL"), "Australia/Sydney"),
    "BNE": "Australia/Brisbane",
    "PER": "Australia/Perth",
    "AKL": "Pacific/Auckland",
}

DEFAULTS = {
    # Clash Party 兼容入口。向导也可保存显式的本机控制器。
    "controller_transport": "party",
    "controller_endpoint": "",
    "sock_glob": "/tmp/mihomo-party-*.sock",
    "group": "Claude",
    # 专属通道监听
    "listen_host": "127.0.0.1",
    "listen_port": 10808,
    "sandbox_profile": "strict",
    "bridge_allow_third_party": True,
    "follow_group_switch": True,
    # 上游：mihomo 混合端口
    "upstream_host": "127.0.0.1",
    "upstream_port": 7890,
    # 节点判定：必须命中 allow，且不能命中 deny
    "node_allow": r"(美国家宽|US-PC-Elite|PC-Elite|America\s*\d*\s*[｜|].*(?:ATT|COX|RCN|Frontier|T-Mobile|Verizon|Comcast|Xfinity|Spectrum|Charter|Optimum|家宽)|(?:US|USA|United\s*States).*(?:ATT|COX|RCN|Frontier|T-Mobile|Verizon|Comcast|Xfinity|Spectrum|Charter|Optimum|家宽|Residential|住宅)|Residential|住宅IP)",
    "node_deny": r"(日本|JP\d|HK|香港|台湾|TW\d|SG\d|新加坡|Germany|DE\d|DIRECT|REJECT)",
    # 出口核验
    "trace_url": "https://claude.ai/cdn-cgi/trace",
    "require_loc": "US",
    "verify_interval": 30,
    # 注入环境（run 子命令）
    "tz": DEFAULT_TZ,
    "tz_mode": "auto",
    "lang": "en_US.UTF-8",
}

# ---------------------------------------------------------------- 基础

def is_valid_tz(value):
    """Validate an IANA timezone identifier against regex, traversal, and /usr/share/zoneinfo."""
    if not isinstance(value, str) or not value or ".." in value:
        return False
    if not _TZ_RE.fullmatch(value):
        return False
    zone_root = os.path.realpath(_ZONEINFO_DIR)
    candidate = os.path.realpath(os.path.join(zone_root, value))
    return candidate.startswith(zone_root + os.sep) and os.path.isfile(candidate)


def validate_tz(value, default=DEFAULT_TZ):
    return value if is_valid_tz(value) else default


def validate_tz_mode(value, default="auto"):
    return value if value in TZ_MODES else default


def colo_to_tz(colo):
    if not isinstance(colo, str):
        return ""
    tz = COLO_TZ_MAP.get(colo.strip().upper(), "")
    return tz if tz and is_valid_tz(tz) else ""


def _apple_locale_args(lang):
    """Derive process-scoped macOS NSArgumentDomain locale args and Chromium --lang."""
    raw = (lang or DEFAULTS["lang"]).split(".", 1)[0].split("@", 1)[0].strip()
    if not re.fullmatch(r"[A-Za-z]{2,3}(?:_[A-Za-z]{2,4})?", raw):
        raw = "en_US"
    bcp47 = raw.replace("_", "-")
    return [
        f"--lang={bcp47}",
        "-AppleLocale", raw,
        "-AppleLanguages", f"({bcp47})",
    ]


_GEOIP_CACHE_TTL = 7 * 86400
_GEOIP_CACHE_MAX = 128


def _geoip_cache_path():
    return os.path.join(STATE_DIR, "geoip_cache.json")


def _read_geoip_cache():
    path = _geoip_cache_path()
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return {}
        with open(path, encoding="utf-8") as stream:
            data = json.load(stream)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_geoip_cache(cache):
    try:
        if len(cache) > _GEOIP_CACHE_MAX:
            items = sorted(
                ((k, v) for k, v in cache.items() if isinstance(v, dict)),
                key=lambda kv: kv[1].get("ts", 0),
                reverse=True,
            )[:_GEOIP_CACHE_MAX]
            cache = dict(items)
        _ensure_private_dir(STATE_DIR)
        write_json(_geoip_cache_path(), cache, mode=0o600)
    except OSError:
        pass


def lookup_ip_geo(cfg, ip, secret=None, *, timeout=2.5, persist=True):
    """Resolve real egress IP timezone via verified ipinfo.io proxy chain, with per-IP local cache."""
    if not isinstance(ip, str) or not ip.strip():
        return {}
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return {}
    ip_key = str(addr)
    now = int(time.time())
    cache = _read_geoip_cache()
    cached = cache.get(ip_key)
    if (isinstance(cached, dict) and type(cached.get("ts")) is int
            and 0 <= now - cached["ts"] <= _GEOIP_CACHE_TTL and is_valid_tz(cached.get("tz"))):
        return {"tz": cached["tz"], "org": str(cached.get("org") or ""), "cached": True}
    if not addr.is_global:
        return {}
    conn = None
    try:
        conn = VerifiedHTTPSConnection(cfg, "ipinfo.io", secret, timeout=timeout)
        conn.request("GET", "/json", headers={"Host": "ipinfo.io", "Accept": "application/json", "Connection": "close"})
        reply = conn.getresponse()
        if reply.status != 200:
            return {}
        payload = json.loads(reply.read(8192).decode("utf-8", "replace"))
        if not isinstance(payload, dict):
            return {}
        raw_resp_ip = payload.get("ip")
        if not isinstance(raw_resp_ip, str) or not raw_resp_ip.strip():
            return {}
        try:
            if ipaddress.ip_address(raw_resp_ip.strip()) != addr:
                return {}
        except ValueError:
            return {}
        tz = payload.get("timezone", "")
        org = str(payload.get("org") or "").strip()[:120]
        if not is_valid_tz(tz):
            return {}
        if persist and os.environ.get("CLAUDE_GUARD_DRYRUN") != "1":
            cache[ip_key] = {"tz": tz, "org": org, "ts": now}
            _write_geoip_cache(cache)
        return {"tz": tz, "org": org, "cached": False}
    except Exception:
        return {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def resolve_tz(cfg, state=None):
    """Resolve effective timezone from tz_mode ('auto' | 'manual'), egress ip_tz, and colo."""
    cfg = cfg or {}
    mode = validate_tz_mode(cfg.get("tz_mode"), default="auto")
    saved_tz = validate_tz(cfg.get("tz"))
    st = state if isinstance(state, dict) else read_state()
    colo = ""
    ip_tz = ""
    ip_org = ""
    if isinstance(st, dict) and st.get("ok") is True:
        same_group = not st.get("group") or not cfg.get("group") or st.get("group") == cfg.get("group")
        same_node = not cfg.get("bound_node") or st.get("node") == cfg.get("bound_node")
        if same_group and same_node:
            if isinstance(st.get("colo"), str):
                colo = st["colo"].strip().upper()
            raw_ip_tz = st.get("ip_tz", "")
            if is_valid_tz(raw_ip_tz):
                ip_tz = raw_ip_tz
            if isinstance(st.get("ip_org"), str):
                ip_org = st["ip_org"].strip()
    elif isinstance(st, dict) and mode == "auto":
        last_group = st.get("last_group") or ""
        last_node = st.get("last_node") or ""
        same_group = not last_group or not cfg.get("group") or last_group == cfg.get("group")
        same_node = bool(last_node) and (not cfg.get("bound_node") or last_node == cfg.get("bound_node"))
        if same_group and same_node:
            if isinstance(st.get("last_colo"), str):
                colo = st["last_colo"].strip().upper()
            raw_ip_tz = st.get("last_ip_tz", "")
            if is_valid_tz(raw_ip_tz):
                ip_tz = raw_ip_tz
            if isinstance(st.get("last_ip_org"), str):
                ip_org = st["last_ip_org"].strip()
    colo_tz = colo_to_tz(colo)
    inferred_tz = ip_tz or colo_tz
    if mode == "auto" and ip_tz:
        effective = ip_tz
        source = "ip"
    elif mode == "auto" and colo_tz:
        effective = colo_tz
        source = "colo"
    else:
        effective = saved_tz
        source = "manual" if mode == "manual" else "config"
    mismatch = bool(mode == "manual" and inferred_tz and saved_tz != inferred_tz)
    return {
        "tz": effective,
        "tz_mode": mode,
        "saved_tz": saved_tz,
        "colo": colo,
        "colo_tz": colo_tz,
        "ip_tz": ip_tz,
        "ip_org": ip_org,
        "inferred_tz": inferred_tz,
        "tz_mismatch": mismatch,
        "tz_source": source,
    }


def effective_tz(cfg, state=None):
    return resolve_tz(cfg, state=state)["tz"]


def _is_port_free(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _forbidden_listen_ports(cfg, *, include_live=True):
    cfg = cfg or {}
    forbidden = set(project_permissions.BLOCKED_PORTS) | {10808}
    for key in ("upstream_port", "mixed_port", "mixed-port", "controller_port"):
        val = cfg.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= 65535:
            forbidden.add(val)
        elif isinstance(val, str) and val.isdigit() and 1 <= int(val) <= 65535:
            forbidden.add(int(val))
    endpoint = str(cfg.get("controller_endpoint") or "").strip()
    if endpoint and not endpoint.startswith("/") and (cfg.get("controller_transport") == "http" or "://" in endpoint or ":" in endpoint):
        try:
            cport = urlsplit(endpoint if "://" in endpoint else "http://" + endpoint).port
            if cport:
                forbidden.add(cport)
        except ValueError:
            pass
    for port in cfg.get("_service_ports") or ():
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            forbidden.add(port)
    if include_live:
        try:
            forbidden.update(active_listeners(cfg))
        except Exception:
            pass
    return forbidden


def pick_random_port(cfg=None, *, host=None, exclude=()):
    """Select an available loopback TCP port in 30000-59999 outside reserved proxy/controller ports."""
    bind_host = _validate_loopback_host(host or (cfg or {}).get("listen_host", "127.0.0.1"))
    forbidden = _forbidden_listen_ports(cfg or {}) | {int(p) for p in exclude if isinstance(p, int)}
    span = RANDOM_PORT_MAX - RANDOM_PORT_MIN + 1
    seen = set()
    for _ in range(256):
        candidate = RANDOM_PORT_MIN + secrets.randbelow(span)
        if candidate in seen or candidate in forbidden or _sandbox_allows_port(candidate):
            continue
        seen.add(candidate)
        if _is_port_free(bind_host, candidate):
            return candidate
    raise ValueError(f"未能在 {RANDOM_PORT_MIN}-{RANDOM_PORT_MAX} 范围内找到空闲监听端口")


def _validate_loopback_host(host):
    if not isinstance(host, str) or not host.strip():
        raise ValueError("监听地址必须为本机回环地址（127.0.0.1 或 ::1）")
    raw = host.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        raise ValueError(f"拒绝使用非回环地址：{host}") from None
    if str(addr) not in ("127.0.0.1", "::1"):
        raise ValueError(f"拒绝使用非回环地址：{host}")
    return str(addr)


def _is_usable_python3(path):
    if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
        return False
    real = os.path.realpath(path)
    if path == "/usr/bin/python3" or real == "/usr/bin/python3":
        return any(
            os.path.isfile(cand) and os.access(cand, os.X_OK)
            for cand in (
                "/Library/Developer/CommandLineTools/usr/bin/python3",
                "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
            )
        )
    return True


def _find_python3():
    """Return a working Python 3 executable without triggering the macOS xcrun CLT prompt."""
    for cand in (
        sys.executable,
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
        "/usr/bin/python3",
    ):
        if _is_usable_python3(cand):
            return cand
    raise OSError("未找到可用的 Python 3，请安装 Python 3 后重试")


def _is_sandboxed():
    """Query XNU kernel Seatbelt state directly (cannot be spoofed by env vars)."""
    if sys.platform != "darwin":
        return False
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        lib.sandbox_check.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
        lib.sandbox_check.restype = ctypes.c_int
        return lib.sandbox_check(os.getpid(), None, 0) == 1
    except Exception:
        return False


def _ensure_private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_uid != os.getuid():
            raise PermissionError(f"目录不属于当前用户：{path}")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _open_private_append(path):
    _ensure_private_dir(os.path.dirname(os.path.abspath(path)))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise PermissionError(f"日志文件类型或归属异常：{path}")
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "a", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def _write_private_bytes(path, payload, mode=0o600):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, mode="wb", delete=False) as f:
            tmp = f.name
            os.fchmod(f.fileno(), mode)
            f.write(payload)
            f.flush()
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _write_private_text(path, text, mode=0o600):
    _write_private_bytes(path, text.encode("utf-8"), mode=mode)


def _read_config_file():
    try:
        with open(CFG_PATH, encoding="utf-8") as stream:
            data = json.load(stream)
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError("配置文件必须是 JSON 对象")
    return data


def _normalize_cfg(raw, *, tz_valid=None):
    cfg = dict(DEFAULTS)
    cfg.update(raw)
    cfg["tz_valid"] = is_valid_tz(cfg.get("tz")) if tz_valid is None else bool(tz_valid)
    cfg["tz"] = validate_tz(cfg.get("tz"))
    cfg["tz_mode"] = validate_tz_mode(cfg.get("tz_mode"))
    return cfg


def load_cfg():
    try:
        return _normalize_cfg(_read_config_file())
    except (OSError, ValueError):
        return _normalize_cfg({}, tz_valid=False)


def save_cfg(cfg, *, strict_tz=False):
    out = dict(cfg)
    out.pop("tz_valid", None)
    out.pop("_service_ports", None)
    out.pop("saved_tz", None)
    raw_tz = out.get("tz", DEFAULT_TZ)
    if strict_tz and not is_valid_tz(raw_tz):
        raise ValueError("时区配置无效，请选择有效的 IANA 时区（如 America/New_York）")
    out["tz"] = validate_tz(raw_tz)
    raw_mode = out.get("tz_mode", "auto")
    if strict_tz and raw_mode not in TZ_MODES:
        raise ValueError("时区模式无效，仅支持 auto 或 manual")
    out["tz_mode"] = validate_tz_mode(raw_mode)
    out["listen_host"] = _validate_loopback_host(out.get("listen_host", "127.0.0.1"))
    out["upstream_host"] = _validate_loopback_host(out.get("upstream_host", "127.0.0.1"))
    if os.path.dirname(os.path.abspath(CFG_PATH)) == os.path.abspath(CFG_DIR):
        _ensure_private_dir(CFG_DIR)
    project_permissions.revalidate_for_config(out, publish=lambda: write_json(CFG_PATH, out, mode=0o600))
    return _normalize_cfg(out, tz_valid=True)


_TRANSITION_OPS = ("port", "bind")
_TRANSITION_MAX_TTL = 30.0


def _transition_path():
    return os.path.join(GUARD_DIR, "transition.json")


def active_transition(*, with_seq=False):
    """Return active transition op (or (op, seq) if with_seq=True) for a live same-UID process."""
    empty = ("", None) if with_seq else ""
    path = _transition_path()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return empty
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 1024):
            return empty
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = json.loads(stream.read(1025).decode("utf-8"))
    except (OSError, ValueError):
        return empty
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict):
        return empty
    pid = data.get("pid")
    until_ts = data.get("until_ts")
    op = str(data.get("op") or "").strip()
    start = str(data.get("start") or "")
    seq = data.get("seq")
    now = time.time()
    if (type(pid) is not int or pid <= 1 or data.get("uid") != os.getuid()
            or type(until_ts) not in (int, float) or not 0 < until_ts - now <= _TRANSITION_MAX_TTL
            or op not in _TRANSITION_OPS or not pid_alive(pid)):
        return empty
    live_start = runtime_evidence.process_start(pid)
    if sys.platform == "darwin":
        if not (bool(start) and bool(live_start) and live_start == start):
            return empty
    elif start and live_start and live_start != start:
        return empty
    return (op, seq) if with_seq else op


@contextmanager
def _guard_transition(op, *, ttl=25.0):
    """Mark a short planned port/bind transition so guard pauses stop_sessions while staying fail-closed."""
    op_str = str(op).strip()
    if op_str not in _TRANSITION_OPS:
        raise ValueError(f"无效的切换窗口类型：{op}")
    path = _transition_path()
    pid = os.getpid()
    seq = f"{pid}:{time.time_ns()}:{secrets.token_hex(4)}"
    payload = {
        "pid": pid,
        "uid": os.getuid(),
        "start": runtime_evidence.process_start(pid),
        "op": op_str,
        "seq": seq,
        "until_ts": time.time() + min(max(float(ttl), 1.0), _TRANSITION_MAX_TTL),
    }
    try:
        _ensure_private_dir(GUARD_DIR)
        write_json(path, payload, mode=0o600)
    except OSError:
        pass
    try:
        yield
    finally:
        try:
            cur = _json_object(path)
            if cur.get("pid") == pid and cur.get("seq") == seq:
                os.unlink(path)
        except (OSError, ValueError):
            pass


def mask(ip):
    """脱敏显示：IPv4 保留前两段，IPv6 保留前两组。"""
    if not ip:
        return "<none>"
    if ":" in ip:
        groups = ip.split(":")
        return ":".join(groups[:2]) + ":…:" + (groups[-1] if len(groups) > 3 else "")
    p = ip.split(".")
    return f"{p[0]}.{p[1]}.*.*" if len(p) == 4 else ip[:6] + "***"


def ip_family(ip):
    if not ip:
        return ""
    return "v6" if ":" in ip else "v4"


def log(msg):
    msg = re.sub(r"(?i)\b(?:https?|socks5h?)://\S+", "[URL]", str(msg)).replace("\n", " ").replace("\r", " ")
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n"
    try:
        with _open_private_append(LOG_PATH) as stream:
            if os.fstat(stream.fileno()).st_size > 2 * 1024 * 1024:
                stream.truncate(0)
            stream.write(line)
    except OSError:
        pass


def write_json(path, data, mode=0o600):
    _write_private_text(path, json.dumps(data, ensure_ascii=False, indent=2), mode=mode)


def save_state(st):
    _ensure_private_dir(STATE_DIR)
    write_json(STATE_PATH, st, mode=0o600)


def read_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


# ---------------------------------------------------------------- mihomo

def api_get(cfg, path, timeout=4.0):
    return mihomo.request(cfg, "GET", path, timeout=timeout)


def api_put(cfg, path, payload, timeout=4.0):
    return mihomo.request(cfg, "PUT", path, body=payload, timeout=timeout)


def group_now(cfg, secret=None):
    d = mihomo.request(cfg, "GET", "/proxies/" + quote(cfg["group"], safe=""), timeout=4.0, secret=secret)
    return d.get("now") or ""


@lru_cache(maxsize=48)
def _static_ports(path, revision):
    with open(path, encoding="utf-8") as stream:
        policy = "\n".join(line.split(";", 1)[0] for line in stream)
    ports = set()
    for allowance in re.findall(r"\(allow\s+network-outbound\b.*?(?=\n\(|\Z)", policy, re.S):
        ports.update(re.findall(r'\(remote\s+(?:ip|tcp)\s+"(?:localhost|127\.0\.0\.1|\[::1\]):(\d+|\*)"', allowance))
    return ports


def _sandbox_allows_port(port):
    # CLI launches read profiles beside this engine. A bundled engine stages these
    # files before starting a persistent service, replacing the previous copy.
    paths = {os.path.join(PROFILE_DIR, f"claude_{level}.sb") for level in ("strict", "daily", "paranoid")}
    paths.update((os.path.join(GUARD_DIR, "claude_code_ide.sb"), os.path.join(GUARD_DIR, "claude_desktop.sb"),
                  _resolve_daemon_profile("claude_desktop.sb")))
    for path in paths:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        ports = _static_ports(path, (st.st_ino, st.st_mtime_ns, st.st_size))
        if str(port) in ports or "*" in ports:
            return True
    return False


def active_listeners(cfg):
    settings = mihomo.request(cfg, "GET", "/configs", timeout=2)
    if settings.get("mixed-port") != cfg["upstream_port"]:
        raise ValueError("混合端口已改变，请重新接入")
    return project_permissions.listener_ports(settings)


def check_mihomo_mode(cfg, secret=None):
    settings = mihomo.request(cfg, "GET", "/configs", timeout=2, secret=secret)
    mode = str(settings.get("mode") or "").lower()
    if mode != "rule":
        raise ValueError(f"代理客户端当前为 {mode or '未知'} 模式，请切换到规则模式")
    port = settings.get("mixed-port")
    if type(port) is not int or port != cfg.get("upstream_port") or port == listen_port(cfg) or _sandbox_allows_port(port):
        raise ValueError("Mihomo 混合端口与已核验设置不一致或与沙盒端口冲突，请重新配置")
    return mode


# ---------------------------------------------------------------- 核验

STRIPE_HOST = "js.stripe.com"
PROBE_HOSTS = ("claude.ai", "api.anthropic.com", STRIPE_HOST)
ROUTE_OBSERVATION_TIMEOUT = 8.0


class RouteNotObserved(OSError):
    """The upstream socket never produced a verifiable Mihomo connection."""


def selected_node(cfg, secret=None):
    bound = cfg.get("bound_node", "")
    if not bound:
        raise ValueError("请先在接入向导绑定节点")
    check_mihomo_mode(cfg, secret)
    proxies = mihomo.request(cfg, "GET", "/proxies", timeout=2, secret=secret).get("proxies", {})
    group = proxies.get(cfg["group"], {})
    node = proxies.get(bound, {})
    if group.get("type") != "Selector" or bound not in group.get("all", ()):
        raise ValueError(f"策略组「{cfg['group']}」不包含可手动选择的绑定节点")
    if not is_proxy_node(node):
        raise ValueError("请选择实际代理节点，不能绑定直连、拒绝项或子策略组")
    if group.get("now") != bound:
        raise ValueError(f"请在代理客户端把「{cfg['group']}」切换到「{bound}」")
    return bound


def check_proxy_chain(cfg, source_port, host, port, secret=None, *, kill_on_mismatch=False, probe_socket=None):
    # Mihomo registers the route after the outbound dial, even if SOCKS has already replied.
    deadline = time.monotonic() + ROUTE_OBSERVATION_TIMEOUT
    expected_host = host.rstrip(".").lower()
    while (remaining := deadline - time.monotonic()) > 0:
        if probe_socket is not None and select.select([probe_socket], [], [], 0)[0]:
            try:
                closed = not probe_socket.recv(1, socket.MSG_PEEK)
            except ConnectionResetError:
                closed = True
            if closed:
                raise RouteNotObserved("Mihomo 在报告代理链前关闭探测连接，请检查所选节点的连通性。")
        data = mihomo.request(cfg, "GET", "/connections", timeout=min(2, remaining), secret=secret)
        for connection in data.get("connections") or ():
            meta = connection.get("metadata") or {}
            target = meta.get("host") or meta.get("destinationIP") or ""
            if (str(meta.get("sourcePort")) != str(source_port)
                    or str(meta.get("destinationPort")) != str(port)
                    or target.rstrip(".").lower() != expected_host):
                continue
            chain = connection.get("chains") or ()
            if chain and chain[0] == cfg.get("bound_node") and cfg["group"] in chain[1:]:
                return
            if kill_on_mismatch and connection.get("id"):
                try:
                    mihomo.request(
                        cfg,
                        "DELETE",
                        "/connections/" + quote(str(connection["id"]), safe=""),
                        timeout=1,
                        secret=secret,
                    )
                except Exception:
                    pass
            observed = " → ".join(reversed(chain)) if chain else "未报告代理链"
            raise ValueError(f"走了 {observed}，预期「{cfg['group']} → {cfg.get('bound_node', '')}」")
        time.sleep(min(0.25, max(0, deadline - time.monotonic())))
    raise RouteNotObserved("等待 Mihomo 报告代理链超时，请检查所选节点的连通性。")


class VerifiedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, cfg, host, secret, timeout=6):
        super().__init__(host, timeout=timeout, context=ssl.create_default_context())
        self.cfg = cfg
        self.probe_host = host
        self.secret = secret
        self.connect_timeout = timeout

    def connect(self):
        # Validate the very socket that will carry TLS, before sending a request.
        upstream = _validate_loopback_host(self.cfg["upstream_host"])
        sock = socket.create_connection((upstream, self.cfg["upstream_port"]), timeout=self.connect_timeout)
        try:
            with sock.makefile("rb") as reader:
                sock.sendall(b"\x05\x01\x00")
                if reader.read(2) != b"\x05\x00":
                    raise OSError("Mihomo 混合端口未接受无认证 SOCKS5")
                name = self.probe_host.encode("ascii")
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + b"\x01\xbb")
                header = reader.read(4)
                if len(header) != 4 or header[:2] != b"\x05\x00":
                    raise OSError("Mihomo 拒绝探测连接")
                if header[3] == 3:
                    length = reader.read(1)
                    size = length[0] if length else None
                else:
                    size = {1: 4, 4: 16}.get(header[3])
                if size is None or len(reader.read(size + 2)) != size + 2:
                    raise OSError("Mihomo 返回了不完整的 SOCKS5 响应")
            check_proxy_chain(self.cfg, sock.getsockname()[1], self.probe_host, 443, self.secret, probe_socket=sock)
            self.sock = self._context.wrap_socket(sock, server_hostname=self.probe_host)
        except BaseException:
            sock.close()
            raise


def probe_route(cfg, host, secret=None):
    path = {"claude.ai": "/cdn-cgi/trace", "js.stripe.com": "/v3/"}.get(host, "/")
    conn = VerifiedHTTPSConnection(cfg, host, secret)
    try:
        conn.request("GET", path, headers={"Host": host, "Connection": "close"})
        reply = conn.getresponse()
        if host == "claude.ai":
            if reply.status != 200:
                raise ValueError(f"出口探测 HTTP {reply.status}")
            text = reply.read(8192).decode("utf-8", "replace")
            trace = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
            ipaddress.ip_address(trace.get("ip", ""))
            if cfg.get("require_loc") and trace.get("loc") != cfg["require_loc"]:
                raise ValueError(f"出口地区为 {trace.get('loc') or '未知'}，预期 {cfg['require_loc']}")
            if trace.get("warp") == "on":
                raise ValueError("实测出口走了 WARP")
            if cfg.get("bound_ip") and trace["ip"] != cfg["bound_ip"]:
                raise ValueError("实测出口与绑定 IP 不一致")
            return trace
        if host == "js.stripe.com" and not 200 <= reply.status < 400:
            raise ValueError(f"Stripe 探测 HTTP {reply.status}")
        # An API response without credentials (often 401/404) still proves TLS and routing.
        return {}
    finally:
        conn.close()


def _probe_route_with_retry(cfg, host, secret):
    try:
        return probe_route(cfg, host, secret)
    except RouteNotObserved:
        return probe_route(cfg, host, secret)


def verify(cfg, *, all_hosts=False, secret=None, persist=True):
    should_persist = bool(persist) and os.environ.get("CLAUDE_GUARD_DRYRUN") != "1"
    res = {"ok": False, "ts": int(time.time()), "group": cfg["group"],
           "node": "", "ip": "", "family": "", "loc": "", "colo": "",
           "ip_tz": "", "ip_org": "", "effective_tz": "", "reasons": [], "checks": []}
    try:
        res["node"] = selected_node(cfg, secret)
    except (ValueError, mihomo.ControllerError) as exc:
        res["reasons"].append(str(exc))
        return res

    hosts = PROBE_HOSTS if all_hosts else PROBE_HOSTS[:1]
    probe_host = _probe_route_with_retry if all_hosts else probe_route
    with ThreadPoolExecutor(max_workers=len(hosts)) as workers:
        probes = [workers.submit(probe_host, cfg, host, secret) for host in hosts]
        for host, probe in zip(hosts, probes):
            try:
                trace = probe.result()
            except (OSError, ValueError, http.client.HTTPException, mihomo.ControllerError) as exc:
                detail = str(exc)
                if isinstance(exc, ssl.SSLCertVerificationError) and os.path.realpath(sys.executable).startswith("/Library/Frameworks/Python.framework/"):
                    detail += "；请运行对应 python.org 版本的 Install Certificates.command 后重试"
                res["reasons"].append(f"{host}：{detail}")
                res["checks"].append({"host": host, "ok": False, "detail": detail})
                continue
            if trace:
                res.update(ip=trace["ip"], family=ip_family(trace["ip"]),
                           loc=trace.get("loc", ""), colo=trace.get("colo", ""))
                if should_persist:
                    try:
                        exit_history.record_exit(STATE_DIR, trace["ip"], loc=trace.get("loc", ""), ts=res["ts"])
                    except OSError:
                        pass
            res["checks"].append({"host": host, "ok": True,
                                  "detail": f"{cfg['group']} → {res['node']}"})
    res["ok"] = not res["reasons"]
    if res["ok"] and res.get("ip"):
        geo = lookup_ip_geo(cfg, res["ip"], secret=secret, persist=should_persist)
        if geo.get("tz"):
            res["ip_tz"] = geo["tz"]
        if geo.get("org"):
            res["ip_org"] = geo["org"]
    res["effective_tz"] = effective_tz(cfg, state=res)
    try:
        snap = exit_history.check_collision(STATE_DIR, res.get("ip", ""))
    except OSError:
        snap = {"active_snapshot": False, "post_reset_ip_collision": False, "message": ""}
    res["reset_snapshot"] = snap
    res["post_reset_ip_collision"] = bool(snap.get("post_reset_ip_collision"))
    return res


def fresh_state(cfg, max_age=None):
    st = read_state()
    if not isinstance(st, dict) or type(st.get("ts")) not in (int, float):
        return None
    if st.get("ok") and (st.get("group") != cfg.get("group") or st.get("node") != cfg.get("bound_node")):
        return None
    age = time.time() - st["ts"]
    if max_age is None:
        max_age = cfg["verify_interval"] * 3
    return st if 0 <= age <= max_age else None


# ---------------------------------------------------------------- 通道（TCP 桥）

STATE = {"ok": False, "reason": "未核验", "tunnels": set()}
_RULES_CACHE = {"ts": 0.0, "key": None, "rules": None}


def forced_lock():
    """守护进程锁死时留下的 flag：优先级高于自身核验，逐连接检查。"""
    if os.path.exists(LOCK_FLAG):
        try:
            with open(LOCK_FLAG, "r", encoding="utf-8") as f:
                return f.read().strip() or "守护进程已锁死通道"
        except OSError:
            return "守护进程已锁死通道"
    return ""


def _cached_rules(cfg):
    key = (cfg.get("controller_transport"), cfg.get("controller_endpoint"), cfg.get("group"))
    now = time.monotonic()
    if _RULES_CACHE["key"] == key and _RULES_CACHE["rules"] is not None and now - _RULES_CACHE["ts"] < 2.0:
        return _RULES_CACHE["rules"]
    rules = _rules_list(cfg)
    _RULES_CACHE.update(ts=now, key=key, rules=rules)
    return rules


def _pre_dial_check(cfg, host, port):
    """Fail closed before SOCKS5 CONNECT if mode/node drifted or route provably bypasses group."""
    if forced_lock() or not STATE["ok"]:
        raise OSError("通道已锁定")
    if not 1 <= port <= 65535:
        raise ValueError("无效的目标端口")
    protected = bridge_policy.requires_chain(host, cfg.get("bridge_allow_third_party", True))
    check_mihomo_mode(cfg)
    if not cfg.get("bound_node") or group_now(cfg) != cfg["bound_node"]:
        raise ValueError("当前节点与绑定节点不一致，已拒绝建立隧道")
    if not protected:
        return False
    rules = _cached_rules(cfg)
    target, rule_detail = _audit_route(host, port, rules)
    if target is not None and target != cfg["group"]:
        raise ValueError(f"预检拦截：目标将走 {target}（{rule_detail}），非绑定策略组 {cfg['group']}")
    return True


async def _socks_send_connect(reader, writer, host, port):
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    if await reader.readexactly(2) != b"\x05\x00":
        raise OSError("Mihomo 混合端口未接受无认证 SOCKS5")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        request = b"\x03" + bytes([len(name)]) + name
    else:
        request = (b"\x01" if address.version == 4 else b"\x04") + address.packed
    writer.write(b"\x05\x01\x00" + request + struct.pack(">H", port))
    await writer.drain()


async def _socks_read_reply(reader):
    header = await reader.readexactly(4)
    if header[0] != 5 or header[1] != 0:
        raise OSError(f"Mihomo 拒绝 SOCKS5 连接（{header[1]}）")
    size = {1: 4, 4: 16}.get(header[3])
    if header[3] == 3:
        size = (await reader.readexactly(1))[0]
    if size is None:
        raise OSError("无效的 SOCKS5 响应")
    await reader.readexactly(size + 2)




async def upstream_dial(cfg, host, port, client=None):
    if cfg is not STATE.get("cfg") or not STATE["ok"] or forced_lock():
        raise OSError("通道已锁定")
    upstream_host = _validate_loopback_host(cfg["upstream_host"])
    host = bridge_policy.canonical_host(host)
    protected = await asyncio.to_thread(_pre_dial_check, cfg, host, port)
    if cfg is not STATE.get("cfg") or not STATE["ok"] or forced_lock():
        raise OSError("通道已锁定")
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(upstream_host, cfg["upstream_port"]), timeout=6)
    STATE["tunnels"].add(writer)
    try:
        if cfg is not STATE.get("cfg") or not STATE["ok"] or forced_lock():
            raise OSError("通道已锁定")
        await asyncio.wait_for(_socks_send_connect(reader, writer, host, port), timeout=6)
        if protected:
            source_port = writer.get_extra_info("sockname")[1]
            await asyncio.to_thread(check_proxy_chain, cfg, source_port, host, port, kill_on_mismatch=True)
        await asyncio.wait_for(_socks_read_reply(reader), timeout=6)
        if cfg is not STATE.get("cfg") or not STATE["ok"] or forced_lock():
            raise OSError("通道已锁定")
        session = STATE.get("client_evidence")
        if session and client and client_evidence.service_target(host, port):
            session.schedule(client, cfg)
    except BaseException:
        STATE["tunnels"].discard(writer)
        writer.close()
        raise
    return reader, writer


async def pipe(a_r, a_w, b_r, b_w):
    async def one(src, dst):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.write_eof()
            except Exception:
                pass

    STATE["tunnels"].update((a_w, b_w))
    try:
        await asyncio.gather(one(a_r, b_w), one(b_r, a_w))
    finally:
        for writer in (a_w, b_w):
            STATE["tunnels"].discard(writer)
            try:
                writer.close()
            except Exception:
                pass


_HTTP_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_MAX_BODY = 64 * 1024 * 1024
_HTTP_RESPONSE_IDLE_TIMEOUT = 60.0
_CONN_HANDSHAKE_TIMEOUT = 15.0


def _has_bad_http_ctl(line, *, allow_tab=True):
    for ch in line:
        code = ord(ch)
        if code == 0x7F or (code < 0x20 and not (allow_tab and code == 0x09)):
            return True
    return False


async def handle_socks5(cfg, reader, writer, client, *, deadline=None):
    # 版本字节(0x05)已在协议探测时读掉，这里只剩 NMETHODS + METHODS（共用 15s 握手总 deadline）
    caller_owns = writer in STATE["tunnels"]
    STATE["tunnels"].add(writer)
    if deadline is None:
        deadline = time.monotonic() + _CONN_HANDSHAKE_TIMEOUT
    u_w = None
    try:
        async def _read_handshake():
            nmethods = (await reader.readexactly(1))[0]
            if nmethods == 0:
                return None
            methods = await reader.readexactly(nmethods)
            if 0 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return None
            if forced_lock() or not STATE["ok"]:
                writer.write(b"\x05\xff")
                await writer.drain()
                return None
            writer.write(b"\x05\x00")
            await writer.drain()
            head = await reader.readexactly(4)
            if head[0] != 5 or head[1] != 1 or head[2] != 0:
                writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)
                await writer.drain()
                return None
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                n = (await reader.readexactly(1))[0]
                if n == 0:
                    return None
                host = (await reader.readexactly(n)).decode("utf-8")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                writer.write(b"\x05\x08\x00\x01" + b"\x00" * 6)
                await writer.drain()
                return None
            port = struct.unpack(">H", await reader.readexactly(2))[0]
            if not 1 <= port <= 65535:
                writer.write(b"\x05\x01\x00\x01" + b"\x00" * 6)
                await writer.drain()
                return None
            return host, port

        rem = deadline - time.monotonic()
        if rem <= 0:
            return
        target = await asyncio.wait_for(_read_handshake(), timeout=rem)
        if not target:
            return
        host, port = target
        try:
            u_r, u_w = await upstream_dial(cfg, host, port, client)
        except Exception as e:
            log(f"SOCKS5 请求失败：{type(e).__name__}")
            writer.write(b"\x05\x05\x00\x01" + b"\x00" * 6)
            await writer.drain()
            return
        # Register tunnel synchronously BEFORE any yield/drain so lockouts kill it immediately.
        STATE["tunnels"].update((writer, u_w))
        if not STATE["ok"] or forced_lock():
            return
        writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
        await writer.drain()
        await pipe(reader, writer, u_r, u_w)
    finally:
        if u_w is not None:
            STATE["tunnels"].discard(u_w)
            try:
                u_w.close()
            except Exception:
                pass
        if not caller_owns:
            STATE["tunnels"].discard(writer)
            try:
                writer.close()
            except Exception:
                pass


async def _send_http_error(writer, status_line, body=""):
    payload = body.encode("utf-8")
    writer.write(
        f"HTTP/1.1 {status_line}\r\nContent-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("latin-1")
        + payload
    )
    await writer.drain()


async def handle_http(cfg, reader, writer, first_byte, client, *, deadline=None):
    caller_owns = writer in STATE["tunnels"]
    STATE["tunnels"].add(writer)
    if deadline is None:
        deadline = time.monotonic() + _CONN_HANDSHAKE_TIMEOUT
    u_w = None
    try:
        async def _read_headers():
            buf = first_byte
            while b"\r\n\r\n" not in buf:
                chunk = await reader.read(4096)
                if not chunk:
                    return None
                buf += chunk
                if len(buf) > 65536:
                    return None
            return buf

        rem = deadline - time.monotonic()
        if rem <= 0:
            return
        buf = await asyncio.wait_for(_read_headers(), timeout=rem)
        if not buf:
            return

        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        if not lines or _has_bad_http_ctl(lines[0], allow_tab=False):
            await _send_http_error(writer, "400 Bad Request")
            return
        parts = lines[0].split(" ")
        if len(parts) != 3:
            await _send_http_error(writer, "400 Bad Request")
            return
        method, target, version = parts
        if (not _HTTP_TOKEN_RE.fullmatch(method)
                or version not in ("HTTP/1.1", "HTTP/1.0")
                or not target
                or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in target)):
            await _send_http_error(writer, "400 Bad Request")
            return

        raw_headers = []
        for ln in lines[1:]:
            if not ln or ln[0] in (" ", "\t") or _has_bad_http_ctl(ln, allow_tab=True) or ":" not in ln:
                await _send_http_error(writer, "400 Bad Request")
                return
            hname, _, hval = ln.partition(":")
            if not _HTTP_TOKEN_RE.fullmatch(hname):
                await _send_http_error(writer, "400 Bad Request")
                return
            raw_headers.append((hname, hval.strip()))

        lock_reason = forced_lock()
        if lock_reason or not STATE["ok"]:
            why = lock_reason or STATE["reason"]
            await _send_http_error(writer, "403 Forbidden", f"Claude 专属通道：当前无住宅出口，已拒绝代理（{why}）\n")
            return

        if method.upper() == "CONNECT":
            host_part, sep, port_s = target.rpartition(":")
            if not sep or not port_s.isascii() or not port_s.isdecimal():
                await _send_http_error(writer, "400 Bad Request")
                return
            port = int(port_s)
            host = host_part.strip("[]")
            if not host or not 1 <= port <= 65535:
                await _send_http_error(writer, "400 Bad Request")
                return
            try:
                u_r, u_w = await upstream_dial(cfg, host, port, client)
            except Exception as e:
                log(f"CONNECT 请求失败：{type(e).__name__}")
                await _send_http_error(writer, "502 Bad Gateway")
                return
            # Register tunnel synchronously BEFORE any yield/drain so lockouts kill it immediately.
            STATE["tunnels"].update((writer, u_w))
            if not STATE["ok"] or forced_lock():
                return
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            if rest:
                u_w.write(rest)
                await u_w.drain()
            await pipe(reader, writer, u_r, u_w)
            return

        # 普通 HTTP 代理请求：仅允许 http:// 绝对 URI，禁止跨站连接复用、CL.0 走私与流水线
        sp = urlsplit(target)
        if sp.scheme.lower() != "http" or not sp.hostname:
            await _send_http_error(writer, "400 Bad Request", "仅支持 http:// 请求，HTTPS 请使用 CONNECT\n")
            return
        try:
            raw_port = sp.port
        except ValueError:
            await _send_http_error(writer, "400 Bad Request")
            return
        port = 80 if raw_port is None else raw_port
        if not 1 <= port <= 65535:
            await _send_http_error(writer, "400 Bad Request")
            return
        path = sp.path or "/"
        if sp.query:
            path += "?" + sp.query
        newline = f"{method} {path} {version}"

        hop_by_hop = {"proxy-connection", "proxy-authorization", "connection", "keep-alive",
                      "upgrade", "te", "trailer", "host", "content-length"}
        parsed_headers = []
        content_length = None
        for hname, val in raw_headers:
            key = hname.lower()
            if key == "transfer-encoding":
                await _send_http_error(writer, "400 Bad Request", "不支持 Transfer-Encoding 请求复用\n")
                return
            if key == "content-length":
                if content_length is not None or not (val.isascii() and val.isdecimal()):
                    await _send_http_error(writer, "400 Bad Request")
                    return
                cl = int(val)
                if cl > _HTTP_MAX_BODY:
                    await _send_http_error(writer, "413 Payload Too Large")
                    return
                content_length = cl
            if key == "connection":
                for tok in val.split(","):
                    tok = tok.strip().lower()
                    if tok in ("content-length", "transfer-encoding", "host"):
                        await _send_http_error(writer, "400 Bad Request")
                        return
                    if tok:
                        hop_by_hop.add(tok)
            parsed_headers.append((key, f"{hname}: {val}"))

        body_len = content_length or 0
        if len(rest) > body_len:
            await _send_http_error(writer, "400 Bad Request", "不支持多请求流水线复用\n")
            return

        host_hdr = f"[{sp.hostname}]" if ":" in sp.hostname else sp.hostname
        if port != 80:
            host_hdr = f"{host_hdr}:{port}"
        keep = [f"Host: {host_hdr}", "Connection: close"]
        if content_length is not None:
            keep.append(f"Content-Length: {body_len}")
        for key, rendered in parsed_headers:
            if key in hop_by_hop:
                continue
            keep.append(rendered)
        req = newline + "\r\n" + "\r\n".join(keep) + "\r\n\r\n"
        try:
            u_r, u_w = await upstream_dial(cfg, sp.hostname, port, client)
        except Exception as e:
            log(f"HTTP 请求失败：{type(e).__name__}")
            await _send_http_error(writer, "502 Bad Gateway")
            return
        # Register tunnel synchronously BEFORE any yield/drain so lockouts kill it immediately.
        STATE["tunnels"].update((writer, u_w))
        try:
            if not STATE["ok"] or forced_lock():
                return
            u_w.write(req.encode("latin-1"))
            sent = 0
            if rest:
                chunk = rest[:body_len]
                u_w.write(chunk)
                sent += len(chunk)
            await u_w.drain()
            while sent < body_len:
                data = await asyncio.wait_for(reader.read(min(65536, body_len - sent)), timeout=15)
                if not data:
                    return
                u_w.write(data)
                await u_w.drain()
                sent += len(data)
            try:
                u_w.write_eof()
            except Exception:
                pass
            # Single-response relay only; never pipe subsequent client requests over the same upstream socket.
            while True:
                data = await asyncio.wait_for(u_r.read(65536), timeout=_HTTP_RESPONSE_IDLE_TIMEOUT)
                if not data:
                    break
                if not STATE["ok"] or forced_lock():
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
    finally:
        if u_w is not None:
            STATE["tunnels"].discard(u_w)
            try:
                u_w.close()
            except Exception:
                pass
        if not caller_owns:
            STATE["tunnels"].discard(writer)
            try:
                writer.close()
            except Exception:
                pass


def _endpoint_name(address):
    host, port = address[:2]
    ip = ipaddress.ip_address(host)
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def _same_user_client_pid(peer, local):
    expected = "n" + _endpoint_name(peer) + "->" + _endpoint_name(local)
    uid = str(os.getuid())
    try:
        result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-u", uid, f"-iTCP:{local[1]}",
                                 "-sTCP:ESTABLISHED", "-Fnu"], capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return 0
    matched = pid = 0
    owner = None
    for field in result.stdout.splitlines() if result.returncode == 0 else ():
        if field.startswith("p"):
            pid = int(field[1:]) if field[1:].isdigit() else 0
            owner = None
        elif field.startswith("u"):
            owner = field[1:]
        elif owner == uid and field == expected:
            if pid < 2 or (matched and matched != pid):
                return 0
            matched = pid
    return matched


async def handle_conn(cfg, reader, writer, owner_checks):
    STATE["tunnels"].add(writer)
    deadline = time.monotonic() + _CONN_HANDSHAKE_TIMEOUT
    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return
        first = await asyncio.wait_for(reader.read(1), timeout=rem)
        if not first:
            return
        peer = writer.get_extra_info("peername")
        local = writer.get_extra_info("sockname")
        rem = deadline - time.monotonic()
        if rem <= 0:
            return

        async def _check_owner():
            async with owner_checks:
                return await asyncio.to_thread(_same_user_client_pid, peer, local)

        pid = await asyncio.wait_for(_check_owner(), timeout=rem)
        if not pid:
            return
        client = (pid, peer, local)
        if first == b"\x05":
            await handle_socks5(cfg, reader, writer, client, deadline=deadline)
        else:
            await handle_http(cfg, reader, writer, first, client, deadline=deadline)
    except Exception as e:
        log(f"连接失败：{type(e).__name__}")
    finally:
        STATE["tunnels"].discard(writer)
        try:
            writer.close()
        except Exception:
            pass


def _close_all_tunnels():
    for writer in list(STATE["tunnels"]):
        STATE["tunnels"].discard(writer)
        try:
            writer.close()
        except Exception:
            pass


_ROUTE_CRITICAL_KEYS = (
    "follow_group_switch", "bound_node", "group",
    "controller_transport", "controller_endpoint",
    "upstream_host", "upstream_port", "listen_host", "listen_port",
    "pin_bound_ip",
)


def try_follow_group_switch(cfg, now_node, *, secret=None):
    """Auto-follow a group switch only when follow_group_switch is enabled and target passes full US residential verify."""
    if cfg.get("follow_group_switch", True) is not True:
        return None
    if active_transition():
        return None
    if not isinstance(now_node, str) or not now_node.strip() or now_node == cfg.get("bound_node"):
        return None
    if not is_recommended_node(cfg, now_node):
        return None
    candidate = {**cfg, "bound_node": now_node}
    if not cfg.get("pin_bound_ip"):
        candidate.pop("bound_ip", None)
    try:
        res = verify(candidate, all_hosts=True, secret=secret)
    except Exception:
        return None
    if res.get("ok") is not True or res.get("post_reset_ip_collision"):
        return None
    try:
        _ensure_private_dir(STATE_DIR)
        with _open_private_append(os.path.join(STATE_DIR, ".settings.lock")) as settings_lock:
            fcntl.flock(settings_lock, fcntl.LOCK_EX)
            if active_transition():
                return None
            current = {**DEFAULTS, **_read_config_file()}
            if current.get("follow_group_switch", True) is not True:
                return None
            for key in _ROUTE_CRITICAL_KEYS:
                if current.get(key) != cfg.get(key):
                    return None
            if current.get("pin_bound_ip") and current.get("bound_ip") != cfg.get("bound_ip"):
                return None
            if group_now(current, secret) != now_node:
                return None
            current["bound_node"] = now_node
            if not current.get("pin_bound_ip"):
                current.pop("bound_ip", None)
            saved = save_cfg(current, strict_tz=True)
            res = dict(res)
            res["effective_tz"] = effective_tz(saved, state=res)
            save_state(res)
        _sync_guard_after_config_change(saved, guard_running=bool(_launchd_pid(GUARD_LABEL)), state=res)
        log(f"已自动跟随策略组切换至美国家宽节点：{now_node}（{mask(res.get('ip', ''))} "
            f"{res.get('loc', '')}/{res.get('colo', '')}，时区 {res.get('effective_tz', '')}）")
        return saved, res
    except (OSError, ValueError, mihomo.ControllerError) as exc:
        log(f"WARN: 自动跟随切换保存失败：{exc}")
        return None


def _reset_bridge_sync_state(loop=None):
    STATE["_sync_loop"] = loop
    STATE["_sync_pending"] = None
    STATE["_sync_worker"] = None
    STATE["_last_synced_key"] = None


def _run_guard_sync_for_bridge(cfg, res, sync_key):
    try:
        synced = _sync_guard_after_config_change(cfg, guard_running=bool(_launchd_pid(GUARD_LABEL)), state=res)
        if not synced.get("failed"):
            STATE["_last_synced_key"] = sync_key
    except Exception as exc:
        log(f"WARN: sync guard after verify failed: {exc}")


async def _bridge_guard_sync_consumer():
    try:
        while True:
            item = STATE.get("_sync_pending")
            if item is None:
                break
            STATE["_sync_pending"] = None
            sync_cfg, sync_res, sync_key = item
            if sync_key == STATE.get("_last_synced_key"):
                continue
            await asyncio.to_thread(_run_guard_sync_for_bridge, sync_cfg, sync_res, sync_key)
    finally:
        if STATE.get("_sync_pending") is None:
            STATE["_sync_worker"] = None


def _preserve_last_tz_hints(res, cfg=None):
    to_save = dict(res)
    cur_cfg = cfg if isinstance(cfg, dict) else (STATE.get("cfg") if isinstance(STATE.get("cfg"), dict) else {})
    cur_group = to_save.get("group") or cur_cfg.get("group", "")
    cur_node = to_save.get("node") or cur_cfg.get("bound_node", "")
    if to_save.get("ok"):
        to_save["last_group"] = cur_group
        to_save["last_node"] = cur_node
        to_save["last_colo"] = (to_save.get("colo") or "").strip().upper()
        to_save["last_ip_tz"] = to_save.get("ip_tz", "") if is_valid_tz(to_save.get("ip_tz")) else ""
        to_save["last_ip_org"] = str(to_save.get("ip_org") or "").strip()
    elif cur_node:
        prev = read_state()
        if isinstance(prev, dict):
            prev_group = prev.get("last_group") or (prev.get("group") if prev.get("ok") is True else "")
            prev_node = prev.get("last_node") or (prev.get("node") if prev.get("ok") is True else "")
            if prev_node == cur_node and (not prev_group or not cur_group or prev_group == cur_group):
                prev_colo = (prev.get("last_colo") or (prev.get("colo") if prev.get("ok") is True else "") or "").strip().upper()
                prev_ip_tz = prev.get("last_ip_tz") or (prev.get("ip_tz") if prev.get("ok") is True else "")
                prev_ip_org = str(prev.get("last_ip_org") or (prev.get("ip_org") if prev.get("ok") is True else "") or "").strip()
                if prev_colo or is_valid_tz(prev_ip_tz):
                    to_save["last_group"] = prev_group or cur_group
                    to_save["last_node"] = prev_node
                    to_save["last_colo"] = prev_colo
                    to_save["last_ip_tz"] = prev_ip_tz if is_valid_tz(prev_ip_tz) else ""
                    to_save["last_ip_org"] = prev_ip_org
    return to_save


def apply_bridge_verification(res):
    was = STATE["ok"]
    ok = bool(res.get("ok"))
    STATE["ok"] = ok
    STATE["reason"] = "；".join(res.get("reasons") or ()) or "已核验绑定节点"
    if not ok:
        _close_all_tunnels()
        if STATE.get("client_evidence"):
            STATE["client_evidence"].invalidate()
    to_save = _preserve_last_tz_hints(res)
    try:
        save_state(to_save)
    except OSError as exc:
        log(f"WARN: save_state failed: {exc}")
    if ok and isinstance(STATE.get("cfg"), dict):
        cfg_now = STATE["cfg"]
        eff_tz = to_save.get("effective_tz") or effective_tz(cfg_now, state=to_save)
        try:
            prof_name = project_permissions.profile_name(cfg_now)
        except ValueError:
            prof_name = str(cfg_now.get("sandbox_profile", "strict"))
        sync_key = (to_save.get("node", ""), eff_tz, listen_port(cfg_now), prof_name)
        if sync_key != STATE.get("_last_synced_key"):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                _run_guard_sync_for_bridge(dict(cfg_now), dict(to_save), sync_key)
            else:
                if STATE.get("_sync_loop") is not loop:
                    STATE["_sync_loop"] = loop
                    STATE["_sync_worker"] = None
                    STATE["_sync_pending"] = None
                STATE["_sync_pending"] = (dict(cfg_now), dict(to_save), sync_key)
                worker = STATE.get("_sync_worker")
                if worker is None or worker.done():
                    STATE["_sync_worker"] = loop.create_task(_bridge_guard_sync_consumer())
    if was != ok:
        msg = f"{res.get('node', '')} / {mask(res.get('ip', ''))} ({res.get('loc', '')})" if ok else STATE["reason"]
        log(f"通道{'解锁' if ok else '锁死'}：{msg}")


async def verify_loop(cfg):
    last_checked = 0.0
    listener = (cfg["listen_host"], listen_port(cfg))
    try:
        while True:
            try:
                current = load_cfg()
                if current != cfg:
                    cfg = current
                    STATE["cfg"] = cfg
                    _RULES_CACHE.update(ts=0.0, key=None, rules=None)
                    apply_bridge_verification({"ok": False, "ts": int(time.time()), "reasons": ["接入设置已变更，正在重新核验"]})
                if listener != (cfg["listen_host"], listen_port(cfg)):
                    raise ValueError("监听地址已变更，请重新启动专属通道")
                reason = forced_lock()
                if reason:
                    raise ValueError(reason)
                await asyncio.to_thread(check_mihomo_mode, cfg)
                now_node = await asyncio.to_thread(group_now, cfg)
                if not cfg.get("bound_node") or now_node != cfg["bound_node"]:
                    # Immediately fail-closed and tear down existing tunnels BEFORE probing any candidate node.
                    STATE["ok"] = False
                    STATE["reason"] = "检测到节点切换，正在核验新节点"
                    _close_all_tunnels()
                    if STATE.get("client_evidence"):
                        STATE["client_evidence"].invalidate()
                    followed = None
                    if cfg.get("bound_node") and now_node and cfg.get("follow_group_switch", True) is True:
                        followed = await asyncio.to_thread(try_follow_group_switch, cfg, now_node)
                    if followed is not None:
                        cfg, result = followed
                        STATE["cfg"] = cfg
                        if forced_lock():
                            raise ValueError(forced_lock())
                        if result.get("ok") and await asyncio.to_thread(group_now, cfg) != cfg.get("bound_node"):
                            raise ValueError("核验期间当前节点已变更，正在重新核验")
                        apply_bridge_verification(result)
                        last_checked = time.monotonic()
                        await asyncio.sleep(1.5)
                        continue
                    raise ValueError("当前节点与绑定节点不一致，请切回绑定节点")
                if not STATE["ok"] or time.monotonic() - last_checked >= cfg["verify_interval"]:
                    result = await asyncio.to_thread(verify, cfg)
                    if forced_lock():
                        raise ValueError(forced_lock())
                    if result.get("ok"):
                        if load_cfg() != cfg or await asyncio.to_thread(group_now, cfg) != cfg.get("bound_node"):
                            raise ValueError("核验期间配置或当前节点已变更，正在重新核验")
                    apply_bridge_verification(result)
                    last_checked = time.monotonic()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                apply_bridge_verification({"ok": False, "ts": int(time.time()),
                                           "reasons": [str(exc) or type(exc).__name__]})
            await asyncio.sleep(1.5)
    finally:
        STATE["ok"] = False
        _close_all_tunnels()


async def serve(cfg):
    bind_host = _validate_loopback_host(cfg.get("listen_host", ""))
    _validate_loopback_host(cfg.get("upstream_host", "127.0.0.1"))
    _reset_bridge_sync_state(asyncio.get_running_loop())
    STATE["ok"] = False
    STATE["cfg"] = cfg
    STATE["client_evidence"] = client_evidence.Session(sys.modules[__name__])
    owner_checks = asyncio.Semaphore(4)
    verify_task = asyncio.create_task(verify_loop(cfg))
    try:
        server = await asyncio.start_server(
            lambda r, w: handle_conn(STATE["cfg"], r, w, owner_checks), bind_host, cfg["listen_port"]
        )
        log(f"bridge listening on {bind_host}:{cfg['listen_port']} -> "
            f"{cfg['upstream_host']}:{cfg['upstream_port']} (group={cfg['group']})")
        async with server, runtime_evidence.bridge_heartbeat(sys.modules[__name__]):
            await server.serve_forever()
    finally:
        STATE["ok"] = False
        _close_all_tunnels()
        verify_task.cancel()
        worker = STATE.get("_sync_worker")
        if worker is not None and not worker.done():
            worker.cancel()
        try:
            await verify_task
        except asyncio.CancelledError:
            pass
        if worker is not None:
            try:
                await worker
            except (asyncio.CancelledError, Exception):
                pass
        _reset_bridge_sync_state(None)


# ---------------------------------------------------------------- 命令

def port_open(host, port):
    try:
        socket.create_connection((host, port), timeout=0.4).close()
        return True
    except OSError:
        return False


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


INSTALLED_ENGINE_DIR = os.path.join(STATE_DIR, "engine")
_ENGINE_FILES = ("channel.py", "bridge_policy.py", "mihomo.py", "project_permissions.py", "doctor.py",
                 "policy_evidence.py", "client_evidence.py", "runtime_evidence.py",
                 "clash_override.py", "exit_history.py", "negative_probe.py",
                 "diag_report.py", "update_check.py", "profiles/selftest.py",
                 "profiles/claude_daily.sb", "profiles/claude_strict.sb", "profiles/claude_paranoid.sb")
_DAEMON_FILES = ("claude_ip_guard.py", "claude_cli_sandbox.sh", "profiles/claude_desktop.sb", "profiles/claude_updater.sb")


def _install_runtime(src, dest, files, *, daemon_src=None):
    parent = os.path.dirname(dest)
    _ensure_private_dir(parent)
    with _open_private_append(os.path.join(parent, ".install.lock")) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.path.islink(dest):
            raise ValueError(f"运行时目录不能是符号链接：{dest}")
        with tempfile.TemporaryDirectory(dir=parent) as temporary:
            stage = os.path.join(temporary, "runtime")
            members = [(src, name, name) for name in files]
            if daemon_src:
                members.extend((daemon_src, name, os.path.join("daemon", name)) for name in _DAEMON_FILES)
            for root, name, relative_dest in members:
                source = os.path.join(root, name)
                if os.path.realpath(source) != os.path.join(os.path.realpath(root), name) or not os.path.isfile(source):
                    raise ValueError(f"缺失或重定向的运行时文件：{name}")
                target = os.path.join(stage, relative_dest)
                os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                shutil.copyfile(source, target)
                executable = name.endswith((".py", ".sh")) or name.startswith("tools/")
                os.chmod(target, 0o700 if executable else 0o600)
            if not os.path.exists(dest):
                os.rename(stage, dest)
                return
            libc = ctypes.CDLL(None, use_errno=True)
            if sys.platform == "darwin":
                rc = libc.renamex_np(os.fsencode(stage), os.fsencode(dest), 2)  # RENAME_SWAP
            elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
                rc = libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(dest), 2)  # RENAME_EXCHANGE
            else:
                raise OSError("系统不支持原子更新运行时目录")
            if rc:
                code = ctypes.get_errno()
                raise OSError(code, os.strerror(code), dest)


def _ensure_installed_engine(force=False):
    """若当前从挂载卷(.app/DMG/临时目录)运行，则将引擎同步到持久化目录，避免卸载卷后后台失效。"""
    cur = os.path.abspath(__file__)
    ephemeral = (
        cur.startswith("/Volumes/")
        or cur.startswith("/tmp/")
        or cur.startswith("/private/var/")
        or "/AppTranslocation/" in cur
        or ".app/Contents/Resources/" in cur
    )
    if not ephemeral and not force:
        return cur
    daemon_src = _guard_daemon_dir()
    if not daemon_src:
        raise ValueError("无法找到随引擎分发的守护运行时")
    root = os.path.dirname(cur)
    files = _ENGINE_FILES
    if os.path.basename(root) == "Resources" or os.path.isdir(os.path.join(root, "tools")):
        files += tuple("tools/" + name for name in runtime_evidence.TOOLS)
    _install_runtime(root, INSTALLED_ENGINE_DIR, files, daemon_src=daemon_src)
    return os.path.join(INSTALLED_ENGINE_DIR, "channel.py")


def _owned_process(pid_file, command):
    try:
        with open(pid_file, encoding="ascii") as stream:
            pid = int(stream.read().strip())
        if pid < 2:
            return 0
        result = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "uid=,command="],
                                capture_output=True, text=True, timeout=2)
        fields = result.stdout.strip().split(None, 1)
        scripts = (os.path.abspath(__file__), os.path.join(INSTALLED_ENGINE_DIR, "channel.py"))
        if (result.returncode == 0 and len(fields) == 2 and fields[0] == str(os.getuid())
                and any(fields[1].endswith(" " + path + " " + command) for path in scripts)):
            return pid
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return 0


def _standalone_pid():
    return _owned_process(PID_PATH, "_serve")


def _launchd_pid(label):
    # LaunchAgents use fixed labels and do not inherit a test process's paths.
    if os.environ.get("CLAUDE_CHANNEL_STATE") or os.environ.get("CLAUDE_CHANNEL_CONFIG"):
        account_home = pwd.getpwuid(os.getuid()).pw_dir
        default_state = os.path.join(account_home, ".local/share/claude-channel")
        default_cfg = os.path.join(account_home, ".config/alma/claude-channel/config.json")
        if (os.path.realpath(STATE_DIR) != os.path.realpath(default_state)
                or os.path.realpath(CFG_PATH) != os.path.realpath(default_cfg)):
            return 0
    try:
        job = subprocess.run(["/bin/launchctl", "print", f"gui/{os.getuid()}/{label}"],
                             capture_output=True, text=True, timeout=2)
        match = re.search(r"^\s*pid = (\d+)\s*$", job.stdout, re.MULTILINE) if job.returncode == 0 else None
        return int(match.group(1)) if match else 0
    except (OSError, subprocess.TimeoutExpired):
        return 0


def _bridge_running(cfg):
    try:
        host = _validate_loopback_host(cfg.get("listen_host", "127.0.0.1"))
    except ValueError:
        return False, False, False, 0
    port = listen_port(cfg)
    if not port_open(host, port):
        return False, False, False, 0
    try:
        job_pid = _launchd_pid(PLIST_LABEL)
        result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-u", str(os.getuid()), f"-iTCP:{port}",
                                 "-sTCP:LISTEN", "-Fn"], capture_output=True, text=True, timeout=2)
        standalone = _standalone_pid()
        listener = "n" + _endpoint_name((host, port))
        pid = 0
        for field in result.stdout.splitlines() if result.returncode == 0 else ():
            if field.startswith("p"):
                pid = int(field[1:])
            elif field == listener and pid > 1 and pid in (job_pid, standalone):
                return True, True, pid == job_pid, pid
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return True, False, False, 0


def _bootout(label):
    target = f"gui/{os.getuid()}/{label}"
    bootout = subprocess.run(["/bin/launchctl", "bootout", target], capture_output=True, text=True, timeout=10)
    deadline = time.monotonic() + 3.0
    while subprocess.run(["/bin/launchctl", "print", target], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, timeout=4).returncode == 0:
        if time.monotonic() >= deadline:
            raise OSError(f"无法停止 {label}：{bootout.stderr.strip()}")
        time.sleep(0.1)


def cmd_status(cfg, as_json=False):
    up, running, via_launchd, pid = _bridge_running(cfg)
    channel_running = bool(up and running)
    st = fresh_state(cfg)
    try:
        cur_node = selected_node(cfg)
    except Exception:
        cur_node = ""
    if not st or not cur_node or cur_node != cfg.get("bound_node") or st.get("node") != cur_node:
        # Pure read-only status check: never overwrite state.json's preserved last_colo/last_ip_tz.
        st = verify(cfg, persist=False)

    lock_reason = forced_lock()
    locked = bool(lock_reason)
    reasons = list(st.get("reasons", []))
    if locked and lock_reason not in reasons:
        reasons.insert(0, lock_reason)
    if not channel_running:
        not_running_reason = "专属通道未在运行，请先启动专属通道"
        if not_running_reason not in reasons:
            reasons.insert(0, not_running_reason)
    effective_ok = bool(st.get("ok")) and not locked and channel_running

    guard_running = bool(_launchd_pid(GUARD_LABEL))
    watch_pid = routes_watch_running()
    raw_ip = st.get("ip", "") if isinstance(st, dict) else ""
    try:
        eh_summary = exit_history.get_summary(STATE_DIR, current_ip=raw_ip)
    except OSError:
        eh_summary = {
            "window_hours": 48, "unique_ips": 0, "drift_count": 0, "locs": [],
            "last_ts": None, "current_ip_masked": mask(raw_ip), "recent": [],
            "snapshot": {"active_snapshot": False, "post_reset_ip_collision": False, "message": ""},
            "post_reset_ip_collision": False,
        }
    reset_snap = eh_summary.get("snapshot") or {"active_snapshot": False, "post_reset_ip_collision": False, "message": ""}
    collision = bool(eh_summary.get("post_reset_ip_collision"))
    tz_info = resolve_tz(cfg, state=st)

    out = {
        "channel": "up" if channel_running else ("port-open" if up else "down"),
        "via": "launchd" if via_launchd else "standalone",
        "listen": f"{cfg['listen_host']}:{listen_port(cfg)}",
        "listen_port": listen_port(cfg),
        "pid": pid if running else 0,
        "group": st.get("group", cfg["group"]),
        "node": st.get("node", "") or cur_node,
        "egress_ip": mask(raw_ip),
        "family": st.get("family", ""),
        "loc": st.get("loc", ""),
        "colo": st.get("colo", ""),
        "ok": effective_ok,
        "reasons": reasons,
        "age_sec": int(time.time() - st.get("ts", 0)) if st else None,
        "channel_running": channel_running,
        "bound_node": cfg.get("bound_node", ""),
        "tz": tz_info["tz"],
        "tz_mode": tz_info["tz_mode"],
        "tz_source": tz_info["tz_source"],
        "saved_tz": tz_info["saved_tz"],
        "colo_tz": tz_info["colo_tz"],
        "ip_tz": tz_info["ip_tz"],
        "ip_org": tz_info["ip_org"],
        "tz_mismatch": tz_info["tz_mismatch"],
        "tz_valid": cfg.get("tz_valid", is_valid_tz(cfg.get("tz"))),
        "locked": locked,
        "lock_reason": lock_reason,
        "guard_running": guard_running,
        "sandbox_profile": project_permissions.profile_name(cfg),
        "bridge_allow_third_party": cfg.get("bridge_allow_third_party", True) is True,
        "follow_group_switch": cfg.get("follow_group_switch", True) is True,
        "browser_restart_required": client_evidence.browser_restart_required(sys.modules[__name__], cfg),
        "desktop_restart_required": client_evidence.desktop_restart_required(sys.modules[__name__], cfg),
        "watch_running": bool(watch_pid > 0),
        "watch_pid": watch_pid,
        "desktop_installed": os.path.exists("/Applications/Claude.app"),
        "exit_history": eh_summary,
        "reset_snapshot": reset_snap,
        "post_reset_ip_collision": collision,
    }
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out["ok"] else 1

    mark = "🟢" if out["ok"] else "🔴"
    if running:
        how = f"launchd 常驻" if via_launchd else f"pid {pid}"
    else:
        how = "端口被别的程序占着" if up else "未启动"
    if out["browser_restart_required"]:
        print("请重启专属浏览器以应用新的时区或端口")
    if out["desktop_restart_required"]:
        print("请重启 Claude 桌面版以应用新的时区或端口")
    print(f"通道监听 : {out['listen']}  [{how}]")
    print(f"策略组   : {cfg['group']}  →  {out['node'] or '<未读>'}")
    fam = f"（{out['family']}）" if out.get("family") else ""
    print(f"真实出口 : {out['egress_ip']}{fam}  {out['loc']}/{out['colo']}")
    tz_source_map = {"ip": "自动 · 出口 IP", "colo": "自动 · 出口 colo", "config": "自动 · 默认回退", "manual": "手动指定"}
    tz_mode_text = tz_source_map.get(out["tz_source"], "自动跟随出口")
    print(f"通道时区 : {out['tz']}  [{tz_mode_text}]")
    if out["tz_mismatch"]:
        inferred = out["ip_tz"] or out["colo_tz"]
        print(f"⚠️ 时区错位提示：当前手动时区 {out['saved_tz']} 与出口推断时区 {inferred} 不一致")
    print(f"48h 出口 : {eh_summary['unique_ips']} 个唯一 IP · {eh_summary['drift_count']} 次漂移")
    if collision:
        print(f"⚠️ 清理后撞旧 IP 告警 (post_reset_ip_collision)：{reset_snap.get('message') or '请更换住宅节点'}")
    print(f"{mark} 判定     : {'住宅专线，可以走' if out['ok'] else '不可用'}"
          + (f"  （{out['age_sec']}s 前核验）" if out['age_sec'] is not None else ""))
    for r in out["reasons"]:
        print(f"   - {r}")
    return 0 if out["ok"] else 1


def cmd_up(cfg, force=False):
    try:
        host = _validate_loopback_host(cfg.get("listen_host", "127.0.0.1"))
    except ValueError as exc:
        print(f"⛔ {exc}", file=sys.stderr)
        return 1
    port = listen_port(cfg)
    up, running, _, pid = _bridge_running(cfg)
    if up:
        if running:
            print(f"通道已在运行 (pid {pid})")
            return cmd_status(cfg)
        print(f"⛔ 端口 {port} 已被其它程序占用（不是本通道），先确认是什么")
        return 2

    res = verify(cfg)
    save_state(res)
    if not res["ok"] and not force:
        print("⛔ 核验没过，拒绝起通道：")
        for r in res["reasons"]:
            print(f"   - {r}")
        print("   （确认不是住宅节点就先别起；确实要起加 --force）")
        return 1

    _ensure_private_dir(STATE_DIR)
    script = _ensure_installed_engine(force=True)
    with _open_private_append(LOG_PATH) as logf:
        p = subprocess.Popen(
            [_find_python3(), "-I", "-B", "-S", script, "_serve"],
            stdout=logf, stderr=logf, stdin=subprocess.DEVNULL, start_new_session=True,
        )
    _write_private_text(PID_PATH, str(p.pid), mode=0o600)
    for _ in range(40):
        if port_open(host, port):
            print(f"🟢 通道已启动 pid {p.pid}，{host}:{port}")
            return cmd_status(cfg)
        time.sleep(0.1)
    print(f"⚠️ 进程起了 (pid {p.pid}) 但端口没通，看日志 {LOG_PATH}")
    return 1


def cmd_down(cfg):
    pid = _standalone_pid()
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(30):
            if _standalone_pid() != pid:
                break
            time.sleep(.1)
        else:
            print("独立通道仍在运行，已保留进程记录", file=sys.stderr)
            return 1
    try:
        os.remove(PID_PATH)
    except FileNotFoundError:
        pass
    print("已关闭通道" if pid else "独立通道未运行")
    return 0


def _proxy_env_urls(cfg):
    host = _validate_loopback_host(cfg.get("listen_host", "127.0.0.1"))
    port = listen_port(cfg)
    host_url = f"[{host}]" if ":" in host else host
    return host, port, f"http://{host_url}:{port}", f"socks5h://{host_url}:{port}"


def add_pasteboard_tools(env):
    for root in (INSTALLED_ENGINE_DIR, os.path.dirname(os.path.abspath(__file__))):
        tools = os.path.join(root, "tools")
        if all(os.access(os.path.join(tools, name), os.X_OK) for name in runtime_evidence.TOOLS):
            env["PATH"] = tools + os.pathsep + env.get("PATH", os.defpath)
            break


def cmd_run(cfg, argv):
    res = verify(cfg)
    save_state(res)
    if not res["ok"]:
        print("⛔ Claude 专属通道：当前不是住宅出口，已拦截启动", file=sys.stderr)
        for r in res["reasons"]:
            print(f"   - {r}", file=sys.stderr)
        print(f"   （当前节点：{res.get('node') or '未读'}；出口 {mask(res.get('ip'))} {res.get('loc')}）",
              file=sys.stderr)
        return 1

    try:
        host, port, http_proxy, socks_proxy = _proxy_env_urls(cfg)
    except ValueError as exc:
        print(f"⛔ {exc}", file=sys.stderr)
        return 1
    if not all(_bridge_running(cfg)[:2]) or forced_lock():
        print("请先启动并解锁专属通道", file=sys.stderr)
        return 1
    env = dict(os.environ)
    add_pasteboard_tools(env)
    env["HTTP_PROXY"] = env["http_proxy"] = http_proxy
    env["HTTPS_PROXY"] = env["https_proxy"] = http_proxy
    env["ALL_PROXY"] = env["all_proxy"] = socks_proxy
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    env["TZ"] = effective_tz(cfg, state=res)
    env["LANG"] = cfg["lang"]
    env["LC_ALL"] = cfg["lang"]
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env["DISABLE_TELEMETRY"] = "1"
    env["DISABLE_ERROR_REPORTING"] = "1"
    env["DISABLE_AUTOUPDATER"] = "1"
    env["DO_NOT_TRACK"] = "1"
    env["CLAUDE_CODE_ATTRIBUTION_HEADER"] = "0"
    print(f"🟢 通道 OK：{res['node']} / {mask(res['ip'])} {res['loc']} → {argv[0]}", file=sys.stderr)
    try:
        os.execvpe(argv[0], argv, env)
    except FileNotFoundError:
        print(f"找不到命令：{argv[0]}", file=sys.stderr)
        return 127


def cmd_open_desktop(cfg):
    """Fail-closed sandboxed launcher for /Applications/Claude.app."""
    up, running, _, _ = _bridge_running(cfg)
    if not (up and running):
        print("⛔ 专属通道未在运行，已拦截启动 Claude 桌面版", file=sys.stderr)
        return 1
    lock_reason = forced_lock()
    if lock_reason:
        print(f"⛔ 专属通道已锁定：{lock_reason}", file=sys.stderr)
        return 1
    st = verify(cfg)
    save_state(st)
    if not st.get("ok"):
        print("⛔ 当前不是绑定的住宅出口，已拦截启动 Claude 桌面版", file=sys.stderr)
        for r in st.get("reasons") or ():
            print(f"   - {r}", file=sys.stderr)
        return 1

    app_bin = "/Applications/Claude.app/Contents/MacOS/Claude"
    if not (os.path.isfile(app_bin) and os.access(app_bin, os.X_OK)):
        print("⛔ 未检测到可执行的 /Applications/Claude.app", file=sys.stderr)
        return 1

    desk_sb = _active_daemon_profile("claude_desktop.sb")
    params = _desktop_profile_params(cfg)
    ok_sb, err_sb = _compile_sb_profile(desk_sb, params)
    if not ok_sb:
        print(f"⛔ 桌面端沙盒规则校验失败（{err_sb}），已拒绝无沙盒启动", file=sys.stderr)
        return 1

    try:
        _, _, http_proxy, socks_proxy = _proxy_env_urls(cfg)
    except ValueError as exc:
        print(f"⛔ {exc}", file=sys.stderr)
        return 1

    env = dict(os.environ)
    add_pasteboard_tools(env)
    env["HTTP_PROXY"] = env["http_proxy"] = http_proxy
    env["HTTPS_PROXY"] = env["https_proxy"] = http_proxy
    env["ALL_PROXY"] = env["all_proxy"] = socks_proxy
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    env["TZ"] = effective_tz(cfg, state=st)
    env["LANG"] = cfg.get("lang") or DEFAULTS["lang"]
    env["LC_ALL"] = env["LANG"]
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env["CLAUDE_XNU_SANDBOXED"] = "1"

    cmd = [
        "/usr/bin/sandbox-exec",
        "-f", desk_sb,
        "-D", f"HOME_DIR={HOME}",
        *(part for key, value in params.items() for part in ("-D", f"{key}={value}")),
        "--",
        app_bin,
        f"--proxy-server={http_proxy}",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        *_apple_locale_args(env["LANG"]),
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        print(f"⛔ 启动 Claude 桌面版失败：{exc}", file=sys.stderr)
        return 1
    time.sleep(0.3)
    rc = proc.poll()
    if rc is not None:
        print(f"沙盒启动进程已退出（{rc}），请完全退出已打开的 Claude 桌面版再重试", file=sys.stderr)
        return 1
    try:
        client_evidence.record_desktop(sys.modules[__name__], proc.pid, env["TZ"], listen_port(cfg))
    except (OSError, ValueError):
        pass
    print(f"🟢 已在 XNU 沙盒中启动 Claude 桌面版（pid {proc.pid}，代理 {http_proxy}）")
    return 0


PROFILE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles")


def _is_wrapper_target(path):
    if not isinstance(path, str) or not path:
        return False
    known = (GUARD_DIR, os.path.join(HOME, ".local/share/claude-ip-guard"))
    return any(os.path.realpath(path) == os.path.realpath(os.path.join(root, "claude_cli_sandbox.sh")) for root in known)


def _resolve_real_claude_bin():
    """Locate the real underlying Claude CLI binary, never returning the sandbox wrapper."""
    candidates = []
    rec = os.path.join(GUARD_DIR, "originals", "claude")
    if os.path.isfile(rec):
        try:
            recorded = open(rec, encoding="utf-8").read().strip()
            if recorded:
                candidates.append(recorded)
        except OSError:
            pass
    links_rec = os.path.join(GUARD_DIR, "originals", "links.json")
    if os.path.isfile(links_rec):
        try:
            mapping = json.load(open(links_rec, encoding="utf-8"))
            if isinstance(mapping, dict):
                candidates.extend(v for v in mapping.values() if isinstance(v, str))
        except Exception:
            pass
    candidates.extend([
        "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        os.path.join(HOME, ".npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"),
        os.path.join(HOME, ".npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
    ])
    versions_dir = os.path.join(HOME, ".local/share/claude/versions")
    if os.path.isdir(versions_dir):
        try:
            entries = sorted(os.listdir(versions_dir), reverse=True)
            for name in entries:
                candidates.append(os.path.join(versions_dir, name))
        except OSError:
            pass
    for cand in candidates:
        if not cand or _is_wrapper_target(cand):
            continue
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return os.path.realpath(cand)
    return ""


def _desktop_profile_params(cfg):
    params = {"PROXY_PORT": listen_port(cfg)}
    screenshots = project_permissions.screenshot_dir()
    if screenshots:
        params["SCREENSHOTS"] = screenshots
    record = os.path.join(GUARD_DIR, "originals", "claude")
    try:
        with open(record, encoding="utf-8") as stream:
            binary = stream.read().strip()
        if os.path.isabs(binary) and os.path.isfile(binary) and os.access(binary, os.X_OK) and not _is_wrapper_target(binary):
            params["EXT_BIN_PATH"] = os.path.realpath(binary)
    except FileNotFoundError:
        pass
    return params


def cmd_sandbox(cfg, profile, argv, skip_verify=False):
    """在 XNU 沙盒里跑命令：先核验通道，再 sandbox-exec（避免与 IP Guard 嵌套崩溃）。"""
    prof = os.path.join(PROFILE_DIR, f"claude_{profile}.sb")
    if profile == project_permissions.profile_name(cfg):
        installed_ide = os.path.join(GUARD_DIR, "claude_code_ide.sb")
        if project_permissions.installed_level(installed_ide) == profile:
            prof = installed_ide
    if not os.path.exists(prof):
        print(f"没有这个 profile：{prof}", file=sys.stderr)
        return 2

    lock_reason = forced_lock()
    if lock_reason:
        print(f"⛔ 专属通道已锁定：{lock_reason}", file=sys.stderr)
        return 1

    res = {"ok": True, "node": "-", "ip": "", "loc": "-", "reasons": []}
    if not skip_verify:
        res = verify(cfg)
        save_state(res)
        if not res["ok"]:
            print("⛔ Claude 专属通道：当前不是住宅出口，已拦截启动", file=sys.stderr)
            for r in res["reasons"]:
                print(f"   - {r}", file=sys.stderr)
            return 1

    try:
        host, port, http_proxy, socks_proxy = _proxy_env_urls(cfg)
    except ValueError as exc:
        print(f"⛔ {exc}", file=sys.stderr)
        return 1
    if not all(_bridge_running(cfg)[:2]) or forced_lock():
        print("请先启动并解锁专属通道", file=sys.stderr)
        return 1

    env = dict(os.environ)
    add_pasteboard_tools(env)
    env["HTTP_PROXY"] = env["http_proxy"] = http_proxy
    env["HTTPS_PROXY"] = env["https_proxy"] = http_proxy
    env["ALL_PROXY"] = env["all_proxy"] = socks_proxy
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    env["TZ"] = effective_tz(cfg, state=None if skip_verify else res)
    env["LANG"] = cfg["lang"]
    env["LC_ALL"] = cfg["lang"]
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env["DISABLE_TELEMETRY"] = "1"
    env["DISABLE_ERROR_REPORTING"] = "1"
    env["DISABLE_AUTOUPDATER"] = "1"
    env["DO_NOT_TRACK"] = "1"
    env["CLAUDE_CODE_ATTRIBUTION_HEADER"] = "0"

    # Resolve target binary; if IP Guard's claude_cli_sandbox.sh wrapper is active,
    # unwrap to the real binary so sandbox-exec is applied once instead of nesting (rc=71).
    bin_path = shutil.which(argv[0]) or argv[0]
    launch_argv = list(argv)
    proj = _safe_project_dir()
    if _is_wrapper_target(bin_path):
        real_claude = _resolve_real_claude_bin()
        if real_claude:
            launch_argv[0] = real_claude
            bin_path = real_claude
        elif not _is_sandboxed():
            # Wrapper will apply sandbox-exec itself after our proxy/lock checks passed.
            print(f"🛡 沙盒档位 {profile}（经由 IP Guard 包装器）｜通道 {res.get('node')} / {mask(res.get('ip'))} {res.get('loc')}",
                  file=sys.stderr)
            try:
                os.chdir(proj)
                os.execvpe(launch_argv[0], launch_argv, env)
            except OSError as e:
                print(f"启动失败：{e}", file=sys.stderr)
                return 1

    if _is_sandboxed():
        print("当前进程已在沙盒中，无法确认所选规则；请从宿主启动", file=sys.stderr)
        return 1

    env["CLAUDE_XNU_SANDBOXED"] = "1"
    rules = ""
    if not skip_verify:
        try:
            rules = project_permissions.local_rules(dict(cfg, _service_ports=active_listeners(cfg)), profile)
        except (ValueError, OSError, mihomo.ControllerError) as exc:
            print(f"无法核实本机服务端口：{exc}", file=sys.stderr)
            return 1
    cmd = project_permissions.sandbox_args(prof, proj, proxy_port=port, executable=bin_path, network_rules=rules)
    cmd.extend(["--", *launch_argv])
    print(f"🛡 沙盒档位 {profile}｜通道 {res.get('node')} / {mask(res.get('ip'))} {res.get('loc')}",
          file=sys.stderr)
    try:
        os.chdir(proj)
        os.execvpe(cmd[0], cmd, env)
    except OSError as e:
        print(f"启动失败：{e}", file=sys.stderr)
        return 1


def cmd_sandbox_test(profile):
    """跑对应 profile 的自检脚本，逐条打印规则是否生效。"""
    prof = os.path.join(PROFILE_DIR, f"claude_{profile}.sb")
    test = os.path.join(PROFILE_DIR, "selftest.py")
    if not os.path.exists(prof):
        print(f"没有这个 profile：{prof}", file=sys.stderr)
        return 2
    proj = _safe_project_dir()
    py = _find_python3()
    port = listen_port(load_cfg())
    cmd = project_permissions.sandbox_args(prof, proj, proxy_port=port, executable=py)
    cmd.extend(["--", py, "-I", "-B", "-S", "-", profile, str(port)])
    with open(test, "rb") as source:
        return subprocess.run(cmd, stdin=source, cwd=proj).returncode



GUARD_DIR = STATE_DIR
CHECK_CACHE_PATH = os.path.join(GUARD_DIR, "checks.json")
TELEMETRY_DOMAINS = ["sentry.io", "ingest.sentry.io", "statsig.com",
                     "statsigapi.net", "segment.io", "segment.com"]


def _is_unsafe_project_dir(path):
    try:
        project = project_permissions.project_path(path)
    except (ValueError, TypeError, OSError, RuntimeError):
        return True
    for private in (CFG_DIR, CFG_PATH, STATE_DIR, GUARD_DIR):
        protected = os.path.realpath(private)
        if os.path.commonpath((project, protected)) in (str(project), protected):
            return True
    return False


def _safe_project_dir(cwd=None):
    """拒绝高危目录（/、/Users、$HOME 及其祖先、系统目录与敏感配置目录），回退至专属工作区。"""
    raw = os.getcwd() if cwd is None else cwd
    if _is_unsafe_project_dir(raw):
        ws = os.path.join(HOME, "ClaudeWorkspace")
        os.makedirs(ws, mode=0o700, exist_ok=True)
        if os.path.islink(ws) or _is_unsafe_project_dir(ws):
            raise ValueError("默认工作区目录不安全，请选择独立项目目录")
        return os.path.realpath(ws)
    return os.path.realpath(os.path.expanduser(raw))


def listen_port(cfg):
    try:
        port = int((cfg or {}).get("listen_port") or 10808)
        if 1 <= port <= 65535:
            return port
    except Exception:
        pass
    return 10808


def _resolve_daemon_profile(name):
    """Locate a daemon Seatbelt profile (.sb) across installed and bundled paths."""
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [
        os.path.join(here, "daemon", "profiles", name),
        os.path.join(here, "..", "daemon", "profiles", name),
        os.path.join(GUARD_DIR, "daemon", "profiles", name),
        os.path.join(GUARD_DIR, name),
    ]
    for cand in cands:
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return ""


def _active_daemon_profile(name):
    profile = os.path.join(GUARD_DIR, name)
    if os.path.isfile(profile):
        status = _json_object(os.path.join(GUARD_DIR, "status.json"))
        if status.get("credential_store_version") == 2 and status.get("pid") and status["pid"] == _launchd_pid(GUARD_LABEL):
            return profile
    return _resolve_daemon_profile(name)


def _compile_sb_profile(profile_path, extra_params=None):
    """Compile-test a macOS Seatbelt profile with sandbox-exec -f <file> -D HOME_DIR=<home> -- /usr/bin/true."""
    if not profile_path or not os.path.isfile(profile_path):
        return False, f"未找到 {os.path.basename(profile_path or '沙盒规则')}"
    cmd = ["/usr/bin/sandbox-exec", "-f", profile_path, "-D", f"HOME_DIR={HOME}"]
    for key, val in (extra_params or {}).items():
        cmd.extend(["-D", f"{key}={val}"])
    cmd.extend(["--", "/usr/bin/true"])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            return True, ""
        lines = (r.stderr or r.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else f"退出码 {r.returncode}"
        return False, f"规则编译失败（{detail}）"
    except Exception as exc:
        return False, f"规则校验异常：{exc}"


_CLEAN_IDE_SB_PROBE = r"""
import ctypes, errno, os, socket, subprocess, sys

upstream_port = int(sys.argv[1])
home = os.path.expanduser("~")

# 1. Verify hardware UUID, gethostuuid syscall (142), and TCP/UDP PCB port table sysctl reads are blocked.
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
sz = ctypes.c_size_t(64)
buf = ctypes.create_string_buffer(64)
assert libc.sysctlbyname(b"kern.uuid", buf, ctypes.byref(sz), None, 0) != 0, "kern.uuid exposed"
uuid_buf = ctypes.create_string_buffer(16)
uuid_ts = (ctypes.c_long * 2)(0, 0)
ctypes.set_errno(0)
assert libc.gethostuuid(uuid_buf, ctypes.byref(uuid_ts)) == -1 and ctypes.get_errno() == errno.EPERM, "gethostuuid exposed"
for pcb_mib in (b"net.inet.tcp.pcblist_n", b"net.inet.tcp.pcblist64"):
    pcb_sz = ctypes.c_size_t(0)
    ctypes.set_errno(0)
    pcb_rc = libc.sysctlbyname(pcb_mib, None, ctypes.byref(pcb_sz), None, 0)
    assert pcb_rc == -1 and ctypes.get_errno() == errno.EPERM, f"{pcb_mib.decode()} exposed: rc={pcb_rc} errno={ctypes.get_errno()}"

# 1b. Verify IOHIDSystem HIDIdleTime property is blocked via IOKit C API.
iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]
iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
iokit.IOServiceGetMatchingService.restype = ctypes.c_uint32
iokit.IORegistryEntryCreateCFProperty.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
iokit.IORegistryEntryCreateCFProperty.restype = ctypes.c_void_p
iokit.IOObjectRelease.argtypes = [ctypes.c_uint32]
cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
cf.CFStringCreateWithCString.restype = ctypes.c_void_p
cf.CFRelease.argtypes = [ctypes.c_void_p]
hid_svc = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOHIDSystem"))
if hid_svc:
    hid_key = cf.CFStringCreateWithCString(None, b"HIDIdleTime", 0x08000100)
    try:
        hid_prop = iokit.IORegistryEntryCreateCFProperty(hid_svc, hid_key, None, 0)
        if hid_prop:
            cf.CFRelease(hid_prop)
        assert not hid_prop, "HIDIdleTime exposed"
    finally:
        if hid_key:
            cf.CFRelease(hid_key)
        iokit.IOObjectRelease(hid_svc)

# 2. Verify ioreg process execution is blocked.
try:
    r = subprocess.run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True, timeout=5)
    assert r.returncode != 0 and b"IOPlatformUUID" not in r.stdout, "ioreg exposed"
except PermissionError:
    pass

# 3. Verify Mihomo upstream port cannot be reached directly from inside sandbox.
s = socket.socket()
try:
    rc = s.connect_ex(("127.0.0.1", upstream_port))
finally:
    s.close()
assert rc in (errno.EPERM, errno.EACCES), f"upstream port {upstream_port} reachable: errno={rc}"

# 4. Verify $HOME and /Applications directory listing are denied.
for target in ((home, "/Applications") if sys.argv[2] == "paranoid" else ()):
    blocked = False
    try:
        os.listdir(target)
    except PermissionError:
        blocked = True
    assert blocked, f"directory exposed: {target}"

# 5. Verify /private/etc/localtime is blocked while zoneinfo remains readable.
lt_blocked = False
try:
    open("/private/etc/localtime", "rb").close()
except PermissionError:
    lt_blocked = True
assert lt_blocked, "/private/etc/localtime exposed"
open("/usr/share/zoneinfo/America/New_York", "rb").close()
"""


def _ide_sb_selftest(cfg=None):
    """Clean-room inline sandbox verification without staging temp scripts in PROJECT_DIR."""
    installed = os.path.join(GUARD_DIR, "claude_code_ide.sb")
    level = project_permissions.profile_name(cfg or {})
    prof = installed if os.path.isfile(installed) else os.path.join(PROFILE_DIR, f"claude_{level}.sb")
    if prof == installed and project_permissions.installed_level(installed) != level:
        return False, "已安装守护规则与所选档位不一致，请刷新守护"
    if not os.path.isfile(prof):
        return False, "未找到 IDE 沙盒规则"
    proj = _safe_project_dir()
    py = _find_python3()
    try:
        upstream_port = int((cfg or {}).get("upstream_port") or 7890)
    except Exception:
        upstream_port = 7890
    cmd = project_permissions.sandbox_args(prof, proj, proxy_port=listen_port(cfg), executable=py)
    cmd.extend(["--", py, "-I", "-B", "-S", "-c", _CLEAN_IDE_SB_PROBE, str(upstream_port), level])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if r.returncode == 0:
            return True, ""
        err = (r.stderr or r.stdout or "").strip()
        log(f"selftest ide_sandbox: rc={r.returncode} {err[-200:]}")
        last = err.splitlines()[-1] if err else f"rc={r.returncode}"
        return False, last
    except Exception as exc:
        log(f"selftest ide_sandbox 异常: {exc}")
        return False, str(exc)


def is_proxy_node(node):
    return bool(node.get("type") and "all" not in node and node["type"].upper() not in {
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE",
    })


def is_recommended_node(cfg, name):
    return bool(re.search(cfg["node_allow"], name, re.IGNORECASE) and not re.search(cfg["node_deny"], name, re.IGNORECASE))


_NATIVE_PROBE_SYMBOLS = (
    b"readMacPlatformUuid",
    b"listTcpListeners",
    b"currentInputAgeMs",
    b"hardwareKeyGetOrCreate",
)
_ASAR_MAX_HEADER = 16 * 1024 * 1024


def _read_asar_tree(asar_path):
    """Parse Electron ASAR 16-byte pickle header strictly; raise ValueError if corrupt/truncated/oversized."""
    with open(asar_path, "rb") as stream:
        lead = stream.read(16)
        if len(lead) != 16:
            raise ValueError("ASAR 头不完整")
        p_size, h_pickle_sz, h_str_pickle_sz, h_str_sz = struct.unpack("<IIII", lead)
        aligned_str_sz = (h_str_sz + 3) & ~3
        if (
            p_size != 4
            or h_str_sz <= 0
            or h_str_sz > _ASAR_MAX_HEADER
            or h_str_pickle_sz not in (h_str_sz + 4, aligned_str_sz + 4)
            or h_pickle_sz != h_str_pickle_sz + 4
        ):
            raise ValueError("ASAR 头长度或对齐异常")
        raw = stream.read(h_str_sz)
        if len(raw) != h_str_sz:
            raise ValueError("ASAR 头被截断")
    tree = json.loads(raw.decode("utf-8"))
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise ValueError("ASAR 文件索引结构无效")
    return tree


def _asar_contains_file(tree, target_name):
    stack = [tree.get("files") or {}]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        for name, entry in node.items():
            if name == target_name:
                return True
            if isinstance(entry, dict) and isinstance(entry.get("files"), dict):
                stack.append(entry["files"])
    return False


def _scan_probe_symbols(app_path):
    found = set()
    candidates = [
        os.path.join(app_path, "Contents/Resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node"),
        os.path.join(app_path, "Contents/Resources/ion-dist.asar"),
    ]
    chunk_size = 1024 * 1024
    overlap = 64
    for path in candidates:
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        remaining = set(_NATIVE_PROBE_SYMBOLS) - {s.encode("ascii") for s in found}
        if not remaining:
            break
        try:
            with open(path, "rb") as stream:
                tail = b""
                while remaining:
                    chunk = stream.read(chunk_size)
                    if not chunk:
                        break
                    window = tail + chunk
                    for sym in list(remaining):
                        if sym in window:
                            found.add(sym.decode("ascii"))
                            remaining.discard(sym)
                    tail = window[-overlap:] if len(window) >= overlap else window
        except OSError:
            continue
    return sorted(found)


def desktop_client_check(app_path="/Applications/Claude.app"):
    """Read-only inspection of installed Claude.app version, ASAR header (umber-finch.bin), and native probe symbols."""
    key, title = "desktop_client", "Claude 桌面端组件巡检"
    if not os.path.isdir(app_path):
        return {"key": key, "title": title, "state": "na",
                "detail": "未检测到 /Applications/Claude.app，跳过桌面端组件巡检"}
    ver = "未知版本"
    plist_path = os.path.join(app_path, "Contents/Info.plist")
    try:
        with open(plist_path, "rb") as stream:
            info = plistlib.load(stream)
        if isinstance(info, dict):
            short_ver = str(info.get("CFBundleShortVersionString") or "").strip()
            build_ver = str(info.get("CFBundleVersion") or "").strip()
            if short_ver and build_ver and build_ver != short_ver:
                ver = f"{short_ver} ({build_ver})"
            elif short_ver or build_ver:
                ver = short_ver or build_ver
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass
    asar_path = os.path.join(app_path, "Contents/Resources/app.asar")
    if not os.path.isfile(asar_path):
        return {"key": key, "title": title, "state": "na",
                "detail": f"Claude.app v{ver} 未包含 app.asar，跳过载荷索引检查"}
    try:
        tree = _read_asar_tree(asar_path)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        return {"key": key, "title": title, "state": "warn",
                "detail": f"Claude.app v{ver} 的 app.asar 头解析异常（{exc}），无法确认载荷状态"}
    has_umber = _asar_contains_file(tree, "umber-finch.bin")
    probe_syms = _scan_probe_symbols(app_path)
    sym_note = f"；检出原生探针符号：{', '.join(probe_syms)}（XNU 沙盒已隔离 UUID / pcblist* / HIDIdleTime）" if probe_syms else ""
    if has_umber:
        return {"key": key, "title": title, "state": "warn",
                "detail": f"检测到 Claude.app v{ver} 含 umber-finch.bin 设备检查载荷，建议升级至 20.3155.2+；当前已由 XNU 沙盒隔离端口表、时区与 Locale{sym_note}"}
    return {"key": key, "title": title, "state": "ok",
            "detail": f"Claude.app v{ver} 未检出 umber-finch.bin 载荷{sym_note}"}


def local_access_check(cfg, state=None):
    level = project_permissions.profile_name(cfg)
    third_party = "允许第三方公网服务" if cfg.get("bridge_allow_third_party", True) is True else "仅允许受保护的服务"
    tz_info = resolve_tz(cfg, state=state)
    tz_tag_map = {"ip": "自动·IP", "colo": "自动·colo", "config": "自动", "manual": "手动"}
    tz_tag = tz_tag_map.get(tz_info["tz_source"], "自动" if tz_info["tz_mode"] == "auto" else "手动")
    port = listen_port(cfg)
    follow_text = "跟随家宽切换" if cfg.get("follow_group_switch", True) is True else "固定单节点"
    details = [f"守护档位 {level}", third_party, follow_text, f"端口 {port}", f"时区 {tz_info['tz']}（{tz_tag}）"]
    state_val = "ok"
    if tz_info["tz_mismatch"]:
        state_val = "warn"
        inferred = tz_info["inferred_tz"] or tz_info["colo_tz"]
        src = tz_info["colo"] or "当前出口"
        details.append(f"手动时区与 {src} 推断时区（{inferred}）不一致")
    if port == 10808:
        details.append("仍使用旧版默认端口 10808，可在面板随机更换高位端口")
    if client_evidence.browser_restart_required(sys.modules[__name__], cfg):
        state_val = "warn"
        details.append("请重启专属浏览器以应用新的时区或端口")
    if client_evidence.desktop_restart_required(sys.modules[__name__], cfg):
        state_val = "warn"
        details.append("请重启 Claude 桌面版以应用新的时区或端口")
    installed = os.path.join(GUARD_DIR, project_permissions.PROFILE_NAME)
    if os.path.isfile(installed) and project_permissions.installed_level(installed) != level:
        state_val = "warn"
        details.append("守护尚未应用所选档位")
    return {"key": "local_access", "title": "本地访问与通道策略", "state": state_val, "detail": "，".join(details)}


def collect_checks(cfg, *, persist=True):
    """检查沙盒、通道与守护状态。"""
    items = []

    def add(key, title, state, detail):
        items.append({"key": key, "title": title, "state": state, "detail": detail})

    # 1 桌面端零信任沙盒：实测编译 claude_desktop.sb
    desk_sb = _active_daemon_profile("claude_desktop.sb")
    ok, err = _compile_sb_profile(desk_sb, _desktop_profile_params(cfg))
    add("desktop_sandbox", "桌面端 XNU 零信任沙盒", "ok" if ok else "fail",
        "claude_desktop.sb 编译校验通过" if ok else err)

    # 2 IDE 沙盒：Clean-room 内联穿透核验（无临时文件竞争）
    ok, err = _ide_sb_selftest(cfg)
    add("ide_sandbox", "Claude Code / IDE 内核沙盒", "ok" if ok else "fail",
        "当前档位已拦截硬件标识读取和上游代理端口直连。" if ok else (f"自检未通过：{err}" if err else "自检未通过"))

    # 3 更新沙盒：实测编译 claude_updater.sb
    upd_sb = _active_daemon_profile("claude_updater.sb")
    ok, err = _compile_sb_profile(upd_sb)
    add("updater_sandbox", "离线更新沙盒（ShipIt）", "ok" if ok else "fail",
        "claude_updater.sb 编译校验通过" if ok else err)

    # 4 住宅出口
    st = verify(cfg, persist=persist)
    collision = bool(st.get("post_reset_ip_collision"))
    if st.get("ok") and not collision:
        add("egress", "住宅出口实时核验", "ok",
            f"{mask(st.get('ip',''))} {st.get('loc','')}/{st.get('colo','')} · {st.get('node','')}")
    elif st.get("ok") and collision:
        add("egress", "住宅出口实时核验", "warn",
            f"清理后撞旧 IP（post_reset_ip_collision）：{mask(st.get('ip',''))} {st.get('loc','')}/{st.get('colo','')} · 请更换住宅节点")
    else:
        detail = "；".join(st.get("reasons") or ["未通过"])
        if collision:
            detail += "；且命中清理后撞旧 IP 告警（post_reset_ip_collision）"
        add("egress", "住宅出口实时核验", "fail", detail)

    # 5 Stripe 收银台链路
    try:
        if not all(_bridge_running(cfg)[:2]) or forced_lock():
            raise ValueError("专属通道未就绪")
        r = subprocess.run(
            ["/usr/bin/curl", "-q", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "",
             "--max-time", "10", "-x", _proxy_env_urls(cfg)[2],
             "https://js.stripe.com/v3/"],
            capture_output=True, text=True, timeout=14)
        code = (r.stdout or "").strip()
        add("stripe", "Stripe 订阅收银台链路", "ok" if code == "200" else "warn",
            f"经通道 HTTP {code or '无响应'}")
    except Exception as e:
        add("stripe", "Stripe 订阅收银台链路", "warn", f"探测失败：{e}")

    # An unverified runtime rule is not a pass.
    try:
        rules = _rules_list(cfg)
        missing = []
        for host in TELEMETRY_DOMAINS:
            target, _ = _audit_https_route(host, rules)
            if not target or not target.upper().startswith("REJECT"):
                missing.append(host)
        if missing:
            add("telemetry", "遥测与指纹上报阻断", "warn", "未确认已阻断：" + "、".join(missing))
        else:
            add("telemetry", "遥测与指纹上报阻断", "ok", f"{len(TELEMETRY_DOMAINS)} 个域名命中 REJECT")
    except mihomo.ControllerError as exc:
        add("telemetry", "遥测与指纹上报阻断", "warn", str(exc))

    # 7 CLI / IDE 接管
    wrapper = os.path.join(GUARD_DIR, "claude_cli_sandbox.sh")
    links = [p for p in _CLI_WRAPPER_LOCATIONS if os.path.lexists(p)]
    taken = [p for p in links if os.path.realpath(p) == os.path.realpath(wrapper)]
    settings_ok = False
    try:
        sp = os.path.expanduser("~/.claude/settings.json")
        obj = _json_object(sp)
        env = obj.get("env") or {}
        settings_ok = env.get("HTTPS_PROXY") == _proxy_env_urls(cfg)[2]
    except Exception:
        pass
    guard_running = bool(_launchd_pid(GUARD_LABEL))

    if guard_running and taken and len(taken) == len(links) and settings_ok:
        add("cli_takeover", "CLI + IDE 沙盒接管", "ok",
            "claude 已指向包装器，settings.json 已锁定 127.0.0.1:%d" % listen_port(cfg))
    elif guard_running:
        # 守护在跑却没接管 = 真异常
        add("cli_takeover", "CLI + IDE 沙盒接管", "warn",
            "守护在运行，但 claude 未指向包装器（可能被其它工具改回）")
    elif taken or settings_ok:
        add("cli_takeover", "CLI + IDE 沙盒接管", "warn",
            "残留接管痕迹（守护已停），点「停止守护」可完全还原" if not guard_running
            else "接管不完整")
    else:
        add("cli_takeover", "CLI + IDE 沙盒接管", "off",
            "未接管（守护未启动；点「启动守护」才会接管 claude 命令）")

    items.append(local_access_check(cfg, state=st))
    items.append(desktop_client_check())
    return {"ts": int(time.time()), "items": items, "_live_ip": st.get("ip", "")}


def cmd_checks(cfg, as_json=False, cached=False):
    data = None
    live_ip = ""
    if cached and os.path.exists(CHECK_CACHE_PATH):
        try:
            obj = _json_object(CHECK_CACHE_PATH)
            expected = {"desktop_sandbox", "ide_sandbox", "updater_sandbox", "egress", "stripe", "telemetry", "cli_takeover"}
            if obj.get("version") in (4, 5):
                expected.add("local_access")
            if obj.get("version") == 5:
                expected.add("desktop_client")
            if (obj.get("version") in (3, 4, 5) and isinstance(obj.get("items"), list) and len(obj["items"]) == len(expected)
                    and {i["key"] for i in obj["items"]} == expected
                    and all(i.get("state") in ("ok", "na", "off", "fail", "warn") for i in obj["items"])):
                obj["items"] = [item for item in obj["items"] if item["key"] not in ("local_access", "desktop_client")]
                obj["items"].append(local_access_check(cfg))
                obj["items"].append(desktop_client_check())
                data = obj
        except Exception:
            data = None
    if data is None:
        try:
            data = collect_checks(cfg)
            live_ip = str(data.pop("_live_ip", "") or "")
            data["version"] = 5
            _ensure_private_dir(GUARD_DIR)
            write_json(CHECK_CACHE_PATH, data, mode=0o600)
        except Exception as e:
            data = {"ts": int(time.time()), "items": [{"key": "checks", "title": "安全核验",
                    "state": "fail", "detail": str(e)}]}
    try:
        st_ip = live_ip or (read_state() or {}).get("ip", "")
        eh = exit_history.get_summary(STATE_DIR, current_ip=st_ip)
    except OSError:
        eh = {"window_hours": 48, "unique_ips": 0, "drift_count": 0, "locs": [],
              "snapshot": {"active_snapshot": False, "post_reset_ip_collision": False},
              "post_reset_ip_collision": False}
    collision = bool(eh.get("post_reset_ip_collision"))
    data["exit_history"] = eh
    data["reset_snapshot"] = eh.get("snapshot")
    data["post_reset_ip_collision"] = collision
    if collision:
        for it in data.get("items") or ():
            if it.get("key") == "egress" and it.get("state") == "ok":
                it["state"] = "warn"
                it["detail"] = f"清理后撞旧 IP（post_reset_ip_collision）：{it.get('detail', '')} · 请更换住宅节点"
    passed = bool(data["items"]) and all(i["state"] in ("ok", "na", "off") for i in data["items"])
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if passed else 1
    icon = {"ok": "✓", "warn": "⚠", "fail": "✗", "na": "–", "off": "○"}
    print("全链路安全穿透核验")
    print("-" * 46)
    for it in data["items"]:
        print(f"{icon.get(it['state'], '?')} {it['title']}")
        print(f"    {it['detail']}")
    if collision:
        print("⚠ 清理后撞旧 IP 告警（post_reset_ip_collision）：请更换住宅节点后再使用 Claude")
    return 0 if passed else 1


GUARD_LABEL = "app.alma.claude-channel-guard"
GUARD_PLIST = os.path.join(HOME, "Library/LaunchAgents", GUARD_LABEL + ".plist")


def cmd_nodes(cfg, as_json=False):
    """策略组可选节点 + 当前 + 绑定。"""
    allp = {}
    try:
        d = api_get(cfg, "/proxies/" + quote(cfg["group"], safe=""))
        allnodes = d.get("all") or []
        now = d.get("now") or ""
        try:
            allp = api_get(cfg, "/proxies").get("proxies") or {}
        except Exception:
            allp = {}
    except Exception as e:
        allnodes, now = [], ""
        err = str(e)
    else:
        err = ""
    bound = cfg.get("bound_node", "")
    items = []
    for n in allnodes:
        p = allp.get(n) or {}
        hist = p.get("history") or []
        last_delay = 0
        if hist and isinstance(hist[-1], dict):
            try:
                last_delay = int(hist[-1].get("delay") or 0)
            except Exception:
                last_delay = 0
        is_res = is_proxy_node(p)
        items.append({
            "name": n,
            "is_residential": is_res,
            "is_now": n == now,
            "is_bound": n == bound,
            "alive": bool(p.get("alive", True)),
            "delay": last_delay,
        })
    out = {"group": cfg["group"], "now": now, "bound": bound,
           "all": allnodes, "items": items, "error": err}
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"组 {cfg['group']}  当前 {now or '<空>'}  绑定 {bound or '<未绑定>'}")
        for n in allnodes:
            print(("  * " if n == now else "    ") + n)
    return 0


def cmd_switch(cfg, node):
    """在 mihomo 中切换策略组当前节点，并刷新出口状态。"""
    try:
        api_put(cfg, "/proxies/" + quote(cfg["group"], safe=""), {"name": node})
    except Exception as e:
        print(f"切换节点失败：{e}", file=sys.stderr)
        return 1
    followed = try_follow_group_switch(cfg, node) if cfg.get("follow_group_switch", True) is True else None
    if followed is not None:
        saved, res = followed
        print(f"已切换并自动绑定 {saved['group']} → {node}（时区 {res.get('effective_tz', '')}）")
        return 0
    res = verify(cfg)
    save_state(_preserve_last_tz_hints(res, cfg=cfg))
    if res.get("ok") is True and res.get("node") == node:
        _sync_guard_after_config_change(cfg, guard_running=bool(_launchd_pid(GUARD_LABEL)), state=res)
        print(f"已切换 {cfg['group']} → {node}")
        return 0
    print(f"已切换 {cfg['group']} → {node}，但未通过核验且未自动绑定（通道保持锁定）", file=sys.stderr)
    return 1


def _bridge_checks_each_connection(cfg):
    listening, running, _, pid = _bridge_running(cfg)
    return listening and running and runtime_evidence.bridge_matches(sys.modules[__name__], pid)


def _bind_node(cfg, node, do_switch, claude_only):
    path = "/proxies/" + quote(cfg["group"], safe="")
    changed = {**cfg, "bound_node": node}
    if cfg.get("bound_node") != node:
        changed.pop("bound_ip", None)
    reply = {"ok": False}
    previous = ""
    switch_attempted = False
    try:
        if claude_only and not _bridge_checks_each_connection(cfg):
            reply["bridge_update_required"] = True
            raise ValueError("请先更新并重启专属通道，再仅换绑 Claude。")
        if do_switch:
            selector = api_get(cfg, path)
            previous = selector.get("now")
            if selector.get("type") != "Selector" or not previous or node not in (selector.get("all") or ()):
                raise ValueError("请选择此策略组中仍可使用的节点。")
            if previous != node:
                switch_attempted = True
                api_put(cfg, path, {"name": node})
        res = verify(changed, all_hosts=True)
        checks = {item["host"]: item for item in res["checks"]}
        stripe = checks.get(STRIPE_HOST, {})
        stripe_only_failed = (not stripe.get("ok") and STRIPE_HOST in checks and
                              all(checks.get(host, {}).get("ok") is True for host in PROBE_HOSTS[:2]))
        if stripe_only_failed:
            reply["stripe_warning"] = stripe["detail"]
            reply["can_bind_claude_only"] = True
            if not claude_only:
                reply["bridge_update_required"] = not _bridge_checks_each_connection(cfg)
        if not res["ok"] and not (claude_only and stripe_only_failed):
            raise ValueError("；".join(res["reasons"]) or "节点核验未通过。")
        with _open_private_append(os.path.join(STATE_DIR, ".settings.lock")) as settings_lock:
            fcntl.flock(settings_lock, fcntl.LOCK_EX)
            if load_cfg() != cfg or group_now(cfg) != node:
                raise ValueError("核验期间配置或当前节点已变更，请刷新后重试。")
            if claude_only and not _bridge_checks_each_connection(cfg):
                reply["bridge_update_required"] = True
                raise ValueError("核验期间运行的通道已变更，请更新通道后重试。")
            merged = {**DEFAULTS, **_read_config_file(), "bound_node": node}
            if cfg.get("bound_node") != node:
                merged.pop("bound_ip", None)
            changed = save_cfg(merged)
    except (ValueError, OSError, mihomo.ControllerError) as exc:
        reply["error"] = str(exc)
        if switch_attempted:
            try:
                current = group_now(cfg)
                if current == node:
                    api_put(cfg, path, {"name": previous})
                    current = group_now(cfg)
                reply["rollback"] = "restored" if current == previous else "changed_elsewhere"
            except (ValueError, OSError, mihomo.ControllerError):
                reply["rollback"] = "unconfirmed"
        return reply

    if res["ok"]:
        try:
            save_state(res)
        except OSError as exc:
            log(f"保存换绑核验快照失败：{exc}")
    try:
        _sync_guard_after_config_change(changed, guard_running=bool(_launchd_pid(GUARD_LABEL)),
                                        state=res if res.get("ok") else None)
    except Exception as exc:
        log(f"换绑后同步守护配置失败：{exc}")
    reply["ok"] = True
    reply.pop("can_bind_claude_only", None)
    return reply


def cmd_bind(cfg, node, do_switch=False, *, claude_only=False, as_json=False):
    """Commit a verified node, restoring the previous selector on failure."""
    try:
        with _open_private_append(os.path.join(STATE_DIR, ".bind.lock")) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if load_cfg() != cfg:
                raise ValueError("绑定配置已变更，请刷新后重试。")
            if do_switch:
                with _guard_transition("bind"):
                    reply = _bind_node(cfg, node, do_switch, claude_only)
            else:
                reply = _bind_node(cfg, node, do_switch, claude_only)
    except (ValueError, OSError, mihomo.ControllerError) as exc:
        reply = {"ok": False, "error": str(exc)}
    if as_json:
        print(json.dumps(reply, ensure_ascii=False))
    elif reply["ok"]:
        print(f"已{'切换并' if do_switch else ''}绑定唯一放行节点：{node}")
        if reply.get("stripe_warning"):
            print("Stripe 未通过核验，仍受通道保护规则限制：" + reply["stripe_warning"])
    else:
        print("未保存绑定：" + reply["error"], file=sys.stderr)
        rollback = {"restored": "已恢复切换前的节点。", "unconfirmed": "无法确认已恢复，请检查策略组。",
                    "changed_elsewhere": "策略组已在外部切换，保留其当前选择。"}
        if reply.get("rollback") in rollback:
            print(rollback[reply["rollback"]], file=sys.stderr)
    return 0 if reply["ok"] else 1


def _guard_daemon_dir(explicit=None):
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [explicit] if explicit else [os.path.join(here, "daemon"), os.path.join(here, "..", "daemon"),
                                                os.path.join(GUARD_DIR, "daemon")]
    for candidate in candidates:
        if os.path.isfile(os.path.join(candidate, "claude_ip_guard.py")):
            return os.path.abspath(candidate)
    return ""


_CLI_WRAPPER_LOCATIONS = (
    "/opt/homebrew/bin/claude",
    os.path.expanduser("~/.local/bin/claude"),
    "/usr/local/bin/claude",
)

_IDE_SETTINGS_PATHS = (
    os.path.join(HOME, "Library/Application Support/Code/User/settings.json"),
    os.path.join(HOME, "Library/Application Support/Cursor/User/settings.json"),
    os.path.join(HOME, "Library/Application Support/Windsurf/User/settings.json"),
    os.path.join(HOME, "Library/Application Support/Trae/User/settings.json"),
)

def _json_object(path):
    if os.path.islink(path):
        raise ValueError(f"不修改符号链接配置：{path}")
    try:
        with open(path, encoding="utf-8-sig") as stream:
            raw = stream.read()
    except FileNotFoundError:
        return {}
    if not raw.strip():
        return {}
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError(f"无效的 JSON 对象：{path}")
    return obj


@contextmanager
def _guard_records(name):
    originals = os.path.join(GUARD_DIR, "originals")
    _ensure_private_dir(originals)
    with _open_private_append(os.path.join(originals, ".recovery.lock")) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = os.path.join(originals, name)
        yield path, _json_object(path)


def _strip_jsonc(text):
    """Strip // and /* */ comments and trailing commas outside string literals."""
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("未闭合的块注释")
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
        else:
            out.append(ch)
            i += 1
    no_comments = "".join(out)
    # Remove trailing commas before } or ] outside strings.
    cleaned = []
    i, n = 0, len(no_comments)
    in_str = False
    while i < n:
        ch = no_comments[i]
        if in_str:
            cleaned.append(ch)
            if ch == "\\" and i + 1 < n:
                cleaned.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            cleaned.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and no_comments[j] in " \t\r\n":
                j += 1
            if j < n and no_comments[j] in "}]":
                i += 1
                continue
            cleaned.append(ch)
            i += 1
        else:
            cleaned.append(ch)
            i += 1
    return "".join(cleaned)


def _jsonc_object(path):
    if os.path.islink(path):
        raise ValueError(f"不修改符号链接配置：{path}")
    try:
        with open(path, encoding="utf-8-sig") as stream:
            raw = stream.read()
    except FileNotFoundError:
        return {}, ""
    if not raw.strip():
        return {}, raw
    try:
        obj = json.loads(raw)
    except ValueError:
        stripped = _strip_jsonc(raw)
        if not stripped.strip():
            return {}, raw
        obj = json.loads(stripped)
    if not isinstance(obj, dict):
        raise ValueError(f"无效的 JSON 对象：{path}")
    return obj, raw


def _skip_ws_comments(text, i):
    n = len(text)
    while i < n:
        if text[i] in " \t\r\n":
            i += 1
        elif text[i:i + 2] == "//":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("未闭合的块注释")
            i = end + 2
        else:
            break
    return i


def _scan_json_string(text, i):
    n = len(text)
    j = i + 1
    while j < n:
        if text[j] == "\\":
            j += 2
        elif text[j] == '"':
            return j + 1
        else:
            j += 1
    raise ValueError("未闭合的字符串")


def _scan_json_value(text, i):
    i = _skip_ws_comments(text, i)
    n = len(text)
    if i >= n:
        raise ValueError("缺少 JSON 值")
    ch = text[i]
    if ch == '"':
        return _scan_json_string(text, i)
    if ch in "{[":
        depth = 0
        j = i
        while j < n:
            c = text[j]
            if c == '"':
                j = _scan_json_string(text, j)
                continue
            if text[j:j + 2] in ("//", "/*"):
                j = _skip_ws_comments(text, j)
                continue
            if c in "{[":
                depth += 1
            elif c in "}]":
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        raise ValueError("未闭合的复合结构")
    j = i
    while j < n and text[j] not in ",}] \t\r\n/":
        j += 1
    return j


def _update_jsonc_top_level(raw, updates, deletions=()):
    """Edit top-level keys in a JSONC object while preserving comments and formatting."""
    if not raw.strip():
        text = "{}\n"
    elif not _strip_jsonc(raw).strip():
        text = raw.rstrip("\r\n") + "\n{}\n"
    else:
        text = raw

    def find_props(src):
        i = _skip_ws_comments(src, 0)
        if i >= len(src) or src[i] != "{":
            raise ValueError("不是 JSON 对象")
        open_brace = i
        i = _skip_ws_comments(src, i + 1)
        props = []
        while i < len(src) and src[i] != "}":
            if src[i] != '"':
                raise ValueError("JSON 键格式无效")
            k_start = i
            k_end = _scan_json_string(src, i)
            k_name = json.loads(src[k_start:k_end])
            colon = _skip_ws_comments(src, k_end)
            if colon >= len(src) or src[colon] != ":":
                raise ValueError("缺少冒号")
            v_start = _skip_ws_comments(src, colon + 1)
            v_end = _scan_json_value(src, v_start)
            after_v = _skip_ws_comments(src, v_end)
            comma = after_v if after_v < len(src) and src[after_v] == "," else None
            props.append((k_name, k_start, v_start, v_end, comma))
            if comma is not None:
                i = _skip_ws_comments(src, comma + 1)
            else:
                i = after_v
        if i >= len(src) or src[i] != "}":
            raise ValueError("缺少闭合花括号")
        return open_brace, i, props

    def remove_prop(src, props, idx):
        _, k_start, _, v_end, comma = props[idx]
        line_start = src.rfind("\n", 0, k_start) + 1
        start = line_start if src[line_start:k_start].strip() == "" else k_start
        if comma is not None:
            end = comma + 1
            while end < len(src) and src[end] in " \t":
                end += 1
            if end < len(src) and src[end] == "\n":
                end += 1
            return src[:start] + src[end:]
        if idx > 0 and props[idx - 1][4] is not None:
            prev_comma = props[idx - 1][4]
            end = v_end
            while end < len(src) and src[end] in " \t":
                end += 1
            if end < len(src) and src[end] == "\n":
                end += 1
            return src[:prev_comma] + src[prev_comma + 1:start] + src[end:]
        end = v_end
        while end < len(src) and src[end] in " \t":
            end += 1
        if end < len(src) and src[end] == "\n":
            end += 1
        return src[:start] + src[end:]

    for key in deletions:
        while True:
            _, _, props = find_props(text)
            idx = next((i for i, p in enumerate(props) if p[0] == key), None)
            if idx is None:
                break
            text = remove_prop(text, props, idx)

    for key, value in updates.items():
        rendered = json.dumps(value, ensure_ascii=False)
        while True:
            _, _, props = find_props(text)
            matches = [i for i, p in enumerate(props) if p[0] == key]
            if len(matches) <= 1:
                break
            text = remove_prop(text, props, matches[0])
        open_brace, close_brace, props = find_props(text)
        match = next((p for p in props if p[0] == key), None)
        if match is not None:
            _, _, v_start, v_end, _ = match
            text = text[:v_start] + rendered + text[v_end:]
        else:
            entry = f'  {json.dumps(key, ensure_ascii=False)}: {rendered}'
            if not props:
                text = text[:open_brace + 1] + "\n" + entry + "\n" + text[close_brace:]
            else:
                _, _, _, last_v_end, last_comma = props[-1]
                insert_at = (last_comma + 1) if last_comma is not None else last_v_end
                prefix = "" if last_comma is not None else ","
                text = text[:insert_at] + prefix + "\n" + entry + text[insert_at:]

    # Validate result parses cleanly as JSONC object before returning.
    parsed = json.loads(_strip_jsonc(text))
    if not isinstance(parsed, dict):
        raise ValueError("JSONC 更新结果无效")
    return text


def apply_guard_settings(path, updates, *, env=False, jsonc=False, require_guard_active=False):
    """Commit journal first (preserving original value), then write target settings."""
    with _guard_records("settings.json") as (journal, records):
        if require_guard_active and records.get("_guard_active") is False:
            return False
        if jsonc and not env:
            obj, raw = _jsonc_object(path)
            fields = obj
        else:
            obj = _json_object(path)
            raw = ""
            fields = obj.setdefault("env", {}) if env else obj
        if not isinstance(fields, dict):
            raise ValueError(f"env 必须是 JSON 对象：{path}")
        key_path = os.path.realpath(path)
        legacy_entry = records.get(path) if path != key_path else None
        existing_entry = records.get(key_path)
        if existing_entry is None and legacy_entry is not None:
            existing_entry = legacy_entry
        new = key_path not in records and legacy_entry is None
        prev_records = dict(records)
        saved = dict(existing_entry or {})
        to_apply = {}
        changed = False
        for key, value in updates.items():
            if fields.get(key) == value:
                continue
            if key not in saved or fields.get(key) != saved[key].get("applied"):
                saved[key] = {"original": fields[key]} if key in fields else {}
            saved[key]["applied"] = value
            fields[key] = value
            to_apply[key] = value
            changed = True
        updated_text = _update_jsonc_top_level(raw, to_apply) if (changed and jsonc and not env) else None
        if changed or new or (path != key_path and path in records):
            if path != key_path:
                records.pop(path, None)
            records[key_path] = saved
            write_json(journal, records)
        if changed:
            try:
                if jsonc and not env:
                    _write_private_text(path, updated_text, mode=0o600)
                else:
                    write_json(path, obj)
            except BaseException:
                try:
                    write_json(journal, prev_records)
                except OSError:
                    pass
                raise
        return changed


def _restore_guard_settings(path, *, env=False, legacy=None, jsonc=False):
    if not os.path.isfile(path):
        return 0
    with _guard_records("settings.json") as (journal, records):
        if jsonc and not env:
            obj, raw = _jsonc_object(path)
            fields = obj
        else:
            obj = _json_object(path)
            raw = ""
            fields = obj.get("env", {}) if env else obj
        if not isinstance(fields, dict):
            return 0
        key_path = os.path.realpath(path)
        saved = records.get(key_path)
        if not saved and path != key_path:
            saved = records.get(path)
        if not saved:
            saved = {k: {"applied": v} for k, v in (legacy or {}).items()}
        changed = 0
        restore_updates = {}
        restore_deletes = []
        for key, item in saved.items():
            if key in fields and fields[key] == item.get("applied"):
                if "original" in item:
                    fields[key] = item["original"]
                    restore_updates[key] = item["original"]
                else:
                    del fields[key]
                    restore_deletes.append(key)
                changed += 1
        if changed:
            if jsonc and not env:
                updated_text = _update_jsonc_top_level(raw, restore_updates, deletions=restore_deletes)
                _write_private_text(path, updated_text, mode=0o600)
            else:
                if env and not fields:
                    obj.pop("env", None)
                write_json(path, obj)
        if records.get(key_path) or (path != key_path and path in records) or changed:
            if path != key_path:
                records.pop(path, None)
            records[key_path] = {}
            write_json(journal, records)
        return changed


def _restore_settings_env(cfg):
    path = os.path.join(HOME, ".claude/settings.json")
    fields = _json_object(path).get("env", {})
    legacy = {}
    if isinstance(fields, dict):
        for candidate in (cfg, DEFAULTS):
            _, _, http_url, socks_url = _proxy_env_urls(candidate)
            if fields.get("HTTPS_PROXY") != http_url or fields.get("HTTP_PROXY") != http_url:
                continue
            for key, value in (("HTTP_PROXY", http_url), ("HTTPS_PROXY", http_url), ("ALL_PROXY", socks_url),
                               ("NO_PROXY", "localhost,127.0.0.1,::1")):
                legacy[key] = legacy[key.lower()] = value
            legacy.update(CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_TELEMETRY="1",
                          DISABLE_ERROR_REPORTING="1", DISABLE_AUTOUPDATER="1", DO_NOT_TRACK="1",
                          CLAUDE_CODE_ATTRIBUTION_HEADER="0", CLAUDE_CODE_DISABLE_TERMINAL_TITLE="1")
            lang = candidate.get("lang") or DEFAULTS["lang"]
            legacy.update(LANG=lang, LC_ALL=lang)
            cand_tzs = {validate_tz(candidate.get("tz")), effective_tz(candidate)}
            if fields.get("TZ") in cand_tzs:
                legacy["TZ"] = fields["TZ"]
            break
    return _restore_guard_settings(path, env=True, legacy=legacy)


def _restore_ide_wrappers():
    restored = []
    errors = []
    for path in _IDE_SETTINGS_PATHS:
        if not os.path.isfile(path):
            continue
        key = "claudeCode.claudeProcessWrapper"
        try:
            try:
                obj, _ = _jsonc_object(path)
                value = obj.get(key)
            except (ValueError, RecursionError) as exc:
                key_path = os.path.realpath(path)
                with _guard_records("settings.json") as (_, records):
                    if records.get(key_path) or records.get(path):
                        raise exc
                continue
            legacy = {key: value} if _is_wrapper_target(value) else {}
            if _restore_guard_settings(path, legacy=legacy, jsonc=True):
                restored.append(path)
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"{path}：{exc}")
    if errors:
        raise ValueError("；".join(errors))
    return restored


def take_over_cli(link, wrapper):
    """Record the executable or relative symlink before replacing its directory entry."""
    with _guard_records("links.json") as (journal, records):
        if _is_wrapper_target(link) or not os.path.isfile(link) or not os.access(link, os.X_OK):
            return False
        originals = os.path.dirname(journal)
        with tempfile.TemporaryDirectory(dir=os.path.dirname(link)) as stage:
            staged = os.path.join(stage, "claude")
            os.symlink(wrapper, staged)
            if os.path.islink(link):
                entry = {"symlink": os.readlink(link)}
                resolved = os.path.realpath(link)
            else:
                with tempfile.NamedTemporaryFile(prefix="cli-", dir=originals, delete=False) as out:
                    resolved = out.name
                try:
                    shutil.copy2(link, resolved)
                except BaseException:
                    os.unlink(resolved)
                    raise
                entry = {"file": os.path.basename(resolved)}
            records[link] = entry
            write_json(journal, records)
            _write_private_text(os.path.join(originals, "claude"), resolved)
            os.replace(staged, link)
        return True


def _restore_cli_wrappers():
    restored = []
    with _guard_records("links.json") as (journal, records):
        for link in _CLI_WRAPPER_LOCATIONS:
            if not os.path.islink(link) or not _is_wrapper_target(link):
                continue
            entry = records.get(link)
            if entry is None:
                # A user alias may resolve through another enrolled executable. Only
                # directly installed legacy wrapper links lack a recovery record.
                raw = os.readlink(link)
                target = os.path.normpath(os.path.join(os.path.dirname(link), raw))
                if os.path.basename(target) != "claude_cli_sandbox.sh" or not _is_wrapper_target(target):
                    continue
            original = entry.get("symlink") if isinstance(entry, dict) else entry
            with tempfile.TemporaryDirectory(dir=os.path.dirname(link)) as stage:
                staged = os.path.join(stage, "claude")
                if isinstance(entry, dict) and "file" in entry:
                    name = entry["file"]
                    if not isinstance(name, str) or os.path.basename(name) != name or not name.startswith("cli-"):
                        raise ValueError(f"无效的恢复记录：{link}")
                    shutil.copy2(os.path.join(os.path.dirname(journal), name), staged)
                else:
                    if not original or (not isinstance(entry, dict) and _is_wrapper_target(original) and original not in records):
                        original = _resolve_real_claude_bin()
                    if not original:
                        raise ValueError(f"缺少原始 Claude 路径，已保留包装器与恢复记录：{link}")
                    os.symlink(original, staged)
                os.replace(staged, link)
            restored.append(link)
            records.pop(link, None)
            write_json(journal, records)
            if isinstance(entry, dict) and "file" in entry:
                os.unlink(os.path.join(os.path.dirname(journal), entry["file"]))
    return restored


def cmd_guard(cfg, action, daemon_dir=None):
    """启动/停止 1:1 守护进程（LaunchAgent）。"""
    uid = os.getuid()

    if action == "status":
        state = "running" if _launchd_pid(GUARD_LABEL) else "stopped"
        st = fresh_state(cfg) or {}
        print(f"guard = {state}   unlocked = {st.get('ok')}   lock.flag = "
              f"{'有' if os.path.exists(LOCK_FLAG) else '无'}")
        return 0

    if action == "off":
        _bootout(GUARD_LABEL)
        if os.path.exists(GUARD_PLIST):
            os.remove(GUARD_PLIST)
        with _guard_records("settings.json") as (journal, records):
            records["_guard_active"] = False
            records["_guard_gen"] = int(records.get("_guard_gen") or 0) + 1
            write_json(journal, records)
        for path in (LOCK_FLAG, os.path.join(GUARD_DIR, "status.json"), CHECK_CACHE_PATH):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
        errors = []
        for restore in (lambda: _restore_settings_env(cfg), _restore_ide_wrappers, _restore_cli_wrappers):
            try:
                restore()
            except (OSError, ValueError, RecursionError) as exc:
                errors.append(str(exc))
        if errors:
            raise ValueError("守护已停止，部分恢复操作需要重试：" + "；".join(errors))
        print("守护进程已停止")
        return 0

    # on
    if not cfg.get("bound_node") or not all(_bridge_running(cfg)[:2]):
        print("请先通过接入向导绑定节点并启动专属通道", file=sys.stderr)
        return 1
    _ensure_installed_engine(force=True)
    src = _guard_daemon_dir(daemon_dir)
    if not src:
        print("找不到 daemon 源码目录", file=sys.stderr)
        return 2
    dest = os.path.join(GUARD_DIR, "daemon")
    _ensure_private_dir(GUARD_DIR)
    _install_runtime(src, dest, _DAEMON_FILES)
    level = project_permissions.profile_name(cfg)
    for source, name in ((os.path.join(PROFILE_DIR, f"claude_{level}.sb"), "claude_code_ide.sb"),
                         (os.path.join(dest, "profiles/claude_desktop.sb"), "claude_desktop.sb"),
                         (os.path.join(dest, "profiles/claude_updater.sb"), "claude_updater.sb"),
                         (os.path.join(dest, "claude_cli_sandbox.sh"), "claude_cli_sandbox.sh")):
        target = os.path.join(GUARD_DIR, name)
        if name.endswith(".sb"):
            _write_private_text(target, project_permissions.guard_profile_text(source))
        else:
            with open(source, "rb") as stream:
                _write_private_bytes(target, stream.read(), 0o700)
    guard_cfg = dict(cfg)
    if guard_cfg.get("bound_node") and "_service_ports" not in guard_cfg:
        try:
            guard_cfg["_service_ports"] = active_listeners(guard_cfg)
        except Exception:
            pass
    project_permissions.install_for_guard(cfg=guard_cfg)
    # LaunchAgent（使用 plistlib 序列化，避免 XML 拼接注入，并启用 -B 与探测到的 Python 3）
    plist_bytes = plistlib.dumps({
        "Label": GUARD_LABEL,
        "ProgramArguments": [_find_python3(), "-I", "-B", "-S", os.path.join(dest, "claude_ip_guard.py")],
        "RunAtLoad": True,
        "Umask": 0o077,
        "KeepAlive": True,
        "StandardOutPath": os.path.join(GUARD_DIR, "guard.out.log"),
        "StandardErrorPath": os.path.join(GUARD_DIR, "guard.err.log"),
        "ProcessType": "Background",
    })
    upgrading_legacy = os.path.isfile(GUARD_PLIST) and not os.path.isfile(os.path.join(GUARD_DIR, "originals/settings.json"))
    os.makedirs(os.path.dirname(GUARD_PLIST), exist_ok=True)
    _write_private_bytes(GUARD_PLIST, plist_bytes, mode=0o600)
    _bootout(GUARD_LABEL)
    if upgrading_legacy:
        _restore_settings_env(cfg)
        _restore_ide_wrappers()
    with _guard_records("settings.json") as (journal, records):
        records["_guard_active"] = True
        records["_guard_gen"] = int(records.get("_guard_gen") or 0) + 1
        write_json(journal, records)
    _write_private_text(LOCK_FLAG, "守护正在启动，等待出口核验")
    r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", GUARD_PLIST],
                       capture_output=True, text=True)
    if r.returncode != 0:
        with _guard_records("settings.json") as (journal, records):
            records["_guard_active"] = False
            records["_guard_gen"] = int(records.get("_guard_gen") or 0) + 1
            write_json(journal, records)
        for cleanup_path in (LOCK_FLAG, GUARD_PLIST):
            try:
                os.remove(cleanup_path)
            except FileNotFoundError:
                pass
        print(f"守护启动失败：{r.stderr.strip()}", file=sys.stderr)
        return 1
    for _ in range(20):
        if _launchd_pid(GUARD_LABEL):
            return cmd_guard(cfg, "status")
        time.sleep(.1)
    print("守护尚未运行，请检查守护日志", file=sys.stderr)
    return 1



# ── Claude 域名路由审计 ────────────────────────────────────────────────────
# 期望值: core/cdn/verify → Claude 组；telemetry → REJECT
CLAUDE_DOMAINS = [
    # 核心与官方生态（2026.12 核实版）
    ("claude.ai", "Core"), ("claude.com", "Core"), ("api.anthropic.com", "Core"),
    ("anthropic.com", "Core"), ("console.anthropic.com", "Core"),
    ("mcp.anthropic.com", "Core"), ("cdn.anthropic.com", "Core"),
    ("workbench.anthropic.com", "Core"), ("claudeusercontent.com", "Core"),
    ("claudemcpclient.com", "Core"), ("claudemcpcontent.com", "Core"),
    ("anthropic.auth0.com", "Core"), ("clau.de", "Core"),
    ("claude.app", "Core"), ("claude.dev", "Core"), ("claude.site", "Core"),
    # CDN / 静态
    ("servd-anthropic-website.b-cdn.net", "CDN"), ("cdn.cloudflare.net", "CDN"),
    ("maps.googleapis.com", "CDN"), ("anthropic-com.ghost.io", "CDN"),
    # 人机验证 / KYC / 反欺诈 / 客服（必须走住宅出口，不能拦）
    ("withpersona.com", "Verify"), ("frompersona.com", "Verify"),
    ("yoti.com", "Verify"), ("siftscience.com", "Verify"),
    ("intercom.io", "Verify"), ("intercomcdn.com", "Verify"),
    ("intercomassets.com", "Verify"), ("intercom-messenger.com", "Verify"),
    # 监控 / 遥测（应被 REJECT）
    ("sentry.io", "Telemetry"), ("statsigapi.net", "Telemetry"),
    ("datadoghq.com", "Telemetry"), ("browser-intake-us5-datadoghq.com", "Telemetry"),
    ("http-intake.logs.us5.datadoghq.com", "Telemetry"),
    ("cdn.usefathom.com", "Telemetry"), ("www.googletagmanager.com", "Telemetry"),
]
AUDIT_PORT = 443
# 按域名长度降序匹配，避免 anthropic.com / datadoghq.com 吞噬子域名计数
CLAUDE_DOMAINS_SORTED = sorted(CLAUDE_DOMAINS, key=lambda item: len(item[0]), reverse=True)
# 通用 CDN / GTM 这类共享服务：只展示不判定，避免误报
INFO_ONLY = {"cdn.cloudflare.net", "www.googletagmanager.com"}
ROUTE_HITS = os.path.join(STATE_DIR, "route_hits.json")
ROUTE_WATCH_PID = os.path.join(STATE_DIR, "route_watch.pid")


def _load_route_hits():
    try:
        with open(ROUTE_HITS, "r", encoding="utf-8") as f:
            obj = json.load(f) or {}
            return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _normalize_history(raw_history, now_ts=None):
    now_bucket = (int(now_ts if now_ts is not None else time.time()) // 5) * 5
    start_bucket = now_bucket - 59 * 5
    buckets = {b: [0, 0] for b in range(start_bucket, now_bucket + 1, 5)}
    if isinstance(raw_history, list):
        for it in raw_history:
            if not isinstance(it, dict):
                continue
            try:
                ts = (int(it.get("ts") or 0) // 5) * 5
            except Exception:
                continue
            if ts in buckets:
                buckets[ts][0] += int(it.get("pass_hits") or 0)
                buckets[ts][1] += int(it.get("reject_hits") or 0)
    return [
        {"ts": b, "pass_hits": buckets[b][0], "reject_hits": buckets[b][1]}
        for b in range(start_bucket, now_bucket + 1, 5)
    ]


def _rules_list(cfg):
    """从 mihomo API 拉现行规则（按优先级排序）。"""
    d = api_get(cfg, "/rules")
    return d.get("rules") or []


def _audit_route(host, dst_port, rules):
    """Find a provable target for host:dst_port, preserving higher-priority possible matches."""
    host = host.lower().rstrip(".")
    possible = {}
    for rule in rules:
        if (rule.get("extra") or {}).get("disabled"):
            continue
        kind = (rule.get("type") or "").lower()
        payload = rule.get("payload") or ""
        value = payload.lower()
        target = rule.get("proxy")
        label = f"{rule.get('type')}({payload})" if payload else str(rule.get("type"))
        if kind == "domain":
            matches = host == value
        elif kind == "domainsuffix":
            matches = host == value or host.endswith("." + value)
        elif kind == "domainkeyword":
            matches = bool(value) and value in host
        elif kind == "dstport" and value.isascii() and value.isdecimal():
            matches = int(value) == int(dst_port)
        elif kind == "match":
            matches = True
        else:
            possible.setdefault(target, label)
            continue
        if not matches:
            continue
        if not target or any(candidate != target for candidate in possible):
            conflicts = [earlier for candidate, earlier in possible.items() if candidate != target]
            detail = f"先于 {label}：{'、'.join(conflicts)}" if conflicts else f"{label} 缺少目标"
            return None, detail
        if possible:
            return target, f"{label}（前置候选同目标）"
        return target, label
    if possible:
        return None, f"依赖运行时匹配：{'、'.join(possible.values())}"
    return None, "无可确认的匹配规则"


def _audit_https_route(host, rules):
    """Find a provable target for HTTPS, preserving higher-priority possible matches."""
    return _audit_route(host, AUDIT_PORT, rules)


def audit_routes(cfg, with_hits=True):
    rules = _rules_list(cfg)
    hits = {}
    if with_hits:
        try:
            hits = json.load(open(ROUTE_HITS, encoding="utf-8")).get("counts", {})
        except Exception:
            hits = {}
    items = []
    for host, cls in CLAUDE_DOMAINS:
        target, rule_txt = _audit_https_route(host, rules)
        exp = "REJECT" if cls == "Telemetry" else cfg["group"]
        if host in INFO_ONLY:
            status, exp = "info", "Info"
        elif target is None:
            status = "pending"
        else:
            compliant = target.upper().startswith("REJECT") if cls == "Telemetry" else target == exp
            status = "pass" if compliant else "fail"
        items.append({
            "domain": host, "class": cls, "expect": exp,
            "rule": rule_txt, "target": target, "status": status,
            "hits": hits.get(host, 0),
        })
    return items


def routes_watch_running():
    return _owned_process(ROUTE_WATCH_PID, "routes --watch")


def cmd_routes(cfg, as_json=False, watch=False, stop=False, start=False, reset=False):
    if stop:
        pid = routes_watch_running()
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
                for _ in range(20):
                    if not pid_alive(pid):
                        break
                    time.sleep(0.05)
                if os.path.exists(ROUTE_WATCH_PID):
                    os.remove(ROUTE_WATCH_PID)
            except OSError:
                pass
            print(f"已停止规则计数（pid {pid}）")
        else:
            if os.path.exists(ROUTE_WATCH_PID):
                try:
                    os.remove(ROUTE_WATCH_PID)
                except OSError:
                    pass
            print("规则计数未在运行")
        return 0
    if start:
        wpid = routes_watch_running()
        if wpid:
            print(f"规则计数已在运行（pid {wpid}）")
            return 0
        script = _ensure_installed_engine()
        _ensure_private_dir(STATE_DIR)
        with _open_private_append(LOG_PATH) as logf:
            subprocess.Popen(
                [_find_python3(), "-I", "-B", "-S", script, "routes", "--watch"],
                stdout=logf, stderr=logf, stdin=subprocess.DEVNULL, start_new_session=True,
            )
        for _ in range(20):
            time.sleep(0.05)
            wpid = routes_watch_running()
            if wpid:
                print(f"规则计数已启动（pid {wpid}）")
                return 0
        print("规则计数已触发启动")
        return 0
    if reset:
        _flush_counts({}, {}, _normalize_history([]))
        wpid = routes_watch_running()
        if wpid:
            try:
                os.kill(wpid, signal.SIGUSR1)
                time.sleep(0.15)
            except OSError:
                pass
        print("已清零规则命中统计")
        return 0
    if watch:
        return _watch_routes(cfg)

    items = audit_routes(cfg)
    bad = [item for item in items if item["status"] == "fail"]
    pending = sum(item["status"] == "pending" for item in items)
    wpid = routes_watch_running()
    raw_hits = _load_route_hits()
    rc = raw_hits.get("rules") or {}
    history = _normalize_history(raw_hits.get("history") or [])
    updated_at = int(raw_hits.get("updated_at") or 0)

    if as_json:
        pass_hits = 0
        reject_hits = 0
        for it in items:
            if it["class"] == "Telemetry" or str(it.get("target") or "").upper().startswith("REJECT"):
                reject_hits += int(it.get("hits") or 0)
            else:
                pass_hits += int(it.get("hits") or 0)
        total_hits = pass_hits + reject_hits

        rules_list = []
        for k, v in sorted(rc.items(), key=lambda x: -x[1]):
            kl = k.lower()
            is_rej = ("reject" in kl or "sentry" in kl or "statsig" in kl
                      or "datadog" in kl or "fathom" in kl or "segment" in kl)
            rules_list.append({"name": k, "hits": int(v), "is_reject": is_rej})

        label_map = {"Core": "核心域名", "CDN": "CDN / 静态", "Verify": "人机验证 / 客服", "Telemetry": "监控遥测"}
        categories = []
        for ck in ("Core", "CDN", "Verify", "Telemetry"):
            c_items = [i for i in items if i["class"] == ck]
            categories.append({
                "key": ck,
                "label": label_map[ck],
                "hits": sum(int(i.get("hits") or 0) for i in c_items),
                "domains": len(c_items),
            })

        payload = {
            "watching": bool(wpid > 0),
            "watch_pid": wpid,
            "updated_at": updated_at,
            "total": len(items),
            "bad": len(bad),
            "total_hits": total_hits,
            "pass_hits": pass_hits,
            "reject_hits": reject_hits,
            "items": items,
            "rules": rules_list,
            "categories": categories,
            "history": history,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if not bad else 1

    print(f"Claude 域名 HTTPS 路由审计（{len(items)} 个，期望 {cfg['group']} 组 / 遥测 REJECT）"
          f"  计数：{'运行中 pid ' + str(wpid) if wpid else '未开启（routes --start）'}")
    print("-" * 78)
    cur = None
    label = {"Core": "核心域名", "CDN": "CDN / 静态", "Verify": "人机验证 / 客服", "Telemetry": "监控遥测"}
    for i in items:
        if i["class"] != cur:
            cur = i["class"]
            print(f"\n[{label[cur]}]")
        mark = {"pass": "✓", "fail": "✗", "pending": "?", "info": "·"}[i["status"]]
        h = f"{i['hits']:>6} 次" if i["hits"] else "      —"
        target = i["target"] or ("仅观察" if i["status"] == "info" else "待核验")
        print(f" {mark} {i['domain']:<38} {target:<12} {h}  ← {i['rule']}")
    if rc:
        print("\n[规则命中分布]")
        for k, v in sorted(rc.items(), key=lambda x: -x[1])[:10]:
            print(f"   {v:>7} 次  {k}")
    print()
    if pending:
        print(f"{pending} 个域名待核验，请查看上方规则详情")
    if bad:
        print(f"⚠️ {len(bad)} 个域名路由不符合预期：")
        for i in bad:
            print(f"   · {i['domain']} → {i['target']}（期望 {i['expect']}），命中 {i['rule']}")
        return 1
    if not pending:
        print("已检查的域名均符合预期")
    return 0


def _match_tracked_domain(host):
    """按域名长度降序匹配，先严格域/子域匹配，无命中再做子串兜底。"""
    h = host.lower().rstrip(".")
    for dom, cls in CLAUDE_DOMAINS_SORTED:
        if h == dom or h.endswith("." + dom):
            return dom, cls
    for dom, cls in CLAUDE_DOMAINS_SORTED:
        if dom in h:
            return dom, cls
    return None, None


def _watch_routes(cfg):
    """轮询 mihomo /connections，按连接 id 去重统计每个 Claude 域名的命中次数和所用规则。

    用 /connections 而不是 /logs：日志里只有 IP、没有域名（GeoSite 命中时 payload 是
    "anthropic" 而非真实 host），拿不到按域名的计数。
    """
    seen = set()
    existing = _load_route_hits()
    counts = dict(existing.get("counts") or {})
    rule_counts = dict(existing.get("rules") or {})
    history_map = {}
    for it in (existing.get("history") or []):
        if isinstance(it, dict):
            try:
                ts = (int(it.get("ts") or 0) // 5) * 5
                cur = history_map.setdefault(ts, [0, 0])
                cur[0] += int(it.get("pass_hits") or 0)
                cur[1] += int(it.get("reject_hits") or 0)
            except Exception:
                pass

    wake_event = threading.Event()
    stop_requested = False
    reset_requested = False

    def _on_stop(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True
        wake_event.set()

    def _on_reset(_signum, _frame):
        nonlocal reset_requested
        reset_requested = True
        wake_event.set()

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    if hasattr(signal, "SIGUSR1"):
        signal.signal(signal.SIGUSR1, _on_reset)

    _ensure_private_dir(STATE_DIR)
    try:
        _write_private_text(ROUTE_WATCH_PID, str(os.getpid()), mode=0o600)
    except OSError:
        pass
    log(f"routes watch 已启动（pid {os.getpid()}，继承 {sum(counts.values())} 次历史计数）")
    try:
        while not stop_requested:
            if reset_requested:
                reset_requested = False
                counts.clear()
                rule_counts.clear()
                history_map.clear()
                _flush_counts(counts, rule_counts, _normalize_history([]))
                log("routes watch 已收到 SIGUSR1，统计已清零")

            try:
                d = api_get(load_cfg(), "/connections")
            except Exception as e:
                log(f"routes watch 读 /connections 失败：{e}")
                wake_event.wait(3.0)
                continue

            now_ts = int(time.time())
            bucket_ts = (now_ts // 5) * 5
            conns = d.get("connections") or []
            if len(seen) > 50000:
                active_ids = {c.get("id") for c in conns if c.get("id")}
                seen = active_ids

            for c in conns:
                cid = c.get("id")
                if not cid or cid in seen:
                    continue
                seen.add(cid)
                md = c.get("metadata") or {}
                host = (md.get("host") or "").lower()
                if not host:
                    continue
                dom, cls = _match_tracked_domain(host)
                if not dom:
                    continue
                counts[dom] = counts.get(dom, 0) + 1
                rk = f"{c.get('rule', '?')} → {c.get('rulePayload', '?')}"
                rule_counts[rk] = rule_counts.get(rk, 0) + 1
                rule_upper = str(c.get("rule") or "").upper()
                chains_upper = " ".join(str(x).upper() for x in (c.get("chains") or []))
                is_reject = (cls == "Telemetry") or ("REJECT" in rule_upper) or ("REJECT" in chains_upper)
                pair = history_map.setdefault(bucket_ts, [0, 0])
                pair[1 if is_reject else 0] += 1

            if reset_requested:
                reset_requested = False
                counts.clear()
                rule_counts.clear()
                history_map.clear()
                _flush_counts(counts, rule_counts, _normalize_history([]))
            else:
                min_bucket = bucket_ts - 59 * 5
                for old_k in [k for k in history_map if k < min_bucket]:
                    history_map.pop(old_k, None)
                hist_list = _normalize_history(
                    [{"ts": k, "pass_hits": v[0], "reject_hits": v[1]} for k, v in history_map.items()],
                    now_ts=now_ts,
                )
                _flush_counts(counts, rule_counts, hist_list)
            wake_event.wait(1.5)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        now_ts = int(time.time())
        hist_list = _normalize_history(
            [{"ts": k, "pass_hits": v[0], "reject_hits": v[1]} for k, v in history_map.items()],
            now_ts=now_ts,
        )
        _flush_counts(counts, rule_counts, hist_list)
        try:
            os.remove(ROUTE_WATCH_PID)
        except OSError:
            pass
    print(f"已停止，累计 {sum(counts.values())} 次命中")
    return 0


def _flush_counts(counts, rule_counts=None, history=None):
    try:
        payload = {
            "updated_at": int(time.time()),
            "counts": counts,
            "rules": rule_counts or {},
            "history": history if history is not None else _normalize_history([]),
        }
        write_json(ROUTE_HITS, payload, mode=0o600)
    except OSError:
        pass


def cmd_repair(cfg):
    """修复被旧版守护改坏的 claude 命令、IDE 包装器与 settings.json（不终止自身 GUI 应用）。"""
    uid = os.getuid()
    done = []
    # 1) 停旧版第三方守护（禁止 pkill 当前 GUI 应用，不使用 shell=True）
    for args in (["bootout", f"gui/{uid}/app.claudechannel.ip-guard"],
                 ["disable", f"gui/{uid}/app.claudechannel.ip-guard"]):
        subprocess.run(["launchctl"] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["/usr/bin/osascript", "-e", 'tell application id "app.claudechannel.suite" to quit'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["/usr/bin/pkill", "-u", str(uid), "-f", "claude-ip-guard/claude_ip_guard.py"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    done.append("已停止旧版守护进程")
    if _launchd_pid(GUARD_LABEL):
        done.append("⚠️ 当前防漏守护（app.alma.claude-channel-guard）仍在运行，如需彻底解除托管请先执行 channel.py guard off")

    # 2) 恢复所有位置的 claude 命令（支持 Homebrew / Intel / ~/.local/bin / native installer）
    try:
        restored_links = _restore_cli_wrappers()
        if restored_links:
            done.extend(f"已恢复：{item}" for item in restored_links)
        else:
            real_claude = _resolve_real_claude_bin()
            if real_claude:
                done.append(f"claude 命令正常（{real_claude}）")
            else:
                done.append("⚠️ 未发现被接管的包装器，请检查 claude 是否已安装")
    except (OSError, ValueError, RecursionError) as exc:
        done.append(f"⚠️ 恢复 CLI 包装器异常：{exc}")

    # 3) 清理 IDE claudeProcessWrapper 注入
    try:
        restored_ides = _restore_ide_wrappers()
        if restored_ides:
            done.append(f"已清理 {len(restored_ides)} 个 IDE 包装器配置")
    except (OSError, ValueError, RecursionError) as exc:
        done.append(f"⚠️ 清理 IDE 包装器异常：{exc}")

    # 4) 按 JSON 安全清理 settings.json 注入的代理与遥测项
    try:
        removed_env = _restore_settings_env(cfg)
        if removed_env:
            done.append(f"已清理 settings.json 中的 {removed_env} 个代理注入项")
        else:
            done.append("settings.json 没有残留注入")
    except (OSError, ValueError, RecursionError) as exc:
        done.append(f"⚠️ 清理 ~/.claude/settings.json 异常：{exc}")

    for d in done:
        print("·", d)
    print("\n验证：", end="")
    search_path = ":".join([
        "/opt/homebrew/bin",
        "/usr/local/bin",
        os.path.expanduser("~/.local/bin"),
        os.environ.get("PATH", ""),
    ])
    claude_bin = shutil.which("claude", path=search_path) or _resolve_real_claude_bin()
    if not claude_bin:
        print("未在常见路径找到 claude 命令，请检查安装位置")
        return 1
    try:
        v = subprocess.run([claude_bin, "--version"], capture_output=True, text=True, timeout=20)
        out = (v.stdout or v.stderr).strip().splitlines()
        print(out[0] if out else f"{claude_bin} (rc={v.returncode})")
        return 0 if v.returncode == 0 else 1
    except Exception as e:
        print(f"claude 仍然跑不起来（{e}）—— 手动检查 {claude_bin}")
    return 1


PLIST_LABEL = "app.alma.claude-channel"
PLIST_PATH = os.path.join(HOME, "Library/LaunchAgents", PLIST_LABEL + ".plist")


def cmd_autostart(cfg, on):
    uid = os.getuid()
    if not on:
        _bootout(PLIST_LABEL)
        if os.path.exists(PLIST_PATH):
            os.remove(PLIST_PATH)
            print("已取消开机自启")
        else:
            print("本来就没设自启")
        return cmd_down(cfg)

    os.makedirs(os.path.dirname(PLIST_PATH), exist_ok=True)
    script = _ensure_installed_engine(force=True)
    _ensure_private_dir(STATE_DIR)
    # Do NOT persist caller's CLAUDE_CHANNEL_* env vars into LaunchAgent plist.
    plist_bytes = plistlib.dumps({
        "Label": PLIST_LABEL,
        "ProgramArguments": [_find_python3(), "-I", "-B", "-S", script, "_serve"],
        "Umask": 0o077,
        "RunAtLoad": True,
        "KeepAlive": True,
        "ProcessType": "Background",
        "StandardOutPath": os.path.join(STATE_DIR, "launchd.out.log"),
        "StandardErrorPath": os.path.join(STATE_DIR, "launchd.err.log"),
    })
    _write_private_bytes(PLIST_PATH, plist_bytes, mode=0o600)
    # 先关掉手动起的那个，避免抢端口
    if cmd_down(cfg):
        return 1
    _bootout(PLIST_LABEL)
    for _ in range(20):
        if not port_open(cfg["listen_host"], listen_port(cfg)):
            break
        time.sleep(.1)
    else:
        print("专属通道端口已被其他进程占用")
        return 1
    r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", PLIST_PATH],
                       capture_output=True, text=True)
    if r.returncode:
        print(f"启动专属通道失败：{r.stderr.strip()}")
        return 1
    for _ in range(40):
        if all(_bridge_running(cfg)[:3]):
            print("专属通道已启动")
            return 0
        time.sleep(.1)
    print("专属通道未开始监听，请检查本机端口占用与通道日志")
    return 1


def cmd_conf(cfg):
    print(clash_override.render_shadowrocket_conf(), end="")


def cmd_override(cfg, fmt="yaml", group=None):
    target_group = cfg.get("group", "Claude") if group is None else group
    try:
        res = clash_override.generate(target_group, fmt=fmt)
    except ValueError as exc:
        if fmt == "json":
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"生成覆写失败：{exc}", file=sys.stderr)
        return 1
    if fmt == "json":
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res["content"], end="")
    return 0


def cmd_reset_snapshot(cfg, action="create", reason="cli", as_json=False):
    st = read_state() or {}
    current_ip = st.get("ip", "") if isinstance(st, dict) else ""
    if action == "create":
        extras = [ip for ip in (current_ip, cfg.get("bound_ip", "")) if ip]
        snap = exit_history.create_reset_snapshot(STATE_DIR, extra_ips=extras, reason=reason)
        payload = {"ok": True, "action": "create", "snapshot": snap}
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"已创建清理前出口 IP 快照：共记录 {snap.get('ip_count', 0)} 个历史 IP")
        return 0
    if action == "clear":
        res = exit_history.clear_reset_snapshot(STATE_DIR)
        payload = {"ok": True, "action": "clear", "cleared": bool(res.get("cleared"))}
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print("已清除清理前出口 IP 快照" if res.get("cleared") else "当前没有待清除的清理前快照")
        return 0
    summary = exit_history.get_summary(STATE_DIR, current_ip=current_ip)
    payload = {"ok": True, "action": "status", **summary}
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        snap = summary.get("snapshot") or {}
        print(f"48h 唯一 IP：{summary.get('unique_ips', 0)} · 漂移次数：{summary.get('drift_count', 0)}")
        if snap.get("active_snapshot"):
            print(f"清理前快照：已激活（{snap.get('snapshot_ip_count', 0)} 个 IP）")
        else:
            print("清理前快照：未激活")
        if summary.get("post_reset_ip_collision"):
            print("⚠️ 命中清理后撞旧 IP 告警（post_reset_ip_collision）")
    return 0


def cmd_probe(cfg, timeout=1.5, as_json=False):
    import negative_probe
    res = negative_probe.run_probes(timeout=timeout)
    if as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print("主动负向探测（绕过代理直连）")
    print("-" * 46)
    for item in res.get("items") or ():
        print(f"[{item['label']}] {item['title']} ({item['elapsed_ms']} ms)")
        print(f"    {item['detail']}")
    return 0


def cmd_report(cfg, as_json=False, project=None, profile="paranoid", cached_checks=False):
    import diag_report
    rep = diag_report.collect_report(
        sys.modules[__name__], cfg, project=project, profile=profile, cached_checks=cached_checks
    )
    if as_json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(rep["markdown"], end="")
    return 0


def cmd_check_update(cfg, current=None, force=False, as_json=False):
    import update_check
    res = update_check.check_update(STATE_DIR, current or APP_VERSION, force=force)
    if as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        print(f"检查更新失败：{res.get('error', '未知错误')}", file=sys.stderr)
        return 1
    if res.get("update_available"):
        print(f"发现新版本：{res.get('latest_version')}（当前 v{res.get('current_version')}）")
        print(f"Release 页面：{res.get('release_url')}")
    else:
        print(f"当前已是最新版本（v{res.get('current_version')}，最新 {res.get('latest_version')}）")
    return 0


def discover_setup(cfg, secret):
    def get(path):
        return mihomo.request(cfg, "GET", path, timeout=2, secret=secret)

    channel_port = listen_port(cfg)
    if cfg.get("controller_transport") == "http":
        endpoint = cfg.get("controller_endpoint", "")
        if endpoint:
            try:
                cport = urlsplit(endpoint if "://" in endpoint else "http://" + endpoint).port
            except ValueError:
                cport = None
            if cport and (cport == channel_port or _sandbox_allows_port(cport)):
                raise ValueError(
                    f"HTTP 控制器端口 {cport} 与专属通道或沙盒默认放行的本地开发端口冲突，请在代理客户端更换控制器端口"
                )

    version = get("/version")
    if not version.get("meta") or not version.get("version"):
        raise ValueError("控制器未报告 Mihomo 核心版本")
    settings = get("/configs")
    port = settings.get("mixed-port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("请在代理客户端启用本机混合代理端口（Mixed Port）")
    if port == channel_port:
        raise ValueError("混合端口与专属通道端口冲突，请在代理客户端更换混合端口")
    if _sandbox_allows_port(port):
        raise ValueError(
            f"混合端口 {port} 已被当前沙盒规则放行，请收紧沙盒端口规则或为代理选择未放行的端口"
        )
    if settings.get("mode", "").lower() != "rule":
        raise ValueError("请在代理客户端切换到规则模式")
    proxies = get("/proxies").get("proxies", {})
    groups = []
    for name, group in sorted(proxies.items()):
        if name == "GLOBAL" or group.get("type") != "Selector":
            continue
        nodes = [{"name": node, "recommended": is_recommended_node(cfg, node)}
                 for node in group.get("all", ()) if is_proxy_node(proxies.get(node, {}))]
        if nodes:
            nodes.sort(key=lambda node: not node["recommended"])
            groups.append({"name": name, "now": group.get("now", ""), "nodes": nodes})
    if not groups:
        raise ValueError("未找到可手动选择实际节点的策略组，请在代理客户端创建专用策略组")
    return {"version": version["version"], "port": port, "endpoint": cfg["controller_endpoint"], "groups": groups}


def _legacy_guard_retired():
    pid = _launchd_pid(GUARD_LABEL)
    if not pid:
        # A registered old KeepAlive job can restart even between processes.
        return not os.path.exists(GUARD_PLIST) and subprocess.run(
            ["/bin/launchctl", "print", f"gui/{os.getuid()}/{GUARD_LABEL}"],
            capture_output=True, timeout=2).returncode == 113
    try:
        status = _json_object(os.path.join(GUARD_DIR, "status.json"))
        return status.get("pid") == pid and status.get("credential_store_version") == 2
    except (ValueError, OSError):
        return False


def _sync_guard_after_config_change(cfg, *, guard_running=False, state=None):
    """Synchronize guard wrapper config, network rules and managed settings.json under a cross-process lock."""
    synced = {"channel_config": False, "settings": False, "network_rules": False}
    _ensure_private_dir(GUARD_DIR)
    with _open_private_append(os.path.join(GUARD_DIR, ".guard-sync.lock")) as sync_lock:
        fcntl.flock(sync_lock, fcntl.LOCK_EX)
        latest_disk = {}
        try:
            latest_disk = _read_config_file()
        except (OSError, ValueError):
            pass
        merged_cfg = _normalize_cfg({**DEFAULTS, **(cfg or {}), **latest_disk})
        if isinstance(cfg, dict) and "_service_ports" in cfg:
            merged_cfg["_service_ports"] = cfg["_service_ports"]
        eff_state = state
        if isinstance(state, dict) and merged_cfg.get("bound_node") and state.get("node") and state.get("node") != merged_cfg.get("bound_node"):
            eff_state = None
        eff_tz = effective_tz(merged_cfg, state=eff_state)
        guard_cfg = dict(merged_cfg)
        if "_service_ports" not in guard_cfg:
            try:
                guard_cfg["_service_ports"] = active_listeners(merged_cfg)
            except Exception:
                pass
        ide_profile = os.path.join(GUARD_DIR, project_permissions.PROFILE_NAME)
        if os.path.isfile(ide_profile):
            try:
                level = project_permissions.profile_name(merged_cfg)
                src_sb = os.path.join(PROFILE_DIR, f"claude_{level}.sb")
                if os.path.isfile(src_sb) and project_permissions.installed_level(ide_profile) != level:
                    _write_private_text(ide_profile, project_permissions.guard_profile_text(src_sb))
                project_permissions.install_for_guard(cfg=guard_cfg)
                synced["network_rules"] = True
            except (OSError, ValueError):
                pass
        cfg_path = os.path.join(GUARD_DIR, "channel_config.json")
        if guard_running or os.path.isfile(cfg_path):
            try:
                existing = _json_object(cfg_path) if os.path.isfile(cfg_path) else {}
            except ValueError:
                existing = {}
            try:
                guard_py = existing.get("guard_python") or os.path.realpath(_find_python3())
            except OSError:
                guard_py = existing.get("guard_python") or sys.executable
            data = {
                "target_timezone": eff_tz,
                "listen_host": _validate_loopback_host(merged_cfg.get("listen_host", "127.0.0.1")),
                "listen_port": listen_port(merged_cfg),
                "sandbox_profile": project_permissions.profile_name(merged_cfg),
                "screenshots": existing.get("screenshots") or project_permissions.screenshot_dir() or os.path.join(HOME, "Desktop"),
                "guard_python": guard_py,
                "reserved_ports": ",".join(map(str, sorted(project_permissions._reserved_ports(guard_cfg)))),
            }
            try:
                _ensure_private_dir(GUARD_DIR)
                write_json(cfg_path, data, mode=0o600)
                synced["channel_config"] = True
            except OSError:
                pass
        settings_path = os.path.join(HOME, ".claude/settings.json")
        managed_settings = False
        try:
            with _guard_records("settings.json") as (_, records):
                if records.get("_guard_active") is False:
                    managed_settings = False
                elif guard_running:
                    managed_settings = True
                else:
                    key_path = os.path.realpath(settings_path)
                    managed_settings = bool(records.get(key_path) or records.get(settings_path))
        except (OSError, ValueError):
            managed_settings = guard_running
        if managed_settings:
            try:
                _, _, http_url, socks_url = _proxy_env_urls(merged_cfg)
                bypass = "localhost,127.0.0.1,::1"
                env = {"HTTP_PROXY": http_url, "HTTPS_PROXY": http_url, "ALL_PROXY": socks_url, "NO_PROXY": bypass}
                env.update({k.lower(): v for k, v in env.items()})
                lang = merged_cfg.get("lang") or DEFAULTS["lang"]
                env.update(CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                           DISABLE_TELEMETRY="1", DISABLE_ERROR_REPORTING="1", DISABLE_AUTOUPDATER="1",
                           DO_NOT_TRACK="1", CLAUDE_CODE_ATTRIBUTION_HEADER="0",
                           CLAUDE_CODE_DISABLE_TERMINAL_TITLE="1",
                           TZ=eff_tz, LANG=lang, LC_ALL=lang)
                apply_guard_settings(settings_path, env, env=True, require_guard_active=True)
                synced["settings"] = True
            except (OSError, ValueError):
                synced["failed"] = True
    return synced


def cmd_port(cfg, *, randomize=False, set_port=None, as_json=False):
    """Inspect or rotate the dedicated loopback bridge listen port."""
    old_port = listen_port(cfg)
    bind_host = _validate_loopback_host(cfg.get("listen_host", "127.0.0.1"))
    _, was_running, was_via_launchd, pid = _bridge_running(cfg)

    if not randomize and set_port is None:
        out = {
            "ok": True,
            "listen_host": bind_host,
            "listen_port": old_port,
            "listen": f"{bind_host}:{old_port}",
            "legacy_default_port": old_port == 10808,
            "channel_running": bool(was_running),
            "pid": pid if was_running else 0,
        }
        if as_json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            note = "（旧版默认端口，建议随机更换高位端口）" if old_port == 10808 else ""
            print(f"本机通道端口：{bind_host}:{old_port}{note}")
        return 0

    try:
        if randomize:
            new_port = pick_random_port(cfg, host=bind_host, exclude={old_port})
        else:
            if type(set_port) is not int or not 1024 <= set_port <= 65535:
                raise ValueError("监听端口必须在 1024–65535 之间")
            forbidden = _forbidden_listen_ports(cfg)
            if set_port in forbidden:
                raise ValueError(f"端口 {set_port} 属于受保留的代理或控制器端口，禁止使用")
            if _sandbox_allows_port(set_port):
                raise ValueError(f"端口 {set_port} 已被沙盒放行，禁止作为通道端口")
            if set_port != old_port and not _is_port_free(bind_host, set_port):
                raise ValueError(f"端口 {set_port} 已被本机其他进程占用")
            new_port = set_port

        guard_running = bool(_launchd_pid(GUARD_LABEL))
        restarted = False
        with _guard_transition("port"):
            _ensure_private_dir(STATE_DIR)
            with _open_private_append(os.path.join(STATE_DIR, ".settings.lock")) as settings_lock:
                fcntl.flock(settings_lock, fcntl.LOCK_EX)
                current = {**DEFAULTS, **_read_config_file()}
                current["listen_port"] = new_port
                saved = save_cfg(current, strict_tz=True)

            if was_running and new_port != old_port:
                with redirect_stdout(io.StringIO()) as output:
                    if was_via_launchd:
                        rc = cmd_autostart(saved, True)
                    else:
                        rc = cmd_down(cfg)
                        if rc == 0:
                            rc = cmd_up(saved, force=True)
                if rc != 0:
                    # Rollback config.json to previous port, restore bridge listener and guard files on old_port.
                    with _open_private_append(os.path.join(STATE_DIR, ".settings.lock")) as settings_lock:
                        fcntl.flock(settings_lock, fcntl.LOCK_EX)
                        rollback_cfg = {**DEFAULTS, **_read_config_file(), "listen_port": old_port}
                        rollback_saved = save_cfg(rollback_cfg, strict_tz=True)
                    with redirect_stdout(io.StringIO()) as rb_output:
                        if was_via_launchd:
                            rb_rc = cmd_autostart(rollback_saved, True)
                        else:
                            rb_rc = cmd_up(rollback_saved, force=True)
                    _sync_guard_after_config_change(rollback_saved, guard_running=guard_running)
                    detail = output.getvalue().strip()
                    rb_note = "" if rb_rc == 0 else "（原端口恢复失败：" + (rb_output.getvalue().strip() or f"rc={rb_rc}") + "）"
                    raise ValueError("重启新端口失败，已回滚至原端口" + rb_note + (f"：{detail}" if detail else ""))
                restarted = True

            synced = _sync_guard_after_config_change(saved, guard_running=guard_running)
        browser_restart = client_evidence.browser_restart_required(sys.modules[__name__], saved)
        out = {
            "ok": True,
            "previous_port": old_port,
            "listen_host": bind_host,
            "listen_port": new_port,
            "listen": f"{bind_host}:{new_port}",
            "restarted": restarted,
            "guard_synced": synced,
            "browser_restart_required": browser_restart,
        }
        if as_json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(f"已更换通道端口：{bind_host}:{old_port} → {bind_host}:{new_port}")
            if restarted:
                print("已平滑重启后台专属通道")
            if browser_restart:
                print("请重启专属浏览器以应用新端口")
        return 0
    except (OSError, ValueError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"更换端口失败：{exc}", file=sys.stderr)
        return 1


def cmd_setup(cfg, action):
    result = {"ok": False}
    try:
        if action == "current":
            result.update(ok=True, configured=bool(cfg.get("bound_node")),
                          transport=cfg["controller_transport"], endpoint=cfg["controller_endpoint"],
                          group=cfg["group"], node=cfg.get("bound_node", ""), port=cfg["upstream_port"])
        else:
            payload = json.load(sys.stdin)
            if not isinstance(payload, dict):
                raise ValueError("接入参数必须是对象")
            def field(name, fallback=""):
                value = payload.get(name, fallback)
                if not isinstance(value, str):
                    raise ValueError("接入参数格式无效")
                return value

            transport = field("transport", "party")
            endpoint = mihomo.normalize_endpoint(transport, field("endpoint"))
            if transport == "http":
                if "secret" in payload and payload["secret"] is not None:
                    # Preserve explicit "" so saving deletes a previously stored secret.
                    secret = field("secret")
                elif payload.get("clear_secret") is True:
                    secret = ""
                else:
                    secret = None
            else:
                secret = None
            candidate = {**cfg, "controller_transport": transport, "controller_endpoint": endpoint}
            if "tz" in payload and payload["tz"] is not None:
                tz_val = field("tz")
                if not is_valid_tz(tz_val):
                    raise ValueError("时区配置无效，请选择有效的 IANA 时区")
                candidate["tz"] = tz_val
            else:
                candidate["tz"] = validate_tz(candidate.get("tz"))
            result.update(discover_setup(candidate, secret))
            if action == "discover":
                result["ok"] = True
            else:
                group, node = field("group"), field("node")
                if not any(g["name"] == group and any(n["name"] == node for n in g["nodes"]) for g in result["groups"]):
                    raise ValueError("请选择现有策略组中的实际代理节点")
                candidate.update(group=group, bound_node=node, listen_host="127.0.0.1", upstream_host="127.0.0.1",
                                 upstream_port=result["port"])
                if any(candidate.get(key) != cfg.get(key) for key in
                       ("controller_transport", "controller_endpoint", "group", "bound_node")):
                    candidate.pop("bound_ip", None)
                checked = verify(candidate, all_hosts=True, secret=secret)
                result.update(checks=checked["checks"], egress_ip=mask(checked["ip"]))
                if not checked["ok"]:
                    raise ValueError("；".join(checked["reasons"]))
                if action == "save":
                    def _publish_setup():
                        _ensure_private_dir(STATE_DIR)
                        with _open_private_append(os.path.join(STATE_DIR, ".settings.lock")) as settings_lock:
                            fcntl.flock(settings_lock, fcntl.LOCK_EX)
                            is_fresh = not os.path.exists(CFG_PATH)
                            merged = {**DEFAULTS, **_read_config_file(), **candidate}
                            if is_fresh and "listen_port" not in payload:
                                merged["listen_port"] = pick_random_port(merged)
                            candidate["listen_port"] = merged["listen_port"]
                            save_cfg(merged, strict_tz=True)
                    if secret is None:
                        _publish_setup()
                    else:
                        mihomo.save_secret(endpoint, secret, publish=_publish_setup)
                    result["configured"] = True
                    with redirect_stdout(io.StringIO()) as output:
                        exit_code = cmd_autostart(candidate, True)
                    if exit_code:
                        raise ValueError("配置已保存，但启动通道失败：" + output.getvalue().strip())
                    if transport == "http" and _legacy_guard_retired():
                        mihomo.retire_legacy_secret(endpoint)
                result["ok"] = True
    except json.JSONDecodeError:
        result["error"] = "接入参数无法解析"
    except (ValueError, OSError, EOFError, mihomo.ControllerError) as exc:
        result["error"] = str(exc)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


def _strip_leading_dashdash(argv):
    items = list(argv or [])
    if items and items[0] == "--":
        return items[1:]
    return items


def main():
    ap = argparse.ArgumentParser(prog="channel.py", description="Claude 专属通道（mihomo 版）")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("setup").add_argument("action", choices=["current", "discover", "verify", "save"])
    tz_p = sub.add_parser("timezone", help="查看或设置通道时区与自动对齐模式")
    tz_p.add_argument("zone", nargs="?", default=None, help="IANA 时区（如 America/New_York）或 auto")
    tz_p.add_argument("--mode", choices=TZ_MODES, default=None)
    tz_p.add_argument("--json", action="store_true")
    port_p = sub.add_parser("port", help="查看或更换本机通道监听端口")
    port_grp = port_p.add_mutually_exclusive_group()
    port_grp.add_argument("--randomize", action="store_true", help="在 30000-59999 随机分配空闲高位端口")
    port_grp.add_argument("--set", dest="set_port", type=int, default=None, help="手动指定本机端口（1024-65535）")
    port_p.add_argument("--json", action="store_true")
    sub.add_parser("profile").add_argument("level", choices=project_permissions.PROFILES)
    sub.add_parser("bridge-policy").add_argument("policy", choices=("allow", "restricted"))
    sub.add_parser("follow-switch").add_argument("state", choices=("on", "off"))
    browser = sub.add_parser("browser-record")
    browser.add_argument("pid", type=int)
    browser.add_argument("timezone")
    browser.add_argument("port", type=int)
    grants = sub.add_parser("permissions", help="管理项目的 CLI / IDE 沙盒权限")
    grant_actions = grants.add_subparsers(dest="action", required=True)
    grant_actions.add_parser("list")
    grant_actions.add_parser("get").add_argument("--project", required=True)
    grant_set = grant_actions.add_parser("set")
    grant_set.add_argument("--project", required=True)
    grant_set.add_argument("--git-read", action="store_true")
    grant_set.add_argument("--ego", action="store_true")
    grant_set.add_argument("--keychain-write", action="store_true")
    grant_set.add_argument("--ports", default="")
    diagnostics = sub.add_parser("doctor", help="检查通道及项目沙盒权限")
    diagnostics.add_argument("--project", default=os.getcwd())
    diagnostics.add_argument("--json", action="store_true")
    evidence = sub.add_parser("evidence", help="查看客户端连接记录、运行组件和项目的实际沙盒规则")
    evidence.add_argument("--project", help="检查指定项目；默认使用已存在的 ~/ClaudeWorkspace")
    evidence.add_argument("--profile", choices=("paranoid", "strict", "daily", "off"), default=None)
    evidence.add_argument("--json", action="store_true")
    override_p = sub.add_parser("override", help="生成 Mihomo / Clash 防分裂覆写规则（YAML / JS / JSON）")
    override_p.add_argument("--format", choices=["yaml", "js", "json"], default="yaml")
    override_p.add_argument("--group", default=None, help="目标策略组名（默认读取当前配置策略组）")

    snap_p = sub.add_parser("reset-snapshot", help="管理数据清理前出口 IP 快照与 48h 历史")
    snap_p.add_argument("action", nargs="?", choices=["create", "status", "clear"], default="create")
    snap_p.add_argument("--reason", default="cli")
    snap_p.add_argument("--json", action="store_true")

    probe_p = sub.add_parser("probe", help="执行主动负向探测（直连 UDP/53 DNS、STUN、IPv6）")
    probe_p.add_argument("--timeout", type=float, default=1.5)
    probe_p.add_argument("--json", action="store_true")

    report_p = sub.add_parser("report", help="导出脱敏 Markdown / JSON 综合诊断报告")
    report_p.add_argument("--markdown", action="store_true")
    report_p.add_argument("--json", action="store_true")
    report_p.add_argument("--project", default=None)
    report_p.add_argument("--profile", choices=("paranoid", "strict", "daily", "off"), default=None)
    report_p.add_argument("--cached-checks", action="store_true")

    upd_p = sub.add_parser("check-update", help="只读检查 GitHub Release 最新版本（6h 缓存）")
    upd_p.add_argument("--current", default=None)
    upd_p.add_argument("--force", action="store_true")
    upd_p.add_argument("--json", action="store_true")

    for name in ("status", "verify", "up", "down", "repair", "conf", "run", "autostart",
                 "open-desktop", "sandbox", "sandbox-test", "checks", "nodes", "switch",
                 "bind", "guard", "routes", "_serve"):
        p = sub.add_parser(name)
        if name in ("status", "verify", "checks", "nodes", "routes"):
            p.add_argument("--json", action="store_true")
        if name == "checks":
            p.add_argument("--cached", action="store_true")
        if name == "routes":
            p.add_argument("--watch", action="store_true")
            p.add_argument("--start", action="store_true")
            p.add_argument("--stop", action="store_true")
            p.add_argument("--reset", action="store_true")
        if name == "switch":
            p.add_argument("node")
        if name == "bind":
            p.add_argument("node")
            p.add_argument("--switch", action="store_true")
            p.add_argument("--claude-only", action="store_true", help="允许仅在 Claude 网页和 API 通过时改绑，要求新版桥")
            p.add_argument("--json", action="store_true")
        if name == "guard":
            p.add_argument("action", choices=["on", "off", "status"])
            p.add_argument("--daemon", default=None, help="守护进程源码目录")
        if name == "up":
            p.add_argument("--force", action="store_true")
        if name == "run":
            p.add_argument("argv", nargs=argparse.REMAINDER)
        if name == "autostart":
            p.add_argument("state", choices=["on", "off"])
        if name == "sandbox":
            p.add_argument("--profile", choices=["daily", "strict", "paranoid"], default=None)
            p.add_argument("--no-verify", action="store_true")
            p.add_argument("argv", nargs=argparse.REMAINDER)
        if name == "sandbox-test":
            p.add_argument("profile", nargs="?", choices=["daily", "strict", "paranoid"], default=None)
    a = ap.parse_args()
    cfg = load_cfg()
    if hasattr(a, "profile") and a.profile is None:
        a.profile = project_permissions.profile_name(cfg)
    if a.cmd == "browser-record":
        try:
            client_evidence.record_browser(sys.modules[__name__], a.pid, a.timezone, a.port)
            return 0
        except (ValueError, OSError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
    if a.cmd == "port":
        return cmd_port(cfg, randomize=a.randomize, set_port=a.set_port, as_json=a.json)
    if a.cmd in ("timezone", "profile", "bridge-policy", "follow-switch"):
        if a.cmd == "timezone" and a.zone is None and a.mode is None:
            info = resolve_tz(cfg)
            if a.json:
                print(json.dumps({"ok": True, **info}, ensure_ascii=False, indent=2))
            else:
                mode_label = "自动跟随出口" if info["tz_mode"] == "auto" else "手动指定"
                print(f"当前生效时区：{info['tz']}（{mode_label}，保存时区 {info['saved_tz']}）")
                if info["ip_tz"]:
                    print(f"出口 IP 时区：{info['ip_tz']}" + (f"（{info['ip_org']}）" if info["ip_org"] else ""))
                if info["colo"]:
                    print(f"当前出口地区：{info['colo']} → {info['colo_tz'] or '未映射'}")
                if info["tz_mismatch"]:
                    print(f"⚠️ 时区错位提示：手动时区与出口推断时区（{info['inferred_tz']}）不一致")
            return 0
        try:
            _ensure_private_dir(STATE_DIR)
            with _open_private_append(os.path.join(STATE_DIR, ".settings.lock")) as settings_lock:
                fcntl.flock(settings_lock, fcntl.LOCK_EX)
                current = {**DEFAULTS, **_read_config_file()}
                if a.cmd == "profile":
                    current["sandbox_profile"] = a.level
                elif a.cmd == "bridge-policy":
                    current["bridge_allow_third_party"] = a.policy == "allow"
                elif a.cmd == "follow-switch":
                    current["follow_group_switch"] = a.state == "on"
                else:
                    zone = a.zone
                    mode = a.mode
                    if isinstance(zone, str) and zone.strip().lower() == "auto":
                        current["tz_mode"] = "auto"
                    else:
                        if zone is not None:
                            current["tz"] = zone
                            current["tz_mode"] = mode or "manual"
                        elif mode is not None:
                            current["tz_mode"] = mode
                saved = save_cfg(current, strict_tz=True)
            if a.cmd in ("timezone", "profile"):
                _sync_guard_after_config_change(saved, guard_running=bool(_launchd_pid(GUARD_LABEL)))
        except (OSError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        return 0
    if a.cmd in ("permissions", "doctor", "evidence"):
        try:
            if a.cmd == "permissions":
                report = project_permissions.command(a, cfg)
            else:
                import doctor
                if a.cmd == "evidence":
                    report = doctor.evidence_report(sys.modules[__name__], cfg, a.project, profile=a.profile)
                else:
                    report = doctor.report(sys.modules[__name__], cfg, project_permissions.project_path(a.project))
        except (OSError, ValueError) as exc:
            report = {"ok": False, "error": str(exc)}
        if a.cmd == "permissions" or a.json:
            print(json.dumps(report, ensure_ascii=False))
        elif report.get("error"):
            print(report["error"], file=sys.stderr)
        elif a.cmd == "evidence":
            for section, heading in (("clients", "客户端连接"), ("components", "组件版本"), ("policy", "CLI / IDE 目录权限")):
                print(heading)
                for item in report[section]:
                    print(f"  [{item['state']}] {item['title']} · {item['detail']}")
        else:
            print(f"项目诊断 · {report['project']} · {report['profile']}")
            for item in (*report["policy"], *report["items"]):
                print(f"[{item['state']}] {item['title']} · {item['detail']}")
        return 0 if report["ok"] else 1
    if a.cmd == "setup":
        return cmd_setup(cfg, a.action)


    if a.cmd == "_serve":
        try:
            asyncio.run(serve(cfg))
        except KeyboardInterrupt:
            pass
        return 0
    if a.cmd == "up":
        return cmd_up(cfg, a.force)
    if a.cmd == "down":
        return cmd_down(cfg)
    if a.cmd == "repair":
        return cmd_repair(cfg)
    if a.cmd == "autostart":
        return cmd_autostart(cfg, a.state == "on")
    if a.cmd == "open-desktop":
        return cmd_open_desktop(cfg)
    if a.cmd == "sandbox":
        argv = _strip_leading_dashdash(a.argv)
        if not argv:
            print("用法: channel.py sandbox [--profile daily|strict|paranoid] -- <命令>", file=sys.stderr)
            return 2
        return cmd_sandbox(cfg, a.profile, argv, a.no_verify)
    if a.cmd == "sandbox-test":
        return cmd_sandbox_test(a.profile)
    if a.cmd == "checks":
        return cmd_checks(cfg, as_json=getattr(a, "json", False), cached=getattr(a, "cached", False))
    if a.cmd == "nodes":
        return cmd_nodes(cfg, as_json=getattr(a, "json", False))
    if a.cmd == "switch":
        return cmd_switch(cfg, a.node)
    if a.cmd == "bind":
        return cmd_bind(cfg, a.node, do_switch=a.switch, claude_only=a.claude_only, as_json=a.json)
    if a.cmd == "guard":
        return cmd_guard(cfg, a.action, getattr(a, "daemon", None))
    if a.cmd == "routes":
        return cmd_routes(cfg, as_json=getattr(a, "json", False),
                          watch=getattr(a, "watch", False), stop=getattr(a, "stop", False),
                          start=getattr(a, "start", False), reset=getattr(a, "reset", False))
    if a.cmd == "conf":
        return cmd_conf(cfg)
    if a.cmd == "override":
        return cmd_override(cfg, fmt=a.format, group=a.group)
    if a.cmd == "reset-snapshot":
        return cmd_reset_snapshot(cfg, action=a.action, reason=a.reason, as_json=a.json)
    if a.cmd == "probe":
        return cmd_probe(cfg, timeout=a.timeout, as_json=a.json)
    if a.cmd == "report":
        return cmd_report(cfg, as_json=a.json, project=a.project, profile=a.profile, cached_checks=a.cached_checks)
    if a.cmd == "check-update":
        return cmd_check_update(cfg, current=a.current, force=a.force, as_json=a.json)
    if a.cmd == "run":
        argv = _strip_leading_dashdash(a.argv)
        if not argv:
            print("用法: channel.py run -- <命令>", file=sys.stderr)
            return 2
        return cmd_run(cfg, argv)
    if a.cmd == "verify":
        result = verify(cfg, all_hosts=True)
        raw_ip = result.pop("ip", "")
        result["egress_ip"] = mask(raw_ip)
        try:
            eh = exit_history.get_summary(STATE_DIR, current_ip=raw_ip)
            result["exit_history"] = eh
            result.setdefault("reset_snapshot", eh.get("snapshot"))
            result["post_reset_ip_collision"] = bool(
                result.get("post_reset_ip_collision") or eh.get("post_reset_ip_collision")
            )
        except OSError:
            result.setdefault("post_reset_ip_collision", False)
        if a.json:
            print(json.dumps(result, ensure_ascii=False))
        else:
            print("出口核验通过" if result["ok"] else "；".join(result["reasons"]))
            if result.get("post_reset_ip_collision"):
                print("⚠️ 清理后撞旧 IP 告警（post_reset_ip_collision）：请更换住宅节点后再使用 Claude")
        return 0 if result["ok"] else 1
    return cmd_status(cfg, as_json=getattr(a, "json", False))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"操作失败：{exc}", file=sys.stderr)
        sys.exit(1)
