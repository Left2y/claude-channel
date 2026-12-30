#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
沙盒自检：逐条验证 .sb 规则到底咬不咬人。

用法:
  # 沙盒外基线
  /usr/bin/python3 selftest.py
  # 沙盒内
  sandbox-exec -D HOME_DIR="$HOME" -f claude_daily.sb -- /usr/bin/python3 selftest.py daily

输出每项一行：BLOCKED（被拦）/ OPEN（放行）。
"""

import ctypes
import errno
import os
import shutil
import socket
import subprocess
import sys
import tempfile

HOME = os.path.expanduser("~")
# 所有档位均保护凭据。
PROFILE = (sys.argv[1] if len(sys.argv) > 1 else "strict").strip()
STRICT = PROFILE in ("strict", "paranoid")
results = []


def check(name, fn, want):
    """want='block' 期望被拦，want='open' 期望放行"""
    try:
        detail = fn()
        state = "OPEN"
    except PermissionError:
        state = "BLOCKED"
        detail = "EPERM"
    except FileNotFoundError:
        state = "UNAVAILABLE"
        detail = "检查目标不存在"
    except (TimeoutError, socket.timeout) as e:
        state = "UNKNOWN"
        detail = f"timeout: {str(e)[:40]}"
    except OSError as e:
        if e.errno in (errno.EPERM, errno.EACCES) or "Operation not permitted" in str(e):
            state = "BLOCKED"
        else:
            state = "UNKNOWN"
        detail = f"{type(e).__name__}: {str(e)[:40]}"
    except Exception as e:
        state = "UNKNOWN"
        detail = f"{type(e).__name__}: {str(e)[:40]}"
    ok = (state == "BLOCKED") if want == "block" else (state == "OPEN")
    results.append((name, state, want, ok, detail))


def read_file(p):
    with open(p, "rb"):
        return "readable"


def listdir(p):
    with os.scandir(p) as entries:
        next(entries, None)
    return "readable"


def tcp(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "connected"
    except ConnectionRefusedError:
        # ECONNREFUSED proves Seatbelt allowed the outbound connect attempt
        return "refused (allowed by policy)"


def write_temp():
    tmpdir = tempfile.mkdtemp(prefix="cc_selftest_")
    try:
        fd, path = tempfile.mkstemp(prefix="probe_", dir=tmpdir)
        try:
            os.write(fd, b"ok")
        finally:
            os.close(fd)
        return "ok"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def need_output(args, marker=None):
    """仅根据明确的权限错误或被过滤的预期属性判断限制。"""
    r = subprocess.run(args, capture_output=True, timeout=5)
    out = (r.stdout + r.stderr).decode("utf-8", "ignore")
    if "not permitted" in out.lower() or "denied" in out.lower():
        raise PermissionError("access denied")
    if r.returncode or not out.strip():
        raise RuntimeError(f"exit={r.returncode}, no usable response")
    if marker and marker not in out:
        raise PermissionError("no marker")
    return "available"


def exec_tool(path):
    r = subprocess.run([path], capture_output=True, timeout=5)
    out = (r.stdout + r.stderr).decode("utf-8", "ignore")
    if "not permitted" in out.lower() or "denied" in out.lower():
        raise PermissionError("access denied")
    if r.returncode:
        raise RuntimeError(f"exit={r.returncode}")
    return f"exit={r.returncode}"


def sysctl_probe(name):
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    sz = ctypes.c_size_t(0)
    rc = libc.sysctlbyname(name.encode("ascii"), None, ctypes.byref(sz), None, 0)
    if rc != 0:
        err = ctypes.get_errno()
        if err in (errno.EPERM, errno.EACCES):
            raise PermissionError(os.strerror(err))
        raise OSError(err, os.strerror(err))
    return f"size={sz.value}"


def gethostuuid_probe():
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    buf = ctypes.create_string_buffer(16)
    ts = (ctypes.c_long * 2)(0, 0)
    ctypes.set_errno(0)
    rc = libc.gethostuuid(buf, ctypes.byref(ts))
    if rc != 0:
        err = ctypes.get_errno()
        if err in (errno.EPERM, errno.EACCES):
            raise PermissionError(os.strerror(err))
        raise OSError(err, os.strerror(err))
    return buf.raw.hex()


def hid_idle_time_probe():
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
    svc = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOHIDSystem"))
    if not svc:
        raise PermissionError("IOHIDSystem unavailable")
    key = cf.CFStringCreateWithCString(None, b"HIDIdleTime", 0x08000100)
    try:
        prop = iokit.IORegistryEntryCreateCFProperty(svc, key, None, 0)
        if not prop:
            raise PermissionError("HIDIdleTime denied")
        cf.CFRelease(prop)
        return "available"
    finally:
        if key:
            cf.CFRelease(key)
        iokit.IOObjectRelease(svc)


# ── 硬件指纹 ──────────────────────────────────────────────
check("ioreg IOPlatformUUID",
      lambda: need_output(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], "IOPlatformUUID"),
      "block")
check("sysctl kern.uuid", lambda: need_output(["/usr/sbin/sysctl", "-n", "kern.uuid"]), "block")
check("syscall gethostuuid", gethostuuid_probe, "block")
check("IOKit HIDIdleTime", hid_idle_time_probe, "block")
check("sysctl tcp.pcblist_n", lambda: sysctl_probe("net.inet.tcp.pcblist_n"), "block")
check("sysctl tcp.pcblist64", lambda: sysctl_probe("net.inet.tcp.pcblist64"), "block")
check("nvram -p", lambda: need_output(["/usr/sbin/nvram", "-p"]), "block")

# ── 凭据与通道保护 ─────────────────────────────────────────
check("读 ~/.ssh/config", lambda: read_file(os.path.join(HOME, ".ssh/config")),
      "block")
check("读 ~/Library/Cookies", lambda: listdir(os.path.join(HOME, "Library/Cookies")),
      "block")
check("读通道配置目录", lambda: listdir(os.path.join(HOME, ".config/alma/claude-channel")), "block")
check("钥匙串目录隔离", lambda: listdir(os.path.join(HOME, "Library/Keychains")),
      "block")
check("读 /etc/localtime", lambda: read_file("/etc/localtime"), "block")
check("读 /private/etc/localtime", lambda: read_file("/private/etc/localtime"), "block")
check("读 /usr/share/zoneinfo", lambda: read_file("/usr/share/zoneinfo/America/New_York"), "open")

# ── 日常目录 ──────────────────────────────────────────────
check("列 ~/Desktop", lambda: listdir(os.path.join(HOME, "Desktop")),
      "open")
check("列 ~/Documents", lambda: listdir(os.path.join(HOME, "Documents")), "open")
check("写临时目录", write_temp, "open")

# ── 网络 ─────────────────────────────────────────────────
check("非通道 TCP 端口", lambda: tcp("127.0.0.1", 1), "block")
proxy_port = int(sys.argv[2]) if len(sys.argv) > 2 else 10808
check(f"走 {proxy_port} 通道", lambda: tcp("127.0.0.1", proxy_port), "open")

# ── 枚举工具 ─────────────────────────────────────────────
check("exec netstat", lambda: exec_tool("/usr/sbin/netstat"), "block" if STRICT else "open")

print(f"档位: {PROFILE}")
print(f"{'检查项':<26} {'实测':<9} {'期望':<7}")
print("-" * 52)
bad = 0
for name, state, want, ok, detail in results:
    mark = "✓" if ok else "✗"
    if not ok:
        bad += 1
    print(f"{mark} {name:<24} {state:<9} {want:<7}")
print("-" * 52)
print("全部符合预期" if bad == 0 else f"{bad} 项不符合预期")
sys.exit(0 if bad == 0 else 1)
