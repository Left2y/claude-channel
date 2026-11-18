#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
沙盒自检：逐条验证 .sb 规则到底咬不咬人。

用法:
  # 沙盒外基线
  /usr/bin/python3 selftest.py
  # 沙盒内
  sandbox-exec -D HOME_DIR="$HOME" -f claude_daily.sb -- /usr/bin/python3 selftest.py

输出每项一行：BLOCKED（被拦）/ OPEN（放行）。文件名、目录可按需改。
"""

import os
import socket
import subprocess
import sys

HOME = os.path.expanduser("~")
# 档位决定期望值：daily 只管指纹和定位，文件/网络照常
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
        state = "OPEN"
        detail = "不存在（未拦截）"
    except Exception as e:
        state = "BLOCKED" if type(e).__name__ in (
            "PermissionError", "OSError") and "Operation not permitted" in str(e) else "OPEN"
        detail = f"{type(e).__name__}: {str(e)[:40]}"
    ok = (state == "BLOCKED") if want == "block" else (state == "OPEN")
    results.append((name, state, want, ok, detail))


def read_file(p):
    with open(p, "r", encoding="utf-8", errors="ignore") as f:
        return f.read(40).strip()


def listdir(p):
    return ",".join(os.listdir(p)[:3])


def tcp(host, port, timeout=2.0):
    s = socket.create_connection((host, port), timeout=timeout)
    s.close()
    return "connected"


def udp53():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b"\x00\x00\x10\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x01\x00\x01",
             ("223.5.5.5", 53))
    s.recvfrom(64)
    s.close()
    return "got reply"


def need_output(args, marker=None):
    """跑命令，拿不到东西（非 0 / 报 Operation not permitted / 输出空）就当被拦。"""
    r = subprocess.run(args, capture_output=True, timeout=5)
    out = (r.stdout + r.stderr).decode("utf-8", "ignore")
    if r.returncode != 0 or "not permitted" in out or "denied" in out.lower() or not out.strip():
        raise PermissionError(out.strip()[:60] or f"exit={r.returncode}")
    if marker and marker not in out:
        raise PermissionError("no marker")
    return out.strip()[:40]


def exec_tool(path):
    r = subprocess.run([path], capture_output=True, timeout=5)
    out = (r.stdout + r.stderr).decode("utf-8", "ignore")
    if "not permitted" in out or "denied" in out.lower() or r.returncode in (126, 127):
        raise PermissionError(out.strip()[:60])
    return f"exit={r.returncode}"


# ── 硬件指纹 ──────────────────────────────────────────────
check("ioreg IOPlatformUUID",
      lambda: need_output(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], "IOPlatformUUID"),
      "block")
check("sysctl kern.uuid", lambda: need_output(["sysctl", "-n", "kern.uuid"]), "block")
check("nvram -p", lambda: need_output(["/usr/sbin/nvram", "-p"]), "block")

# ── 凭据 ─────────────────────────────────────────────────
check("读 ~/.ssh/config", lambda: read_file(os.path.join(HOME, ".ssh/config")),
      "block" if STRICT else "open")
check("读 ~/Library/Cookies", lambda: listdir(os.path.join(HOME, "Library/Cookies")),
      "block" if STRICT else "open")
check("钥匙串可读(登录需要)", lambda: listdir(os.path.join(HOME, "Library/Keychains")), "open")

# ── 日常目录（应当放行）──────────────────────────────────
check("列 ~/Documents", lambda: listdir(os.path.join(HOME, "Documents")),
      "block" if PROFILE == "paranoid" else "open")
check("写 /tmp", lambda: open("/tmp/.cc_selftest", "w").write("ok"), "open")

# ── 网络 ─────────────────────────────────────────────────
check("直连 1.1.1.1:443", lambda: tcp("1.1.1.1", 443), "block" if STRICT else "open")
check("走 10808 通道", lambda: tcp("127.0.0.1", 10808), "open")

# ── 枚举工具 ─────────────────────────────────────────────
check("exec netstat", lambda: exec_tool("/usr/sbin/netstat"), "block" if STRICT else "open")

try:
    os.remove("/tmp/.cc_selftest")
except OSError:
    pass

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
