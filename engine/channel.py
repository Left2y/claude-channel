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

import argparse
import asyncio
import glob
import http.client
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlsplit

HOME = os.path.expanduser("~")
CFG_DIR = os.path.join(HOME, ".config/alma/claude-channel")
STATE_DIR = os.environ.get("CLAUDE_CHANNEL_STATE") or os.path.join(HOME, ".local/share/claude-channel")
CFG_PATH = os.environ.get("CLAUDE_CHANNEL_CONFIG") or os.path.join(CFG_DIR, "config.json")
STATE_PATH = os.path.join(STATE_DIR, "state.json")
PID_PATH = os.path.join(STATE_DIR, "bridge.pid")
LOG_PATH = os.path.join(STATE_DIR, "bridge.log")
LOCK_FLAG = os.path.join(STATE_DIR, "lock.flag")

DEFAULTS = {
    # mihomo（Clash Party）外部控制器：unix socket，文件名带 pid，动态发现
    "sock_glob": "/tmp/mihomo-party-*.sock",
    "group": "Claude",
    # 专属通道监听
    "listen_host": "127.0.0.1",
    "listen_port": 10808,
    # 上游：mihomo 混合端口
    "upstream_host": "127.0.0.1",
    "upstream_port": 7890,
    # 节点判定：必须命中 allow，且不能命中 deny
    "node_allow": r"(美国家宽|America\s*\d*\s*[｜|]\s*(ATT|COX|RCN|Frontier|T-Mobile)|Residential|住宅IP)",
    "node_deny": r"(日本|JP\d|HK|香港|台湾|TW\d|SG\d|新加坡|Germany|DE\d|DIRECT|REJECT)",
    # 出口核验
    "trace_url": "https://claude.ai/cdn-cgi/trace",
    "require_loc": "US",
    "verify_interval": 30,
    # 注入环境（run 子命令）
    "tz": "America/New_York",
    "lang": "en_US.UTF-8",
}

# ---------------------------------------------------------------- 基础

def load_cfg():
    cfg = dict(DEFAULTS)
    try:
        with open(CFG_PATH, "r", encoding="utf-8") as f:
            cfg.update(json.load(f) or {})
    except Exception:
        pass
    return cfg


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
    os.makedirs(STATE_DIR, exist_ok=True)
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n"
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 2 * 1024 * 1024:
            open(LOG_PATH, "w").close()
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def save_state(st):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False)
    os.replace(tmp, STATE_PATH)


def read_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


# ---------------------------------------------------------------- mihomo

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path, timeout=4.0):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.sock_path)
        self.sock = s


def find_sock(cfg):
    env = os.environ.get("MIHOMO_SOCK")
    if env and os.path.exists(env):
        return env
    cands = [p for p in glob.glob(cfg["sock_glob"]) if os.path.exists(p)]
    cands.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return cands[0] if cands else ""


def api_get(cfg, path, timeout=4.0):
    sock = find_sock(cfg)
    if not sock:
        raise RuntimeError("找不到 mihomo 控制器 socket（Clash Party 没在跑？）")
    c = UnixHTTPConnection(sock, timeout=timeout)
    try:
        c.request("GET", path, headers={"Host": "localhost"})
        r = c.getresponse()
        body = r.read()
        if r.status != 200:
            raise RuntimeError(f"mihomo API {path} -> HTTP {r.status}")
        return json.loads(body.decode("utf-8"))
    finally:
        c.close()


def api_put(cfg, path, payload, timeout=4.0):
    sock = find_sock(cfg)
    if not sock:
        raise RuntimeError("找不到 mihomo 控制器 socket（Clash Party 没在跑？）")
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    c = UnixHTTPConnection(sock, timeout=timeout)
    try:
        c.request("PUT", path, body=data, headers={"Host": "localhost", "Content-Type": "application/json"})
        r = c.getresponse()
        body = r.read()
        if r.status not in (200, 204):
            msg = body.decode("utf-8", "ignore").strip()
            raise RuntimeError(f"mihomo API PUT {path} -> HTTP {r.status} {msg}")
        return json.loads(body.decode("utf-8")) if body else {}
    finally:
        c.close()


def group_now(cfg):
    d = api_get(cfg, "/proxies/" + quote(cfg["group"], safe=""))
    return d.get("now") or ""


# ---------------------------------------------------------------- 核验

def egress_trace(cfg):
    """通过 mihomo 混合端口请求 claude.ai/cdn-cgi/trace，拿真实出口。"""
    host = "claude.ai"
    c = http.client.HTTPSConnection(cfg["upstream_host"], cfg["upstream_port"], timeout=15)
    try:
        c.set_tunnel(host, 443)
        c.request("GET", "/cdn-cgi/trace", headers={"Host": host, "User-Agent": "curl/8.7.1"})
        r = c.getresponse()
        body = r.read().decode("utf-8", "ignore")
        if r.status != 200:
            raise RuntimeError(f"trace HTTP {r.status}")
        out = {}
        for ln in body.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                out[k] = v
        return out
    finally:
        c.close()


def verify(cfg):
    res = {"ok": False, "ts": int(time.time()), "group": cfg["group"],
           "node": "", "ip": "", "family": "", "loc": "", "colo": "", "reasons": []}
    # 1) 策略组当前节点
    try:
        node = group_now(cfg)
        res["node"] = node
        if not node:
            res["reasons"].append("策略组没有选中节点")
        else:
            if not re.search(cfg["node_allow"], node):
                res["reasons"].append(f"节点不是住宅专线：{node}")
            if re.search(cfg["node_deny"], node):
                res["reasons"].append(f"节点命中排除规则：{node}")
    except Exception as e:
        res["reasons"].append(f"读不到 mihomo：{e}")

    # 2) 真实出口
    try:
        tr = egress_trace(cfg)
        res["ip"] = tr.get("ip", "")
        res["family"] = ip_family(res["ip"])
        res["loc"] = tr.get("loc", "")
        res["colo"] = tr.get("colo", "")
        if cfg.get("require_loc") and res["loc"] != cfg["require_loc"]:
            res["reasons"].append(f"出口地区不是 {cfg['require_loc']}：{res['loc'] or '未知'}")
        if tr.get("warp") == "on":
            res["reasons"].append("出口走了 WARP")
    except Exception as e:
        res["reasons"].append(f"出口探测失败：{e}")

    res["ok"] = not res["reasons"]
    return res


def fresh_state(cfg, max_age=None):
    st = read_state()
    if not st:
        return None
    age = time.time() - st.get("ts", 0)
    if max_age is None:
        max_age = cfg["verify_interval"] * 3
    return st if age <= max_age else None


# ---------------------------------------------------------------- 通道（TCP 桥）

STATE = {"ok": False, "reason": "未核验", "tunnels": set()}


def forced_lock():
    """守护进程锁死时留下的 flag：优先级高于自身核验，逐连接检查。"""
    if os.path.exists(LOCK_FLAG):
        try:
            with open(LOCK_FLAG, "r", encoding="utf-8") as f:
                return f.read().strip() or "守护进程已锁死通道"
        except OSError:
            return "守护进程已锁死通道"
    return ""


async def upstream_dial(cfg, host, port):
    """连 mihomo 混合端口，用 SOCKS5 把目标交出去（域名交给 mihomo 解析）。"""
    r, w = await asyncio.open_connection(cfg["upstream_host"], cfg["upstream_port"])
    w.write(b"\x05\x01\x00")
    await w.drain()
    if await r.readexactly(2) != b"\x05\x00":
        w.close()
        raise OSError("upstream socks handshake failed")
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        req = b"\x05\x01\x00\x01" + socket.inet_aton(host)
    else:
        hb = host.encode("idna") if any(ord(ch) > 127 for ch in host) else host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
    w.write(req + struct.pack(">H", port))
    await w.drain()
    head = await r.readexactly(4)
    if head[1] != 0x00:
        w.close()
        raise OSError(f"upstream socks connect failed (rep={head[1]})")
    atyp = head[3]
    if atyp == 1:
        await r.readexactly(4)
    elif atyp == 3:
        n = (await r.readexactly(1))[0]
        await r.readexactly(n)
    elif atyp == 4:
        await r.readexactly(16)
    await r.readexactly(2)
    return r, w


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

    t1 = asyncio.ensure_future(one(a_r, b_w))
    t2 = asyncio.ensure_future(one(b_r, a_w))
    await asyncio.wait([t1, t2], return_when=asyncio.ALL_COMPLETED)
    for w in (a_w, b_w):
        try:
            w.close()
        except Exception:
            pass


async def handle_socks5(cfg, reader, writer):
    # 版本字节(0x05)已在协议探测时读掉，这里只剩 NMETHODS + METHODS
    nmethods = (await reader.readexactly(1))[0]
    await reader.readexactly(nmethods)
    if forced_lock() or not STATE["ok"]:
        writer.write(b"\x05\xff")
        await writer.drain()
        return
    writer.write(b"\x05\x00")
    await writer.drain()
    head = await reader.readexactly(4)
    if head[0] != 5 or head[1] != 1:
        writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)
        await writer.drain()
        return
    atyp = head[3]
    if atyp == 1:
        host = socket.inet_ntoa(await reader.readexactly(4))
    elif atyp == 3:
        n = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(n)).decode("utf-8", "ignore")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        return
    port = struct.unpack(">H", await reader.readexactly(2))[0]
    try:
        u_r, u_w = await upstream_dial(cfg, host, port)
    except Exception as e:
        log(f"socks5 dial {host}:{port} failed: {e}")
        writer.write(b"\x05\x05\x00\x01" + b"\x00" * 6)
        await writer.drain()
        return
    writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
    await writer.drain()
    await pipe(reader, writer, u_r, u_w)


async def handle_http(cfg, reader, writer, first_byte):
    buf = first_byte
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(4096)
        if not chunk:
            return
        buf += chunk
        if len(buf) > 65536:
            return
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split()
    if len(parts) < 2:
        return
    method, target = parts[0], parts[1]

    lock_reason = forced_lock()
    if lock_reason or not STATE["ok"]:
        why = lock_reason or STATE["reason"]
        body = f"Claude 专属通道：当前无住宅出口，已拒绝代理（{why}）\n"
        payload = body.encode("utf-8")
        writer.write(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n"
            + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        await writer.drain()
        return

    if method.upper() == "CONNECT":
        host, _, port_s = target.rpartition(":")
        host = host.strip("[]")
        port = int(port_s or 443)
        try:
            u_r, u_w = await upstream_dial(cfg, host, port)
        except Exception as e:
            log(f"connect {target} failed: {e}")
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        if rest:
            u_w.write(rest)
            await u_w.drain()
        await pipe(reader, writer, u_r, u_w)
        return

    # 普通 HTTP 代理请求：绝对 URI -> origin form
    sp = urlsplit(target)
    if not sp.hostname:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        return
    port = sp.port or (443 if sp.scheme == "https" else 80)
    path = sp.path or "/"
    if sp.query:
        path += "?" + sp.query
    newline = f"{method} {path} {parts[2] if len(parts) > 2 else 'HTTP/1.1'}"
    keep = []
    for ln in lines[1:]:
        if ln.lower().startswith(("proxy-connection:", "proxy-authorization:")):
            continue
        keep.append(ln)
    req = newline + "\r\n" + "\r\n".join(keep) + "\r\n\r\n"
    try:
        u_r, u_w = await upstream_dial(cfg, sp.hostname, port)
    except Exception as e:
        log(f"http {target} failed: {e}")
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        return
    u_w.write(req.encode("latin-1") + rest)
    await u_w.drain()
    await pipe(reader, writer, u_r, u_w)


async def handle_conn(cfg, reader, writer):
    try:
        first = await asyncio.wait_for(reader.read(1), timeout=15)
        if not first:
            return
        if first == b"\x05":
            await handle_socks5(cfg, reader, writer)
        else:
            await handle_http(cfg, reader, writer, first)
    except Exception as e:
        log(f"conn error: {e}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def verify_loop(cfg):
    while True:
        try:
            res = verify(cfg)
        except Exception as e:
            res = {"ok": False, "ts": int(time.time()), "reasons": [f"核验异常：{e}"],
                   "node": "", "ip": "", "loc": "", "colo": ""}
        was = STATE["ok"]
        STATE["ok"] = res["ok"]
        STATE["reason"] = "；".join(res["reasons"]) if res["reasons"] else "住宅出口正常"
        save_state(res)
        if res["ok"] != was:
            if res["ok"]:
                log(f"通道解锁：{res['node']} / {mask(res['ip'])} ({res['loc']})")
            else:
                log(f"通道锁死：{STATE['reason']}")
        await asyncio.sleep(cfg["verify_interval"])


async def serve(cfg):
    STATE["ok"] = False
    asyncio.ensure_future(verify_loop(cfg))
    server = await asyncio.start_server(
        lambda r, w: handle_conn(cfg, r, w), cfg["listen_host"], cfg["listen_port"]
    )
    log(f"bridge listening on {cfg['listen_host']}:{cfg['listen_port']} -> "
        f"{cfg['upstream_host']}:{cfg['upstream_port']} (group={cfg['group']})")
    async with server:
        await server.serve_forever()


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
    try:
        os.makedirs(INSTALLED_ENGINE_DIR, mode=0o755, exist_ok=True)
        dst_py = os.path.join(INSTALLED_ENGINE_DIR, "channel.py")
        shutil.copy2(cur, dst_py)
        os.chmod(dst_py, 0o755)
        src_prof = os.path.join(os.path.dirname(cur), "profiles")
        dst_prof = os.path.join(INSTALLED_ENGINE_DIR, "profiles")
        if os.path.isdir(src_prof) and os.path.abspath(src_prof) != os.path.abspath(dst_prof):
            if os.path.isdir(dst_prof):
                shutil.rmtree(dst_prof)
            shutil.copytree(src_prof, dst_prof)
        return dst_py
    except OSError as e:
        log(f"WARN: sync engine to {INSTALLED_ENGINE_DIR} failed: {e}")
        return cur


def cmd_status(cfg, as_json=False):
    up = port_open(cfg["listen_host"], cfg["listen_port"])
    pid = 0
    if os.path.exists(PID_PATH):
        try:
            pid = int(open(PID_PATH).read().strip() or 0)
        except Exception:
            pid = 0
    running = bool(pid and pid_alive(pid))
    via_launchd = False
    if not running and up:
        r = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/app.alma.claude-channel"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        via_launchd = r.returncode == 0
        if via_launchd:
            running = True
    st = fresh_state(cfg)
    try:
        cur_node = group_now(cfg)
    except Exception:
        cur_node = ""
    if not st or (cur_node and st.get("node") != cur_node):
        st = verify(cfg)
        save_state(st)

    lock_reason = forced_lock()
    locked = bool(lock_reason)
    reasons = list(st.get("reasons", []))
    if locked and lock_reason not in reasons:
        reasons.insert(0, lock_reason)
    effective_ok = bool(st.get("ok")) and not locked

    guard_running = False
    try:
        gr = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{GUARD_LABEL}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
        guard_running = gr.returncode == 0
    except Exception:
        pass
    watch_pid = routes_watch_running()

    out = {
        "channel": "up" if (up and running) else ("port-open" if up else "down"),
        "via": "launchd" if via_launchd else "standalone",
        "listen": f"{cfg['listen_host']}:{cfg['listen_port']}",
        "pid": pid if running else 0,
        "group": st.get("group", cfg["group"]),
        "node": st.get("node", "") or cur_node,
        "egress_ip": mask(st.get("ip", "")),
        "family": st.get("family", ""),
        "loc": st.get("loc", ""),
        "colo": st.get("colo", ""),
        "ok": effective_ok,
        "reasons": reasons,
        "age_sec": int(time.time() - st.get("ts", 0)) if st else None,
        "channel_running": bool(up and running),
        "bound_node": cfg.get("bound_node", ""),
        "tz": cfg.get("tz", "America/New_York"),
        "locked": locked,
        "lock_reason": lock_reason,
        "guard_running": guard_running,
        "watch_running": bool(watch_pid > 0),
        "watch_pid": watch_pid,
        "desktop_installed": os.path.exists("/Applications/Claude.app"),
    }
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out["ok"] else 1

    mark = "🟢" if out["ok"] else "🔴"
    if running:
        how = f"launchd 常驻" if via_launchd else f"pid {pid}"
    else:
        how = "端口被别的程序占着" if up else "未启动"
    print(f"通道监听 : {out['listen']}  [{how}]")
    print(f"策略组   : {cfg['group']}  →  {out['node'] or '<未读>'}")
    fam = f"（{out['family']}）" if out.get("family") else ""
    print(f"真实出口 : {out['egress_ip']}{fam}  {out['loc']}/{out['colo']}")
    print(f"{mark} 判定     : {'住宅专线，可以走' if out['ok'] else '不可用'}"
          + (f"  （{out['age_sec']}s 前核验）" if out['age_sec'] is not None else ""))
    for r in out["reasons"]:
        print(f"   - {r}")
    return 0 if out["ok"] else 1


def cmd_up(cfg, force=False):
    if port_open(cfg["listen_host"], cfg["listen_port"]):
        pid = 0
        if os.path.exists(PID_PATH):
            try:
                pid = int(open(PID_PATH).read().strip() or 0)
            except Exception:
                pid = 0
        if pid and pid_alive(pid):
            print(f"通道已在运行 (pid {pid})")
            return cmd_status(cfg)
        print(f"⛔ 端口 {cfg['listen_port']} 已被其它程序占用（不是本通道），先确认是什么")
        return 2

    res = verify(cfg)
    save_state(res)
    if not res["ok"] and not force:
        print("⛔ 核验没过，拒绝起通道：")
        for r in res["reasons"]:
            print(f"   - {r}")
        print("   （确认不是住宅节点就先别起；确实要起加 --force）")
        return 1

    os.makedirs(STATE_DIR, exist_ok=True)
    logf = open(LOG_PATH, "a")
    p = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "_serve"],
        stdout=logf, stderr=logf, stdin=subprocess.DEVNULL, start_new_session=True,
    )
    with open(PID_PATH, "w") as f:
        f.write(str(p.pid))
    for _ in range(40):
        if port_open(cfg["listen_host"], cfg["listen_port"]):
            print(f"🟢 通道已启动 pid {p.pid}，{cfg['listen_host']}:{cfg['listen_port']}")
            return cmd_status(cfg)
        time.sleep(0.1)
    print(f"⚠️ 进程起了 (pid {p.pid}) 但端口没通，看日志 {LOG_PATH}")
    return 1


def cmd_down(cfg):
    stopped = False
    pid = 0
    if os.path.exists(PID_PATH):
        try:
            pid = int(open(PID_PATH).read().strip() or 0)
        except Exception:
            pid = 0
    if pid and pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
            stopped = True
        except OSError:
            pass
    if os.path.exists(PID_PATH):
        try:
            os.remove(PID_PATH)
        except OSError:
            pass
    print("已关闭通道" if stopped else "通道本来就没在跑")
    return 0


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

    env = dict(os.environ)
    proxy = f"http://{cfg['listen_host']}:{cfg['listen_port']}"
    if port_open(cfg["listen_host"], cfg["listen_port"]):
        env["HTTP_PROXY"] = env["http_proxy"] = proxy
        env["HTTPS_PROXY"] = env["https_proxy"] = proxy
        env["ALL_PROXY"] = env["all_proxy"] = f"socks5h://{cfg['listen_host']}:{cfg['listen_port']}"
    else:
        up = f"http://{cfg['upstream_host']}:{cfg['upstream_port']}"
        env["HTTP_PROXY"] = env["http_proxy"] = up
        env["HTTPS_PROXY"] = env["https_proxy"] = up
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    env["TZ"] = cfg["tz"]
    env["LANG"] = cfg["lang"]
    env["LC_ALL"] = cfg["lang"]
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env["CLAUDE_CODE_ATTRIBUTION_HEADER"] = "0"
    print(f"🟢 通道 OK：{res['node']} / {mask(res['ip'])} {res['loc']} → {argv[0]}", file=sys.stderr)
    try:
        os.execvpe(argv[0], argv, env)
    except FileNotFoundError:
        print(f"找不到命令：{argv[0]}", file=sys.stderr)
        return 127


PROFILE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles")


def _ancestors(path, n=3):
    """取 path 的 n 级祖先（原版 PROJECT_P1..P3 / EXT_P1..E3 就是这么算的）。"""
    out, cur = [], os.path.abspath(path)
    stop = {"/", "/Users", HOME}
    while cur and cur not in stop:
        out.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    out.reverse()
    return out[:n] + [HOME] * (n - len(out[:n]))


def cmd_sandbox(cfg, profile, argv, skip_verify=False):
    """在 XNU 沙盒里跑命令：先核验通道，再 sandbox-exec。"""
    prof = os.path.join(PROFILE_DIR, f"claude_{profile}.sb")
    if not os.path.exists(prof):
        print(f"没有这个 profile：{prof}", file=sys.stderr)
        return 2

    res = {"ok": True, "node": "-", "ip": "", "loc": "-", "reasons": []}
    if not skip_verify:
        res = verify(cfg)
        save_state(res)
        if not res["ok"]:
            print("⛔ Claude 专属通道：当前不是住宅出口，已拦截启动", file=sys.stderr)
            for r in res["reasons"]:
                print(f"   - {r}", file=sys.stderr)
            return 1

    env = dict(os.environ)
    proxy = f"http://{cfg['listen_host']}:{cfg['listen_port']}"
    if port_open(cfg["listen_host"], cfg["listen_port"]):
        env["HTTP_PROXY"] = env["http_proxy"] = proxy
        env["HTTPS_PROXY"] = env["https_proxy"] = proxy
        env["ALL_PROXY"] = env["all_proxy"] = f"socks5h://{cfg['listen_host']}:{cfg['listen_port']}"
    else:
        up = f"http://{cfg['upstream_host']}:{cfg['upstream_port']}"
        env["HTTP_PROXY"] = env["http_proxy"] = up
        env["HTTPS_PROXY"] = env["https_proxy"] = up
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    env["TZ"] = cfg["tz"]
    env["LANG"] = cfg["lang"]
    env["LC_ALL"] = cfg["lang"]
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"

    proj = _safe_project_dir()
    p1, p2, p3 = _ancestors(proj)
    # 被执行的 claude 二进制所在目录（原版 EXT_BIN_DIR）
    import shutil
    bin_path = shutil.which(argv[0]) or argv[0]
    ext_bin = os.path.dirname(os.path.realpath(bin_path))
    e1, e2, e3 = _ancestors(ext_bin)
    cmd = [
        "/usr/bin/sandbox-exec",
        "-D", f"HOME_DIR={HOME}",
        "-D", f"PROJECT_DIR={proj}",
        "-D", f"PROJECT_P1={p1}",
        "-D", f"PROJECT_P2={p2}",
        "-D", f"PROJECT_P3={p3}",
        "-D", f"EXT_BIN_DIR={ext_bin}",
        "-D", f"EXT_P1={e1}",
        "-D", f"EXT_P2={e2}",
        "-D", f"EXT_P3={e3}",
        "-D", f"IDE_PORT={cfg['listen_port']}",
        "-f", prof,
        "--",
    ] + argv
    print(f"🛡 沙盒档位 {profile}｜通道 {res.get('node')} / {mask(res.get('ip'))} {res.get('loc')}",
          file=sys.stderr)
    try:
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
    p1, p2, p3 = _ancestors(proj)
    b1, b2, b3 = _ancestors("/usr/local/bin")
    cmd = ["/usr/bin/sandbox-exec",
           "-D", f"HOME_DIR={HOME}",
           "-D", f"PROJECT_DIR={proj}",
           "-D", f"PROJECT_P1={p1}", "-D", f"PROJECT_P2={p2}", "-D", f"PROJECT_P3={p3}",
           "-D", f"EXT_BIN_DIR=/usr/local/bin",
           "-D", f"EXT_P1={b1}", "-D", f"EXT_P2={b2}", "-D", f"EXT_P3={b3}",
           "-D", "IDE_PORT=10808",
           "-f", prof, "--", "/usr/bin/python3", test, profile]
    return subprocess.run(cmd).returncode



GUARD_DIR = os.path.expanduser("~/.local/share/claude-channel")
CHECK_CACHE_PATH = os.path.join(GUARD_DIR, "checks.json")
TELEMETRY_DOMAINS = ["sentry.io", "ingest.sentry.io", "statsig.com",
                     "statsigapi.net", "segment.io", "segment.com"]


def _safe_project_dir():
    """GUI 进程 cwd 可能是 "/"，沙盒里 (subpath "/") 会直接判非法 → 退到工作区。"""
    cwd = os.getcwd()
    if cwd in ("/", HOME, "/Users"):
        ws = os.path.join(HOME, "ClaudeWorkspace")
        os.makedirs(ws, exist_ok=True)
        return ws
    return cwd


def listen_port(cfg):
    try:
        return int(cfg.get("listen_port") or 10808)
    except Exception:
        return 10808


def _sb_selftest(profile, script, cfg=None):
    """跑原版验收脚本，通过返回 True。"""
    prof = os.path.join(PROFILE_DIR, f"claude_{profile}.sb")
    ref = os.path.join(PROFILE_DIR, "reference", script)
    if not (os.path.exists(prof) and os.path.exists(ref)):
        return None
    proj = _safe_project_dir()
    p1, p2, p3 = _ancestors(proj)
    b1, b2, b3 = _ancestors("/usr/local/bin")
    # 原版 profile 把 $HOME 全封，只放行 PROJECT_DIR —— 脚本必须先落到放行目录里
    staged = os.path.join(proj, "." + os.path.basename(ref))
    try:
        with open(ref, "rb") as src, open(staged, "wb") as dst:
            dst.write(src.read())
    except OSError as e:
        log(f"WARN: 沙盒自检脚本暂存失败 {e}")
        return None
    cmd = ["/usr/bin/sandbox-exec",
           "-D", f"HOME_DIR={HOME}", "-D", f"PROJECT_DIR={proj}",
           "-D", f"PROJECT_P1={p1}", "-D", f"PROJECT_P2={p2}", "-D", f"PROJECT_P3={p3}",
           "-D", "EXT_BIN_DIR=/usr/local/bin", "-D", f"EXT_P1={b1}", "-D", f"EXT_P2={b2}",
           "-D", f"EXT_P3={b3}", "-D", f"IDE_PORT={listen_port(cfg)}",
           "-f", prof, "--", "/usr/bin/python3", staged]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        if r.returncode != 0:
            log(f"selftest {script}: rc={r.returncode} {r.stderr.strip()[-200:]}")
        return r.returncode == 0
    except Exception as e:
        log(f"selftest {script} 异常: {e}")
        return False
    finally:
        try:
            os.remove(staged)
        except OSError:
            pass


def _mihomo_cfg_path(cfg):
    return cfg.get("mihomo_config") or os.path.expanduser(
        "~/Library/Application Support/mihomo-party/work/config.yaml")


def collect_checks(cfg):
    """原版七项「全链路安全穿透核验」的 mihomo 版。"""
    items = []

    def add(key, title, state, detail):
        items.append({"key": key, "title": title, "state": state, "detail": detail})

    # 1 桌面端零信任沙盒
    has_desktop_app = os.path.exists("/Applications/Claude.app")
    if not has_desktop_app:
        add("desktop_sandbox", "桌面端 XNU 零信任沙盒", "na", "未安装 Claude 桌面版")
    else:
        ok = _sb_selftest("paranoid", "zero_trust_ok.py", cfg)
        add("desktop_sandbox", "桌面端 XNU 零信任沙盒", "ok" if ok else "fail",
            "隐藏 $HOME / Applications / 硬件指纹" if ok else "自检未通过")

    # 2 IDE 沙盒
    ok = _sb_selftest("paranoid", "ide_sb_ok.py", cfg)
    add("ide_sandbox", "Claude Code / IDE 内核沙盒", "ok" if ok else "fail",
        "ioreg UUID / kern.uuid / 7890 全部隔离" if ok else "自检未通过")

    # 3 更新沙盒
    upd = os.path.join(GUARD_DIR, "claude_updater.sb")
    if not has_desktop_app:
        add("updater_sandbox", "离线更新沙盒（ShipIt）", "na", "未安装 Claude 桌面版")
    else:
        add("updater_sandbox", "离线更新沙盒（ShipIt）",
            "ok" if os.path.exists(upd) else "fail",
            "规则已铺开" if os.path.exists(upd) else "未找到 claude_updater.sb")

    # 4 住宅出口
    st = fresh_state(cfg) or verify(cfg)
    if st.get("ok"):
        add("egress", "住宅出口实时核验", "ok",
            f"{mask(st.get('ip',''))} {st.get('loc','')}/{st.get('colo','')} · {st.get('node','')}")
    else:
        add("egress", "住宅出口实时核验", "fail", "；".join(st.get("reasons") or ["未通过"]))

    # 5 Stripe 收银台链路
    try:
        r = subprocess.run(
            ["/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", "10", "-x", f"http://{cfg['listen_host']}:{cfg['listen_port']}",
             "https://js.stripe.com/v3/"],
            capture_output=True, text=True, timeout=14)
        code = (r.stdout or "").strip()
        add("stripe", "Stripe 订阅收银台链路", "ok" if code == "200" else "warn",
            f"经通道 HTTP {code or '无响应'}")
    except Exception as e:
        add("stripe", "Stripe 订阅收银台链路", "warn", f"探测失败：{e}")

    # 6 遥测阻断（按规则行解析：必须是 域名 → REJECT，走代理不算拦截）
    cfgp = _mihomo_cfg_path(cfg)
    try:
        txt = open(cfgp, encoding="utf-8", errors="ignore").read()
        rules = []
        for line in txt.splitlines():
            line = line.strip()
            if line.startswith("- ") and "REJECT" in line.upper():
                rules.append(line)
        covered = []
        for d in TELEMETRY_DOMAINS:
            if any(d in r and "REJECT" in r.upper() for r in rules):
                covered.append(d)
        missing = [d for d in TELEMETRY_DOMAINS if d not in covered]
        if not missing:
            add("telemetry", "遥测与指纹上报阻断", "ok",
                f"{len(covered)}/{len(TELEMETRY_DOMAINS)} 域名已 REJECT（路由第 0 层）")
        elif covered:
            add("telemetry", "遥测与指纹上报阻断", "warn", "未拦截：" + "、".join(missing))
        else:
            add("telemetry", "遥测与指纹上报阻断", "fail", "mihomo 里没有遥测 REJECT 规则")
    except Exception as e:
        add("telemetry", "遥测与指纹上报阻断", "warn", f"读不到 mihomo 配置：{e}")

    # 7 CLI / IDE 接管
    wrapper = os.path.join(GUARD_DIR, "claude_cli_sandbox.sh")
    links = [p for p in ("/opt/homebrew/bin/claude", os.path.expanduser("~/.local/bin/claude"))
             if os.path.lexists(p)]
    taken = [p for p in links if os.path.realpath(p) == os.path.realpath(wrapper)]
    settings_ok = False
    try:
        sp = os.path.expanduser("~/.claude/settings.json")
        obj = json.load(open(sp, encoding="utf-8"))
        env = obj.get("env") or {}
        settings_ok = str(cfg["listen_port"]) in str(env.get("HTTPS_PROXY", ""))
    except Exception:
        pass
    guard_running = False
    try:
        r = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/app.alma.claude-channel-guard"],
                           capture_output=True, text=True, timeout=5)
        guard_running = r.returncode == 0
    except Exception:
        pass

    if taken and settings_ok:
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

    return {"ts": int(time.time()), "items": items}


def cmd_checks(cfg, as_json=False, cached=False):
    data = None
    if cached and os.path.exists(CHECK_CACHE_PATH):
        try:
            obj = json.load(open(CHECK_CACHE_PATH, encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("items"):
                data = obj
        except Exception:
            data = None
    if data is None:
        try:
            data = collect_checks(cfg)
            os.makedirs(GUARD_DIR, exist_ok=True)
            with open(CHECK_CACHE_PATH + ".tmp", "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(CHECK_CACHE_PATH + ".tmp", CHECK_CACHE_PATH)
        except Exception as e:
            data = {"ts": int(time.time()), "items": [], "error": str(e)}
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    icon = {"ok": "✓", "warn": "⚠", "fail": "✗", "na": "–", "off": "○"}
    print("全链路安全穿透核验")
    print("-" * 46)
    for it in data["items"]:
        print(f"{icon.get(it['state'], '?')} {it['title']}")
        print(f"    {it['detail']}")
    return 0 if all(i["state"] in ("ok", "na", "off") for i in data["items"]) else 1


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
        is_res = bool(re.search(cfg["node_allow"], n) and not re.search(cfg["node_deny"], n))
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
    res = verify(cfg)
    save_state(res)
    print(f"已切换 {cfg['group']} → {node}")
    return 0


def cmd_bind(cfg, node, do_switch=False):
    """绑定/改绑唯一放行住宅节点（原版「节点换绑」）。"""
    if do_switch:
        try:
            api_put(cfg, "/proxies/" + quote(cfg["group"], safe=""), {"name": node})
        except Exception as e:
            print(f"切换节点失败：{e}", file=sys.stderr)
            return 1
    cfg["bound_node"] = node
    os.makedirs(os.path.dirname(CFG_PATH), exist_ok=True)
    tmp = CFG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CFG_PATH)
    # 同步一份给包装器
    try:
        os.makedirs(GUARD_DIR, exist_ok=True)
        with open(os.path.join(GUARD_DIR, "channel_config.json"), "w", encoding="utf-8") as f:
            json.dump({"residential_index_id": node, "bound_ip": cfg.get("bound_ip", ""),
                       "target_timezone": cfg.get("tz", "America/New_York")}, f, ensure_ascii=False)
    except OSError:
        pass
    res = verify(cfg)
    save_state(res)
    if res.get("ok") and os.path.exists(LOCK_FLAG):
        try:
            os.remove(LOCK_FLAG)
        except OSError:
            pass
    print(f"已{'切换并' if do_switch else ''}绑定唯一放行节点：{node}")
    return 0


def _guard_daemon_dir(explicit=None):
    """按优先级找守护进程源码目录：显式参数 > 环境变量 > 已安装 > 同目录 daemon/。"""
    cands = [explicit, os.environ.get("CLAUDE_GUARD_DIR"),
             os.path.join(os.path.dirname(os.path.abspath(__file__)), "daemon"),
             os.path.join(HOME, ".local/share/claude-channel/daemon"),
             os.path.join(HOME, "Library/Application Support/ClaudeChannel/daemon")]
    for cand in cands:
        if cand and os.path.isdir(cand) and os.path.exists(os.path.join(cand, "claude_ip_guard.py")):
            return os.path.abspath(cand)
    return ""


def _restore_settings_env():
    """还原 ~/.claude/settings.json 里被守护注入的代理，备份后删干净。"""
    import shutil
    sp = os.path.expanduser("~/.claude/settings.json")
    try:
        obj = json.load(open(sp, encoding="utf-8"))
    except Exception:
        return
    env = obj.get("env") or {}
    dirty = [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                         "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") if k in env]
    if not dirty:
        return
    try:
        shutil.copy2(sp, sp + ".bak-claude-channel")
        for k in dirty:
            env.pop(k, None)
        if env:
            obj["env"] = env
        else:
            obj.pop("env", None)
        tmp = sp + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
        os.replace(tmp, sp)
        print(f"已从 settings.json 移除 {len(dirty)} 个代理注入项")
    except OSError as e:
        print(f"⚠️ 清理 settings.json 失败：{e}")


def cmd_guard(cfg, action, daemon_dir=None):
    """启动/停止 1:1 守护进程（LaunchAgent）。"""
    import shutil
    uid = os.getuid()

    if action == "status":
        r = subprocess.run(["launchctl", "print", f"gui/{uid}/{GUARD_LABEL}"],
                           capture_output=True, text=True)
        state = "running" if r.returncode == 0 else "stopped"
        st = fresh_state(cfg) or {}
        print(f"guard = {state}   unlocked = {st.get('ok')}   lock.flag = "
              f"{'有' if os.path.exists(LOCK_FLAG) else '无'}")
        return 0

    if action == "off":
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{GUARD_LABEL}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.exists(GUARD_PLIST):
            os.remove(GUARD_PLIST)
        _restore_settings_env()
        # 还原 claude 软链
        rec = os.path.join(GUARD_DIR, "originals", "claude")
        if os.path.exists(rec):
            real = open(rec, encoding="utf-8").read().strip()
            link = "/opt/homebrew/bin/claude"
            if real and os.path.exists(real) and os.path.lexists(link):
                try:
                    os.remove(link)
                    os.symlink(real, link)
                    print(f"已还原 {link} → {real}")
                except OSError as e:
                    print(f"⚠️ 还原软链失败：{e}")
        try:
            os.remove(LOCK_FLAG)
        except OSError:
            pass
        print("守护进程已停止")
        return 0

    # on
    _ensure_installed_engine(force=True)
    src = _guard_daemon_dir(daemon_dir)
    if not src:
        print("找不到 daemon 源码目录", file=sys.stderr)
        return 2
    dest = os.path.join(GUARD_DIR, "daemon")
    os.makedirs(GUARD_DIR, mode=0o700, exist_ok=True)
    if os.path.abspath(src) != os.path.abspath(dest):
        if os.path.isdir(dest):
            shutil.rmtree(dest)
        shutil.copytree(src, dest)
    # 铺沙盒
    for name, srcname in (("claude_code_ide.sb", "claude_paranoid.sb"),
                          ("claude_desktop.sb", "../../claude_desktop.sb"),
                          ("claude_updater.sb", "../../claude_updater.sb")):
        tgt = os.path.join(GUARD_DIR, name)
        cand = os.path.join(dest, "profiles", os.path.basename(srcname))
        if os.path.exists(cand):
            shutil.copy2(cand, tgt)
            os.chmod(tgt, 0o600)
    if not os.path.exists(os.path.join(GUARD_DIR, "claude_code_ide.sb")):
        shutil.copy2(os.path.join(PROFILE_DIR, "claude_paranoid.sb"),
                     os.path.join(GUARD_DIR, "claude_code_ide.sb"))
    shutil.copy2(os.path.join(dest, "claude_cli_sandbox.sh"),
                 os.path.join(GUARD_DIR, "claude_cli_sandbox.sh"))
    os.chmod(os.path.join(GUARD_DIR, "claude_cli_sandbox.sh"), 0o700)
    # 记录 claude 原始路径
    os.makedirs(os.path.join(GUARD_DIR, "originals"), mode=0o700, exist_ok=True)
    rec = os.path.join(GUARD_DIR, "originals", "claude")
    if not os.path.exists(rec):
        link = "/opt/homebrew/bin/claude"
        if os.path.lexists(link):
            with open(rec, "w", encoding="utf-8") as f:
                f.write(os.path.realpath(link))
            os.chmod(rec, 0o600)
    # LaunchAgent
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{GUARD_LABEL}</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string>
    <string>{os.path.join(dest, 'claude_ip_guard.py')}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{os.path.join(GUARD_DIR, 'guard.out.log')}</string>
  <key>StandardErrorPath</key><string>{os.path.join(GUARD_DIR, 'guard.err.log')}</string>
  <key>ProcessType</key><string>Background</string>
</dict></plist>
"""
    os.makedirs(os.path.dirname(GUARD_PLIST), exist_ok=True)
    with open(GUARD_PLIST, "w", encoding="utf-8") as f:
        f.write(plist)
    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{GUARD_LABEL}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", GUARD_PLIST],
                       capture_output=True, text=True)
    if r.returncode != 0 and r.stderr.strip():
        print(f"⚠️ {r.stderr.strip()}")
    time.sleep(1.5)
    print("守护进程已启动（接管 claude 命令 + 通道锁死）")
    return cmd_guard(cfg, "status")



# ── Claude 域名路由审计（来源：ip.net.coffee/claude/site.html，28 个域名）──────────
# 期望值: core/cdn/verify → Claude 组；telemetry → REJECT
CLAUDE_DOMAINS = [
    # 核心
    ("claude.ai", "Core"), ("claude.com", "Core"), ("api.anthropic.com", "Core"),
    ("anthropic.com", "Core"), ("console.anthropic.com", "Core"),
    ("mcp.anthropic.com", "Core"), ("cdn.anthropic.com", "Core"),
    ("workbench.anthropic.com", "Core"), ("claudeusercontent.com", "Core"),
    ("claudemcpclient.com", "Core"), ("claudemcpcontent.com", "Core"),
    ("anthropic.auth0.com", "Core"),
    # CDN / 静态
    ("servd-anthropic-website.b-cdn.net", "CDN"), ("cdn.cloudflare.net", "CDN"),
    ("maps.googleapis.com", "CDN"), ("anthropic-com.ghost.io", "CDN"),
    # 人机验证 / 客服（必须走住宅出口，不能拦）
    ("withpersona.com", "Verify"), ("frompersona.com", "Verify"),
    ("intercom.io", "Verify"), ("intercomcdn.com", "Verify"),
    # 监控 / 遥测（应被 REJECT）
    ("sentry.io", "Telemetry"), ("statsigapi.net", "Telemetry"),
    ("datadoghq.com", "Telemetry"), ("browser-intake-us5-datadoghq.com", "Telemetry"),
    ("cdn.usefathom.com", "Telemetry"), ("www.googletagmanager.com", "Telemetry"),
]
EXPECT = {"Core": "Claude", "CDN": "Claude", "Verify": "Claude", "Telemetry": "REJECT"}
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


def _match_rule(host, rules):
    """按顺序模拟 mihomo 的域名匹配，返回第一条命中的规则。"""
    h = host.lower()
    for r in rules:
        t = (r.get("type") or "").lower()
        p = r.get("payload") or ""
        pl = p.lower()
        target = r.get("proxy") or ""
        if t == "domain" and h == pl:
            return r
        if t == "domainsuffix" and (h == pl or h.endswith("." + pl)):
            return r
        if t == "domainkeyword" and pl and pl in h:
            return r
        if t == "geosite" and pl == "anthropic" and "anthropic" in h:
            return r
        if t == "geosite" and pl and pl in h:
            return r
        if t == "match":
            return r
    return None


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
        r = _match_rule(host, rules)
        rule_txt = f"{r.get('type')}({r.get('payload')})" if r else "无匹配"
        target = (r or {}).get("proxy") or "MATCH?"
        exp = EXPECT[cls]
        if host in INFO_ONLY:
            ok = True
            exp = "Info"
        elif exp == "REJECT":
            ok = target.upper().startswith("REJECT")
        else:
            ok = target not in ("DIRECT", "REJECT", "REJECT-DROP") and target != ""
        items.append({
            "domain": host, "class": cls, "expect": exp,
            "rule": rule_txt, "target": target, "ok": ok,
            "hits": hits.get(host, 0),
        })
    return items


def routes_watch_running():
    try:
        pid = int(open(ROUTE_WATCH_PID, encoding="utf-8").read().strip())
        os.kill(pid, 0)
        return pid
    except Exception:
        return 0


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
        os.makedirs(STATE_DIR, exist_ok=True)
        logf = open(LOG_PATH, "a")
        subprocess.Popen(
            [sys.executable, script, "routes", "--watch"],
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
    bad = [i for i in items if not i["ok"] and i["expect"] != "Info"]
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

    print(f"Claude 域名路由审计（{len(items)} 个，期望 {cfg['group']} 组 / 遥测 REJECT）"
          f"  计数：{'运行中 pid ' + str(wpid) if wpid else '未开启（routes --start）'}")
    print("-" * 78)
    cur = None
    label = {"Core": "核心域名", "CDN": "CDN / 静态", "Verify": "人机验证 / 客服", "Telemetry": "监控遥测"}
    for i in items:
        if i["class"] != cur:
            cur = i["class"]
            print(f"\n[{label[cur]}]")
        mark = "✓" if i["ok"] else "✗"
        h = f"{i['hits']:>6} 次" if i["hits"] else "      —"
        print(f" {mark} {i['domain']:<38} {i['target']:<12} {h}  ← {i['rule']}")
    if rc:
        print("\n[规则命中分布]")
        for k, v in sorted(rc.items(), key=lambda x: -x[1])[:10]:
            print(f"   {v:>7} 次  {k}")
    print()
    if bad:
        print(f"⚠️ {len(bad)} 个域名路由不符合预期：")
        for i in bad:
            print(f"   · {i['domain']} → {i['target']}（期望 {i['expect']}），命中 {i['rule']}")
        return 1
    print("全部符合预期")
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

    os.makedirs(STATE_DIR, exist_ok=True)
    try:
        with open(ROUTE_WATCH_PID, "w") as f:
            f.write(str(os.getpid()))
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
                d = api_get(cfg, "/connections")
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
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = ROUTE_HITS + ".tmp"
        payload = {
            "updated_at": int(time.time()),
            "counts": counts,
            "rules": rule_counts or {},
            "history": history if history is not None else _normalize_history([]),
        }
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, ROUTE_HITS)
    except OSError:
        pass


def cmd_repair(cfg):
    """修复被 Claude 专属通道.app 改坏的 claude 命令与 settings.json。"""
    uid = os.getuid()
    done = []
    # 1) 停守护
    for args in (["bootout", f"gui/{uid}/app.claudechannel.ip-guard"],
                 ["disable", f"gui/{uid}/app.claudechannel.ip-guard"]):
        subprocess.run(["launchctl"] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["osascript", "-e", 'tell application id "app.claudechannel.suite" to quit'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run("pkill -f 'claude-ip-guard/claude_ip_guard.py'", shell=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run("pkill -f 'Claude 专属通道.app/Contents/MacOS/ClaudeChannel'", shell=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    done.append("已停 app 守护")

    # 2) 恢复 /opt/homebrew/bin/claude 指向 npm 包原生二进制
    real = os.path.join(HOME, ".local/share/claude/versions")
    target = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
    link = "/opt/homebrew/bin/claude"
    if os.path.exists(target):
        if os.path.realpath(link) != os.path.realpath(target):
            try:
                if os.path.lexists(link):
                    os.remove(link)
                os.symlink("../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", link)
                done.append(f"已恢复 {link}")
            except OSError as e:
                done.append(f"⚠️ 恢复 {link} 失败：{e}")
        else:
            done.append(f"{link} 本来就正常")
    else:
        done.append(f"⚠️ 没找到 npm 版 claude：{target}")

    # 3) 清掉注入的代理环境（会指向不存在的 10808）
    sp = os.path.join(HOME, ".claude/settings.json")
    try:
        if os.path.exists(sp):
            txt = open(sp, encoding="utf-8").read()
            before = txt
            lines = [l for l in txt.split("\n")
                     if not (l.strip().startswith('"HTTP_PROXY"') or
                             l.strip().startswith('"HTTPS_PROXY"'))]
            txt = "\n".join(lines)
            if txt != before:
                json.loads(txt)
                open(sp, "w", encoding="utf-8").write(txt)
                done.append("已清掉 settings.json 里的 10808 代理注入")
            else:
                done.append("settings.json 没有残留注入")
    except Exception as e:
        done.append(f"⚠️ settings.json 处理失败：{e}")

    for d in done:
        print("·", d)
    print("\n验证：", end="")
    try:
        v = subprocess.run(["claude", "--version"], capture_output=True, text=True, timeout=20)
        print((v.stdout or v.stderr).strip().splitlines()[0])
    except Exception as e:
        print(f"claude 仍然跑不起来（{e}）—— 手动检查 {link}")
    return 0


PLIST_LABEL = "app.alma.claude-channel"
PLIST_PATH = os.path.join(HOME, "Library/LaunchAgents", PLIST_LABEL + ".plist")


def cmd_autostart(cfg, on):
    uid = os.getuid()
    if not on:
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{PLIST_LABEL}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.exists(PLIST_PATH):
            os.remove(PLIST_PATH)
            print("已取消开机自启")
        else:
            print("本来就没设自启")
        return 0

    os.makedirs(os.path.dirname(PLIST_PATH), exist_ok=True)
    script = _ensure_installed_engine()
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{PLIST_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>{script}</string>
    <string>_serve</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{os.path.join(STATE_DIR, 'launchd.out.log')}</string>
  <key>StandardErrorPath</key><string>{os.path.join(STATE_DIR, 'launchd.err.log')}</string>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
"""
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(PLIST_PATH, "w", encoding="utf-8") as f:
        f.write(plist)
    # 先关掉手动起的那个，避免抢端口
    cmd_down(cfg)
    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{PLIST_LABEL}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", PLIST_PATH],
                       capture_output=True, text=True)
    if r.returncode != 0 and r.stderr.strip():
        print(f"⚠️ launchctl bootstrap: {r.stderr.strip()}")
    time.sleep(1.5)
    print(f"已设置开机自启（{PLIST_PATH}）")
    return cmd_status(cfg)


def cmd_conf(cfg):
    print(f"""# Claude 专属美国住宅 IP 防漏锁死分流（Shadowrocket / 小火箭）
# 由 Alma 按本机实际节点名生成，替换 app 自带那份（app 的 regex 匹配不到我们的节点名）
# 使用：小火箭导入本文件 → 首页「全局路由」选「配置 (Config)」
#      设置 → IPv6 关闭；设置 → UDP → 转发 关闭

[General]
ipv6 = false
bypass-system = true
block-quic = all-proxy
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.2.0/24, 192.168.111.0/24, localhost, *.local, captive.apple.com
tun-excluded-routes = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32
dns-server = 223.5.5.5, 119.29.29.29
fallback-dns-server = https://cloudflare-dns.com/dns-query
hijack-dns = *:53

[Proxy Group]
# 只装美国住宅家宽节点：不含日常机场/日本家宽/DIRECT。节点缺失即为空组自动断流，绝不串 IP
Claude住宅专线 = select, policy-regex-filter=(美国家宽|America.*家宽|COX|ATT|Frontier|T-Mobile)

[Rule]
# 1. 永久拦截 Claude 遥测与设备指纹上报
DOMAIN-SUFFIX,sentry.io,REJECT
DOMAIN-SUFFIX,ingest.sentry.io,REJECT
DOMAIN-SUFFIX,statsig.com,REJECT
DOMAIN-SUFFIX,statsigapi.net,REJECT
DOMAIN-SUFFIX,segment.io,REJECT
DOMAIN-SUFFIX,segment.com,REJECT

# 2. 瞬时阻断 QUIC (UDP 443)
AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP

# 3. Claude / Anthropic / Stripe 100% 锁到住宅专线
DOMAIN-SUFFIX,claude.ai,Claude住宅专线
DOMAIN-SUFFIX,claude.com,Claude住宅专线
DOMAIN-SUFFIX,clau.de,Claude住宅专线
DOMAIN-SUFFIX,anthropic.com,Claude住宅专线
DOMAIN-SUFFIX,claudeusercontent.com,Claude住宅专线
DOMAIN-SUFFIX,stripe.com,Claude住宅专线
DOMAIN-SUFFIX,stripe.network,Claude住宅专线
DOMAIN-SUFFIX,stripecdn.com,Claude住宅专线
DOMAIN-SUFFIX,intercom.io,Claude住宅专线
DOMAIN-SUFFIX,intercomcdn.com,Claude住宅专线
DOMAIN-SUFFIX,challenges.cloudflare.com,Claude住宅专线
DOMAIN-SUFFIX,hcaptcha.com,Claude住宅专线

# 4. 内网/国内直连，其余走首页当前节点
IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
GEOIP,CN,DIRECT
FINAL,PROXY,dns-failed
""")


def main():
    ap = argparse.ArgumentParser(prog="channel.py", description="Claude 专属通道（mihomo 版）")
    sub = ap.add_subparsers(dest="cmd")
    for name in ("status", "verify", "up", "down", "repair", "conf", "run", "autostart",
                 "sandbox", "sandbox-test", "checks", "nodes", "switch", "bind", "guard",
                 "routes", "_serve"):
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
            p.add_argument("--profile", choices=["daily", "strict", "paranoid"], default="strict")
            p.add_argument("--no-verify", action="store_true")
            p.add_argument("argv", nargs=argparse.REMAINDER)
        if name == "sandbox-test":
            p.add_argument("profile", nargs="?", choices=["daily", "strict", "paranoid"], default="strict")
    a = ap.parse_args()
    cfg = load_cfg()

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
    if a.cmd == "sandbox":
        argv = [x for x in (a.argv or []) if x != "--"]
        if not argv:
            print("用法: channel.py sandbox [--profile daily|strict] -- <命令>", file=sys.stderr)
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
        return cmd_bind(cfg, a.node, do_switch=getattr(a, "switch", False))
    if a.cmd == "guard":
        return cmd_guard(cfg, a.action, getattr(a, "daemon", None))
    if a.cmd == "routes":
        return cmd_routes(cfg, as_json=getattr(a, "json", False),
                          watch=getattr(a, "watch", False), stop=getattr(a, "stop", False),
                          start=getattr(a, "start", False), reset=getattr(a, "reset", False))
    if a.cmd == "conf":
        return cmd_conf(cfg)
    if a.cmd == "run":
        argv = [x for x in (a.argv or []) if x != "--"]
        if not argv:
            print("用法: channel.py run -- <命令>", file=sys.stderr)
            return 2
        return cmd_run(cfg, argv)
    # status / verify
    return cmd_status(cfg, as_json=getattr(a, "json", False))


if __name__ == "__main__":
    sys.exit(main())
