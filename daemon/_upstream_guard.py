#!/usr/bin/env python3
"""
Claude Residential IP Channel Guard Daemon (macOS)
--------------------------------------------------
Enforces strict Fail-Closed IP channel locking for Claude Desktop, Claude Web, and Stripe:
1. Xray always boots with `claude-lockout` (`outboundTag: "block"`) above `claude-proxy`.
2. Only when `127.0.0.1:10808` is active AND `config.json`'s `"proxy"` outbound matches
   the user's residential IP (bound in channel_config.json), this daemon
   removes `claude-lockout` in memory via `xray api rmrules --server=127.0.0.1:10899 claude-lockout`.
3. The instant v2rayN switches to ANY other IP/node or stops:
   - Any running `/Applications/Claude.app` and `claude-web-profile` browser processes are
     immediately terminated.
   - Xray's `claude-lockout` block rule is enforced across the entire system (all browsers/apps),
     while all non-Claude websites continue working normally on the new node.
"""

import json
import os
import plistlib
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse

HOME = os.path.expanduser("~")
V2RAYN_DIR = os.path.join(HOME, "Library/Application Support/v2rayN")
GUI_DIR = os.path.join(V2RAYN_DIR, "guiConfigs")
BIN_DIR = os.path.join(V2RAYN_DIR, "binConfigs")
GUI_CFG_PATH = os.path.join(GUI_DIR, "guiNConfig.json")


def resolve_xray_paths() -> tuple:
    user_asset = os.path.join(V2RAYN_DIR, "bin")
    app_asset = "/Applications/v2rayN.app/Contents/MacOS/bin"
    asset_dir = user_asset if os.path.exists(os.path.join(user_asset, "geosite.dat")) else (
        app_asset if os.path.exists(os.path.join(app_asset, "geosite.dat")) else user_asset
    )
    for cand in (
        os.path.join(user_asset, "xray/xray"),
        os.path.join(app_asset, "xray/xray"),
        "/opt/homebrew/bin/xray",
        "/usr/local/bin/xray",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand, asset_dir
    return os.path.join(user_asset, "xray/xray"), asset_dir


XRAY_BIN, XRAY_ASSET_DIR = resolve_xray_paths()

DB_PATH = os.path.join(GUI_DIR, "guiNDB.db")
LIVE_CFG_PATH = os.path.join(BIN_DIR, "config.json")
KILL_SH_PATH = os.path.join(BIN_DIR, "kill_as_sudo.sh")

GUARD_DIR = os.path.join(HOME, ".local/share/claude-ip-guard")
CHANNEL_CFG_PATH = os.path.join(GUARD_DIR, "channel_config.json")
LOCKED_RULES_PATH = os.path.join(GUARD_DIR, "locked_rules.json")
SEATBELT_PROFILE_PATH = os.path.join(GUARD_DIR, "claude_desktop.sb")
IDE_SEATBELT_PATH = os.path.join(GUARD_DIR, "claude_code_ide.sb")
CLI_SANDBOX_WRAPPER = os.path.join(GUARD_DIR, "claude_cli_sandbox.sh")
UPDATER_SEATBELT_PATH = os.path.join(GUARD_DIR, "claude_updater.sb")
CODING_WORKSPACE_DIR = os.path.join(HOME, "ClaudeWorkspace")
CLAUDE_CODE_SETTINGS_PATH = os.path.join(HOME, ".claude/settings.json")
CLAUDE_APP_BUNDLE = "/Applications/Claude.app"
CLAUDE_APP_BIN = "/Applications/Claude.app/Contents/MacOS/Claude"
SHIPIT_CACHE_DIR = os.path.join(HOME, "Library/Caches/com.anthropic.claudefordesktop.ShipIt")
SHIPIT_STATE_PLIST = os.path.join(SHIPIT_CACHE_DIR, "ShipItState.plist")
ANTHROPIC_TEAM_ID = "Q6L2SF6YDW"
ANTHROPIC_BUNDLE_ID = "com.anthropic.claudefordesktop"
BOOT_PID_PATH = os.path.join(GUARD_DIR, "boot_xray.pid")
BOOT_META_PATH = os.path.join(GUARD_DIR, "boot_xray_meta.json")
ALLOWED_IP_CACHE = os.path.join(GUARD_DIR, "allowed_ip.txt")
STATUS_PATH = os.path.join(GUARD_DIR, "status.json")
LOG_PATH = os.path.join(GUARD_DIR, "guard.log")

DEFAULT_RESIDENTIAL_INDEX_ID = ""
DEFAULT_TIMEZONE = "America/New_York"
PROXY_HOST_ADDR = "127.0.0.1"
PROXY_PORT = 10808
XRAY_API_PORT = 10899
XRAY_API_SERVER = f"127.0.0.1:{XRAY_API_PORT}"

XRAY_ENV = os.environ.copy()
XRAY_ENV["XRAY_LOCATION_ASSET"] = XRAY_ASSET_DIR
XRAY_ENV["XRAY_LOCATION_CERT"] = XRAY_ASSET_DIR


def refresh_xray_runtime() -> tuple:
    global XRAY_BIN, XRAY_ASSET_DIR
    XRAY_BIN, XRAY_ASSET_DIR = resolve_xray_paths()
    XRAY_ENV["XRAY_LOCATION_ASSET"] = XRAY_ASSET_DIR
    XRAY_ENV["XRAY_LOCATION_CERT"] = XRAY_ASSET_DIR
    return XRAY_BIN, XRAY_ASSET_DIR


def load_channel_config() -> tuple:
    idx_id = DEFAULT_RESIDENTIAL_INDEX_ID
    tz = DEFAULT_TIMEZONE
    try:
        if os.path.exists(CHANNEL_CFG_PATH):
            with open(CHANNEL_CFG_PATH, "r", encoding="utf-8") as f:
                obj = json.load(f)
            val_id = str(obj.get("residential_index_id") or "").strip()
            val_tz = str(obj.get("target_timezone") or "").strip()
            if val_id:
                idx_id = val_id
            if val_tz:
                tz = val_tz
    except Exception:
        pass
    return idx_id, tz


def mask_ip(ip_str: str) -> str:
    if not ip_str:
        return "<none>"
    parts = ip_str.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return ip_str[:6] + "***"


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}\n"
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 1024 * 1024:
            with open(LOG_PATH, "w", encoding="utf-8"):
                pass
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def port_open(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_stat_ns(path: str):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    except OSError:
        return None


def get_allowed_residential_ip() -> str:
    res_index_id, _ = load_channel_config()
    try:
        uri = f"file:{DB_PATH}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.5)
        row = conn.execute(
            "SELECT Address FROM ProfileItem WHERE IndexId = ?",
            (res_index_id,),
        ).fetchone()
        conn.close()
        if row and row[0]:
            ip_val = row[0].strip()
            try:
                with open(ALLOWED_IP_CACHE, "w", encoding="utf-8") as f:
                    f.write(ip_val)
                os.chmod(ALLOWED_IP_CACHE, 0o600)
            except OSError:
                pass
            return ip_val
    except Exception as e:
        log(f"WARN: SQLite read failed ({e}), trying cache")

    try:
        with open(ALLOWED_IP_CACHE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def get_active_proxy_outbound_host() -> str:
    try:
        with open(LIVE_CFG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return ""

    # If a load balancer is present in routing, do not trust single-IP residential lock
    routing = cfg.get("routing") or {}
    if routing.get("balancers"):
        return "__BALANCER__"

    outbounds = cfg.get("outbounds") or []
    target = None
    for ob in outbounds:
        if isinstance(ob, dict) and ob.get("tag") == "proxy":
            target = ob
            break
    if not target:
        return ""

    settings = target.get("settings") or {}
    if isinstance(settings.get("address"), str) and settings["address"]:
        return settings["address"].strip()
    servers = settings.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        addr = servers[0].get("address", "")
        if addr:
            return str(addr).strip()
    vnext = settings.get("vnext")
    if isinstance(vnext, list) and vnext and isinstance(vnext[0], dict):
        addr = vnext[0].get("address", "")
        if addr:
            return str(addr).strip()
    peers = settings.get("peers")
    if isinstance(peers, list) and peers and isinstance(peers[0], dict):
        ep = str(peers[0].get("endpoint", ""))
        if ep:
            return ep.rsplit(":", 1)[0].strip("[]")
    return ""


def is_v2rayn_running() -> bool:
    res = subprocess.run(
        ["/usr/bin/pgrep", "-f", "/Applications/v2rayN.app/Contents/MacOS/v2rayN"],
        capture_output=True,
        text=True,
    )
    return res.returncode == 0 and bool(res.stdout.strip())


def notify_user(title: str, message: str) -> None:
    script = f'display notification {json.dumps(message)} with title {json.dumps(title)} sound name "Basso"'
    try:
        subprocess.Popen(
            ["/usr/bin/osascript", "-e", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def terminate_claude_sessions(reason: str) -> int:
    killed = 0
    targets = [
        "/Applications/Claude.app/Contents/",
        "claude-web-profile",
        f"{HOME}/.local/share/claude/versions/",
        "@anthropic-ai/claude-code",
        r"anthropic\.claude-code.*/claude",
    ]
    for pattern in targets:
        res = subprocess.run(
            ["/usr/bin/pgrep", "-f", pattern],
            capture_output=True,
            text=True,
        )
        pids = [int(p) for p in res.stdout.split() if p.isdigit() and int(p) != os.getpid()]
        if pids:
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                    killed += 1
                except OSError:
                    pass
    if killed > 0:
        time.sleep(0.25)
        for pattern in targets:
            subprocess.run(
                ["/usr/bin/pkill", "-9", "-f", pattern],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        log(f"LOCKOUT: Terminated {killed} Claude Desktop/Web/IDE/CLI process(es) ({reason})")
        notify_user(
            "Claude IP 通道已锁死",
            f"检测到非专属住宅 IP（{reason}），已立即阻断 Claude/IDE/Stripe 网络并终止运行中的会话。",
        )
    return killed


_last_sandbox_relaunch_ts = 0.0


def enforce_sandboxed_claude_desktop() -> None:
    """
    If the user accidentally launches /Applications/Claude.app directly from Launchpad,
    Spotlight, or Finder (without our outer XNU sandbox-exec wrapper & --disable-webrtc),
    immediately terminate the naked process and re-launch it inside claude_desktop.sb.
    """
    global _last_sandbox_relaunch_ts
    if not os.path.exists(SEATBELT_PROFILE_PATH) or not os.path.exists(CLAUDE_APP_BIN):
        return
    try:
        res = subprocess.run(
            ["/bin/ps", "-ax", "-o", "pid=,ppid=,args="],
            capture_output=True,
            text=True,
            timeout=2,
        )
    except Exception:
        return

    naked_main_pids = []
    for line in res.stdout.splitlines():
        s = line.strip()
        if not s or CLAUDE_APP_BIN not in s:
            continue
        parts = s.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid = int(parts[0])
        ppid = int(parts[1])
        args = parts[2]
        # Direct Launchpad / Spotlight / Finder launches have ppid == 1 (launchd) and lack our flags.
        # Child helpers (ELECTRON_RUN_AS_NODE / --type=...) have ppid != 1 and already inherit Seatbelt.
        if ppid != 1 or "--type=" in args or "sandbox-exec" in args:
            continue
        if "--disable-webrtc" not in args or "--no-sandbox" not in args or "--proxy-server=" not in args:
            naked_main_pids.append(pid)

    if not naked_main_pids:
        return

    subprocess.run(
        ["/usr/bin/pkill", "-9", "-f", "/Applications/Claude.app/Contents/"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    now = time.time()
    if now - _last_sandbox_relaunch_ts < 5.0:
        log("SANDBOX_GUARD: Killed naked Claude.app launch (cooldown active).")
        return

    _last_sandbox_relaunch_ts = now
    _, cfg_tz = load_channel_config()
    os.makedirs(CODING_WORKSPACE_DIR, mode=0o755, exist_ok=True)
    subprocess.run(
        ["/usr/bin/defaults", "write", ANTHROPIC_BUNDLE_ID, "AppleLanguages", "-array", "en-US"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["/usr/bin/defaults", "write", ANTHROPIC_BUNDLE_ID, "AppleLocale", "-string", "en_US"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    env = os.environ.copy()
    env["CLAUDE_XNU_SANDBOXED"] = "1"
    env["TZ"] = cfg_tz
    env["LANG"] = "en_US.UTF-8"
    env["LC_ALL"] = "en_US.UTF-8"
    env["GIT_CONFIG_GLOBAL"] = os.path.join(CODING_WORKSPACE_DIR, ".gitconfig")
    env["HTTP_PROXY"] = f"http://127.0.0.1:{PROXY_PORT}"
    env["HTTPS_PROXY"] = f"http://127.0.0.1:{PROXY_PORT}"
    env["ALL_PROXY"] = f"socks5h://127.0.0.1:{PROXY_PORT}"
    env["NO_PROXY"] = "localhost,127.0.0.1,::1"
    subprocess.Popen(
        [
            "/usr/bin/sandbox-exec",
            "-f",
            SEATBELT_PROFILE_PATH,
            CLAUDE_APP_BIN,
            "--no-sandbox",
            f"--proxy-server=socks5://127.0.0.1:{PROXY_PORT}",
            "--proxy-bypass-list=<-loopback>",
            "--lang=en-US",
            "--accept-lang=en-US,en",
            "--disable-webrtc",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "-AppleLocale",
            "en_US",
            "-AppleLanguages",
            "(en-US)",
        ],
        cwd=CODING_WORKSPACE_DIR,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    log(f"SANDBOX_GUARD: Intercepted naked Claude.app PIDs={naked_main_pids} -> relaunched inside claude_desktop.sb")
    notify_user(
        "已自动切换为内核隐私沙盒",
        "检测到直接打开 Claude 桌面版，已自动套上 XNU 隐私沙盒保护（仅开放 ~/ClaudeWorkspace）。",
    )


def _read_bundle_version(app_path: str) -> str:
    info_p = os.path.join(app_path, "Contents/Info.plist")
    try:
        with open(info_p, "rb") as f:
            pl = plistlib.load(f)
        return str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or "").strip()
    except Exception:
        return ""


def _verify_anthropic_signature(app_path: str) -> bool:
    try:
        r1 = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--deep", "--strict", app_path],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if r1.returncode != 0:
            log(f"UPDATER_GUARD: codesign --verify failed for {app_path}: {r1.stderr.strip()}")
            return False
        r2 = subprocess.run(
            ["/usr/bin/codesign", "-dv", app_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        meta = (r2.stderr or "") + "\n" + (r2.stdout or "")
        return (
            f"Identifier={ANTHROPIC_BUNDLE_ID}" in meta
            and f"TeamIdentifier={ANTHROPIC_TEAM_ID}" in meta
        )
    except Exception as e:
        log(f"UPDATER_GUARD: signature check exception: {e}")
        return False


def apply_sandboxed_shipit_update() -> None:
    """
    Wraps Claude Desktop's ShipIt auto-update completely inside our offline XNU
    Seatbelt updater sandbox (`claude_updater.sb`) without ever requiring root
    password or installing privileged helper tools:
    1. Detects `ShipItState.plist` + extracted `update.*/Claude.app`.
    2. Verifies Apple Developer ID signature (`TeamIdentifier=Q6L2SF6YDW`).
    3. Stages & atomically swaps `/Applications/Claude.app` inside `claude_updater.sb`.
    4. Relaunches updated Claude inside `claude_desktop.sb` if it was open.
    """
    if not os.path.exists(SHIPIT_STATE_PLIST) or not os.path.exists(UPDATER_SEATBELT_PATH):
        return
    try:
        if os.path.getsize(SHIPIT_STATE_PLIST) < 16:
            return
    except OSError:
        return

    try:
        r_pl = subprocess.run(
            ["/usr/bin/plutil", "-convert", "json", "-o", "-", SHIPIT_STATE_PLIST],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if r_pl.returncode != 0:
            log(f"UPDATER_GUARD: plutil failed on ShipItState.plist: {r_pl.stderr.strip()}")
            return
        st = json.loads(r_pl.stdout)
        raw_url = str(st.get("updateBundleURL") or "")
        parsed = urllib.parse.urlparse(raw_url)
        update_app = os.path.realpath(urllib.parse.unquote(parsed.path).rstrip("/"))
    except Exception as e:
        log(f"UPDATER_GUARD: Could not parse ShipItState.plist: {e}")
        return

    real_shipit_dir = os.path.realpath(SHIPIT_CACHE_DIR)
    if not update_app.startswith(real_shipit_dir + "/") or not os.path.isdir(update_app):
        return

    new_ver = _read_bundle_version(update_app)
    cur_ver = _read_bundle_version(CLAUDE_APP_BUNDLE)
    if not new_ver:
        return
    if new_ver == cur_ver:
        try:
            os.remove(SHIPIT_STATE_PLIST)
        except OSError:
            pass
        return

    log(f"UPDATER_GUARD: Detected pending Claude update {cur_ver} -> {new_ver}, verifying Apple signature...")
    if not _verify_anthropic_signature(update_app):
        log("UPDATER_GUARD: BLOCKED update due to failed Apple Developer ID signature verification!")
        return

    stage_app = "/Applications/.Claude.app.sandbox-staging"
    old_app = "/Applications/.Claude.app.sandbox-old"

    # Step 1: Copy verified update into staging inside offline XNU sandbox BEFORE closing Claude.app
    stage_script = 'rm -rf "$2" "$3" && /usr/bin/ditto "$1" "$2"'
    r_stage = subprocess.run(
        ["/usr/bin/sandbox-exec", "-f", UPDATER_SEATBELT_PATH, "/bin/sh", "-c", stage_script, "sh", update_app, stage_app, old_app],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if r_stage.returncode != 0:
        log(f"UPDATER_GUARD: Sandboxed staging failed: {r_stage.stderr.strip()}")
        return

    # Check if Claude Desktop was open
    res_running = subprocess.run(
        ["/usr/bin/pgrep", "-f", CLAUDE_APP_BIN],
        capture_output=True,
        text=True,
    )
    was_running = res_running.returncode == 0 and bool(res_running.stdout.strip())

    if was_running:
        subprocess.run(["/usr/bin/pkill", "-15", "-f", "/Applications/Claude.app/Contents/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.45)
        subprocess.run(["/usr/bin/pkill", "-9", "-f", "/Applications/Claude.app/Contents/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Step 2: Atomic swap inside offline XNU sandbox + clean ShipIt state
    swap_script = (
        'if [ -d "$1" ]; then /bin/mv "$1" "$3"; fi && '
        '/bin/mv "$2" "$1" && '
        '/usr/bin/xattr -dr com.apple.quarantine "$1" 2>/dev/null || true; '
        '/bin/rm -rf "$3" "$4/ShipItState.plist" "$4"/update.*'
    )
    r_swap = subprocess.run(
        ["/usr/bin/sandbox-exec", "-f", UPDATER_SEATBELT_PATH, "/bin/sh", "-c", swap_script, "sh", CLAUDE_APP_BUNDLE, stage_app, old_app, SHIPIT_CACHE_DIR],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if r_swap.returncode != 0:
        log(f"UPDATER_GUARD: Sandboxed swap failed: {r_swap.stderr.strip()}")
        return

    log(f"UPDATER_GUARD: Successfully updated Claude.app {cur_ver} -> {new_ver} inside claude_updater.sb!")

    if was_running and os.path.exists(SEATBELT_PROFILE_PATH):
        _, cfg_tz = load_channel_config()
        os.makedirs(CODING_WORKSPACE_DIR, mode=0o755, exist_ok=True)
        env = os.environ.copy()
        env["TZ"] = cfg_tz
        env["LANG"] = "en_US.UTF-8"
        env["LC_ALL"] = "en_US.UTF-8"
        env["GIT_CONFIG_GLOBAL"] = os.path.join(CODING_WORKSPACE_DIR, ".gitconfig")
        env["HTTP_PROXY"] = f"http://127.0.0.1:{PROXY_PORT}"
        env["HTTPS_PROXY"] = f"http://127.0.0.1:{PROXY_PORT}"
        env["ALL_PROXY"] = f"socks5h://127.0.0.1:{PROXY_PORT}"
        env["NO_PROXY"] = "localhost,127.0.0.1,::1"
        subprocess.Popen(
            [
                "/usr/bin/sandbox-exec",
                "-f",
                SEATBELT_PROFILE_PATH,
                CLAUDE_APP_BIN,
                "--no-sandbox",
                f"--proxy-server=socks5://127.0.0.1:{PROXY_PORT}",
                "--proxy-bypass-list=<-loopback>",
                "--lang=en-US",
                "--accept-lang=en-US,en",
                "--disable-webrtc",
                "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                "-AppleLocale",
                "en_US",
                "-AppleLanguages",
                "(en-US)",
            ],
            cwd=CODING_WORKSPACE_DIR,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    notify_user(
        "Claude 已在隐私沙盒内完成更新",
        f"已核验 Anthropic 官方签名并静默升级至 v{new_ver}（无需管理员密码）。",
    )


def read_boot_pid():
    try:
        with open(BOOT_PID_PATH, "r", encoding="utf-8") as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        with open(BOOT_META_PATH, "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        return pid, meta
    except Exception:
        return None, None


def kill_boot_xray(reason: str) -> None:
    pid, _ = read_boot_pid()
    if pid:
        log(f"Handing Xray control back to v2rayN ({reason}), stopping boot_xray PID={pid}")
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    for p in (BOOT_PID_PATH, BOOT_META_PATH):
        try:
            os.remove(p)
        except OSError:
            pass


def bootstrap_xray_if_needed() -> None:
    """
    If v2rayN's pre-existing Xray is running without our 127.0.0.1:10899 RoutingService API,
    patch binConfigs/config.json in place and seamlessly replace that Xray process once.
    """
    if not port_open(PROXY_HOST_ADDR, PROXY_PORT):
        return
    if port_open(PROXY_HOST_ADDR, XRAY_API_PORT):
        return
    if not is_v2rayn_running():
        return

    try:
        with open(LIVE_CFG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        with open(LOCKED_RULES_PATH, "r", encoding="utf-8") as f:
            locked = json.load(f)
    except Exception as e:
        log(f"ERROR: Cannot read config for bootstrap: {e}")
        return

    # If config.json already has api configured (generated by v2rayN template), never replace v2rayN's Xray
    if isinstance(cfg.get("api"), dict) and cfg["api"].get("listen") == XRAY_API_SERVER:
        for _ in range(15):
            if port_open(PROXY_HOST_ADDR, XRAY_API_PORT, timeout=0.15):
                break
            time.sleep(0.1)
        return

    log("Bootstrapping running Xray with 127.0.0.1:10899 RoutingService API & Fail-Closed rules...")
    cfg["log"] = {"loglevel": "warning"}
    cfg["api"] = {
        "tag": "api",
        "listen": XRAY_API_SERVER,
        "services": ["RoutingService", "HandlerService"],
    }
    cfg["routing"] = locked["routing"]

    # Sync direct-dns-1 from FullConfigTemplateItem so all server domains resolve directly
    try:
        uri = f"file:{DB_PATH}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.5)
        row = conn.execute("SELECT Config FROM FullConfigTemplateItem WHERE CoreType = 2").fetchone()
        conn.close()
        if row and row[0]:
            tmpl = json.loads(row[0])
            if "dns" in tmpl:
                cfg["dns"] = tmpl["dns"]
    except Exception:
        pass

    refresh_xray_runtime()
    tmp_cfg = os.path.join(GUARD_DIR, "bootstrap_test.json")
    with open(tmp_cfg, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)

    test_res = subprocess.run(
        [XRAY_BIN, "run", "-test", "-c", tmp_cfg],
        cwd=BIN_DIR,
        env=XRAY_ENV,
        capture_output=True,
        text=True,
    )
    if test_res.returncode != 0:
        log(f"ERROR: Xray config validation failed: {test_res.stderr or test_res.stdout}")
        try:
            os.remove(tmp_cfg)
        except OSError:
            pass
        return

    os.replace(tmp_cfg, LIVE_CFG_PATH)

    # Terminate old pre-template Xray process(es) (both user bin and bundled app bin)
    old_pids = set()
    for pat in (f"{XRAY_BIN} run", "v2rayN/bin/xray/xray run", "v2rayN.app/Contents/MacOS/bin/xray/xray run"):
        res = subprocess.run(
            ["/usr/bin/pgrep", "-f", pat],
            capture_output=True,
            text=True,
        )
        for p in res.stdout.split():
            if p.isdigit():
                old_pids.add(int(p))
    for pid in old_pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(0.2)
    for pid in old_pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    for _ in range(15):
        if not port_open(PROXY_HOST_ADDR, PROXY_PORT, timeout=0.1):
            break
        time.sleep(0.1)

    proc = subprocess.Popen(
        [XRAY_BIN, "run", "-c", "config.json"],
        cwd=BIN_DIR,
        env=XRAY_ENV,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    cfg_stat = get_stat_ns(LIVE_CFG_PATH)
    kill_stat = get_stat_ns(KILL_SH_PATH)
    with open(BOOT_PID_PATH, "w", encoding="utf-8") as f:
        f.write(str(proc.pid))
    with open(BOOT_META_PATH, "w", encoding="utf-8") as f:
        json.dump({"cfg_stat": cfg_stat, "kill_stat": kill_stat}, f)

    for _ in range(25):
        if port_open(PROXY_HOST_ADDR, XRAY_API_PORT, timeout=0.15):
            break
        time.sleep(0.1)
    log(f"Bootstrapped Xray PID={proc.pid}; port 10808={port_open(PROXY_HOST_ADDR, PROXY_PORT)}, 10899={port_open(PROXY_HOST_ADDR, XRAY_API_PORT)}")


def xray_has_lockout_rule():
    """Returns True if claude-lockout is present, False if absent, None if API unreachable."""
    refresh_xray_runtime()
    try:
        res = subprocess.run(
            [XRAY_BIN, "api", "lsrules", f"--server={XRAY_API_SERVER}", "-t", "2"],
            env=XRAY_ENV,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode != 0:
            return None
        return "claude-lockout" in res.stdout
    except Exception:
        return None


def xray_unlock_claude() -> bool:
    refresh_xray_runtime()
    try:
        res = subprocess.run(
            [XRAY_BIN, "api", "rmrules", f"--server={XRAY_API_SERVER}", "-t", "2", "claude-lockout"],
            env=XRAY_ENV,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0:
            log("UNLOCKED: Residential IP verified -> removed `claude-lockout` from Xray memory.")
            return True
        log(f"WARN: rmrules returned {res.returncode}: {res.stderr.strip()}")
        return False
    except Exception as e:
        log(f"WARN: rmrules exception: {e}")
        return False


def xray_lock_claude() -> bool:
    refresh_xray_runtime()
    try:
        res = subprocess.run(
            [XRAY_BIN, "api", "adrules", f"--server={XRAY_API_SERVER}", "-t", "2", LOCKED_RULES_PATH],
            env=XRAY_ENV,
            capture_output=True,
            text=True,
            timeout=4,
        )
        if res.returncode == 0:
            log("LOCKED: Restored `claude-lockout` block rule in Xray memory.")
            return True
        log(f"WARN: adrules returned {res.returncode}: {res.stderr.strip()}")
        return False
    except Exception as e:
        log(f"WARN: adrules exception: {e}")
        return False


def write_status(unlocked: bool, proxy_host: str) -> None:
    data = {
        "unlocked": unlocked,
        "masked_outbound": mask_ip(proxy_host),
        "updated_at": int(time.time()),
    }
    tmp = STATUS_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, STATUS_PATH)
    except OSError:
        pass


_last_proto_ok_ts = 0.0
_last_proto_probe_ts = 0.0


def _probe_claude_trace(allowed_ip: str, timeout_sec: int = 6) -> bool:
    try:
        res = subprocess.run(
            [
                "/usr/bin/curl",
                "-x",
                f"socks5h://127.0.0.1:{PROXY_PORT}",
                "-fsSL",
                "--max-time",
                str(timeout_sec),
                "https://claude.ai/cdn-cgi/trace",
            ],
            capture_output=True,
            text=True,
            timeout=timeout_sec + 2,
        )
        return res.returncode == 0 and f"ip={allowed_ip}" in res.stdout
    except Exception:
        return False


def _build_http_socks_outbound(proto: str, addr: str, port: int, usr: str, pwd: str, stream_settings, mux) -> dict:
    server = {"address": addr, "port": int(port)}
    if usr or pwd:
        u_item = {"user": usr, "pass": pwd, "level": 0} if proto == "socks" else {"user": usr, "pass": pwd}
        server["users"] = [u_item]
    ob = {
        "tag": "proxy",
        "protocol": proto,
        "settings": {"servers": [server]},
    }
    if stream_settings:
        ob["streamSettings"] = stream_settings
    if mux:
        ob["mux"] = mux
    return ob


def _xray_replace_proxy_outbound(outbound_obj: dict) -> bool:
    refresh_xray_runtime()
    tmp_p = os.path.join(GUARD_DIR, "proto_swap_tmp.json")
    try:
        with open(tmp_p, "w", encoding="utf-8") as f:
            json.dump({"outbounds": [outbound_obj]}, f)
        os.chmod(tmp_p, 0o600)
        subprocess.run(
            [XRAY_BIN, "api", "rmo", f"--server={XRAY_API_SERVER}", "-t", "2", "proxy"],
            env=XRAY_ENV,
            capture_output=True,
            timeout=3,
        )
        r_add = subprocess.run(
            [XRAY_BIN, "api", "ado", f"--server={XRAY_API_SERVER}", "-t", "2", tmp_p],
            env=XRAY_ENV,
            capture_output=True,
            text=True,
            timeout=3,
        )
        return r_add.returncode == 0
    except Exception as e:
        log(f"WARN: _xray_replace_proxy_outbound failed: {e}")
        return False
    finally:
        try:
            if os.path.exists(tmp_p):
                os.remove(tmp_p)
        except OSError:
            pass


def auto_heal_residential_protocol(allowed_ip: str, entering: bool) -> None:
    """
    If IP, port, username, and password are unchanged on the residential server,
    automatically detects HTTP <-> SOCKS5 protocol flips when entering the residential
    node and hot-swaps Xray's `proxy` outbound in memory via HandlerService + syncs guiNDB.db.
    """
    global _last_proto_ok_ts, _last_proto_probe_ts
    if not entering:
        return
    now = time.time()
    if now - _last_proto_probe_ts < 15.0:
        return

    _last_proto_probe_ts = now
    # Two-attempt check with 11s timeout so 2-hop cold-start (~6.5s) never triggers false swaps
    if _probe_claude_trace(allowed_ip, timeout_sec=11) or _probe_claude_trace(allowed_ip, timeout_sec=11):
        _last_proto_ok_ts = time.time()
        return

    # Inspect live Xray `proxy` outbound protocol
    refresh_xray_runtime()
    try:
        r_lso = subprocess.run(
            [XRAY_BIN, "api", "lso", f"--server={XRAY_API_SERVER}", "-t", "2"],
            env=XRAY_ENV,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if r_lso.returncode != 0:
            return
        lso_data = json.loads(r_lso.stdout)
        cur_typed = ""
        for ob in lso_data.get("outbounds") or []:
            if ob.get("tag") == "proxy":
                cur_typed = (ob.get("proxySettings") or {}).get("_TypedMessage_", "")
                break
    except Exception:
        return

    if "xray.proxy.socks.ClientConfig" in cur_typed:
        cur_proto, alt_proto, alt_ctype, alt_label = "socks", "http", 10, "HTTP"
    elif "xray.proxy.http.ClientConfig" in cur_typed:
        cur_proto, alt_proto, alt_ctype, alt_label = "http", "socks", 4, "SOCKS5"
    else:
        return

    # Read credentials from guiNDB.db and streamSettings (dialerProxy chain) from config.json
    res_index_id, _ = load_channel_config()
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=1.5)
        row = conn.execute(
            "SELECT Address, Port, Username, Password FROM ProfileItem WHERE IndexId = ?",
            (res_index_id,),
        ).fetchone()
        conn.close()
        if not row or not row[0] or not row[1]:
            return
        addr, port, usr, pwd = str(row[0]).strip(), int(row[1]), str(row[2] or ""), str(row[3] or "")
    except Exception:
        return

    stream_settings = None
    mux = None
    try:
        with open(LIVE_CFG_PATH, "r", encoding="utf-8") as f:
            live_cfg = json.load(f)
        for ob in live_cfg.get("outbounds") or []:
            if isinstance(ob, dict) and ob.get("tag") == "proxy":
                stream_settings = ob.get("streamSettings")
                mux = ob.get("mux")
                break
    except Exception:
        pass

    orig_ob = _build_http_socks_outbound(cur_proto, addr, port, usr, pwd, stream_settings, mux)
    alt_ob = _build_http_socks_outbound(alt_proto, addr, port, usr, pwd, stream_settings, mux)

    log(f"PROTO_HEAL: Residential trace failed on {cur_proto.upper()}, probing {alt_label} hot-swap...")
    if not _xray_replace_proxy_outbound(alt_ob):
        return

    if _probe_claude_trace(allowed_ip, timeout_sec=11):
        _last_proto_ok_ts = time.time()
        try:
            wconn = sqlite3.connect(DB_PATH, timeout=2.5)
            wconn.execute(
                "UPDATE ProfileItem SET ConfigType = ? WHERE IndexId = ?",
                (alt_ctype, res_index_id),
            )
            wconn.commit()
            wconn.close()
        except Exception as e:
            log(f"WARN: PROTO_HEAL SQLite sync failed: {e}")
        log(f"PROTO_HEAL: Auto-adapted residential outbound {cur_proto.upper()} -> {alt_label} and synced guiNDB.db!")
        notify_user(
            "住宅节点协议已自动适配",
            f"检测到住宅服务端协议切换为 {alt_label}，已毫秒级自动热切换生效，无需手动修改。",
        )
    else:
        _xray_replace_proxy_outbound(orig_ob)
        log(f"PROTO_HEAL: {alt_label} also unreachable (transient network issue), restored {cur_proto.upper()}.")


def check_boot_xray_handoff() -> bool:
    """
    If boot_xray.pid is active and v2rayN touches kill_as_sudo.sh, modifies config.json,
    or exits, immediately terminate boot_xray so v2rayN owns ports 10808/10899 cleanly.
    Returns True if a handoff just occurred.
    """
    pid, meta = read_boot_pid()
    if not pid or not meta:
        return False

    if not is_v2rayn_running():
        kill_boot_xray("v2rayN exited")
        return True

    cur_kill = get_stat_ns(KILL_SH_PATH)
    old_kill = tuple(meta["kill_stat"]) if meta.get("kill_stat") else None
    if cur_kill != old_kill:
        kill_boot_xray("kill_as_sudo.sh touched by v2rayN")
        return True

    cur_cfg = get_stat_ns(LIVE_CFG_PATH)
    old_cfg = tuple(meta["cfg_stat"]) if meta.get("cfg_stat") else None
    if cur_cfg != old_cfg:
        kill_boot_xray("config.json updated by v2rayN")
        return True

    return False


_last_cli_ide_guard_ts = 0.0


def enforce_claude_code_ide_guard(check_naked_procs: bool = True) -> None:
    """
    Ensures standalone `claude` CLI entrypoints, `~/.claude/settings.json`, and any
    installed VS Code / Cursor / Windsurf / Trae `anthropic.claude-code` IDE extension
    always remain locked inside `claude_cli_sandbox.sh` (`claude_code_ide.sb` + 127.0.0.1:10808).
    """
    global _last_cli_ide_guard_ts
    now = time.time()
    if now - _last_cli_ide_guard_ts < 8.0:
        return
    _last_cli_ide_guard_ts = now

    if not os.path.exists(CLI_SANDBOX_WRAPPER) or not os.path.exists(IDE_SEATBELT_PATH):
        return

    # 1. Self-heal `claude` CLI symlinks if overwritten by `claude update` or `npm i -g`
    for link_path in (os.path.join(HOME, ".local/bin/claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude"):
        parent_d = os.path.dirname(link_path)
        if not os.path.isdir(parent_d):
            continue
        try:
            if os.path.lexists(link_path):
                if os.path.realpath(link_path) != os.path.realpath(CLI_SANDBOX_WRAPPER):
                    # Preserve any newly downloaded binary if claude update wrote a file directly
                    if not os.path.islink(link_path) and os.path.isfile(link_path) and os.path.getsize(link_path) > 1024 * 1024:
                        ver_dir = os.path.join(HOME, ".local/share/claude/versions")
                        os.makedirs(ver_dir, mode=0o755, exist_ok=True)
                        dst_bin = os.path.join(ver_dir, f"updated-{int(now)}")
                        os.replace(link_path, dst_bin)
                        os.chmod(dst_bin, 0o755)
                    tmp_link = link_path + ".guardtmp"
                    try:
                        os.remove(tmp_link)
                    except OSError:
                        pass
                    os.symlink(CLI_SANDBOX_WRAPPER, tmp_link)
                    os.replace(tmp_link, link_path)
                    log(f"IDE_GUARD: Restored XNU sandbox wrapper symlink at {link_path}")
        except OSError as e:
            log(f"WARN: IDE_GUARD symlink heal skipped for {link_path}: {e}")

    # 2. Keep ~/.claude/settings.json locked to 127.0.0.1:10808 + telemetry disabled
    required_env = {
        "HTTP_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
        "HTTPS_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
        "NO_PROXY": "localhost,127.0.0.1,::1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_ATTRIBUTION_HEADER": "0",
        "CLAUDE_CODE_DISABLE_TERMINAL_TITLE": "1",
    }
    try:
        claude_dir = os.path.dirname(CLAUDE_CODE_SETTINGS_PATH)
        os.makedirs(claude_dir, mode=0o700, exist_ok=True)
        cfg_obj = {}
        if os.path.exists(CLAUDE_CODE_SETTINGS_PATH):
            try:
                with open(CLAUDE_CODE_SETTINGS_PATH, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    cfg_obj = loaded
            except Exception:
                cfg_obj = {}
        env_obj = cfg_obj.get("env")
        if not isinstance(env_obj, dict):
            env_obj = {}
        changed = False
        for k, v in required_env.items():
            if env_obj.get(k) != v:
                env_obj[k] = v
                changed = True
        if changed or not os.path.exists(CLAUDE_CODE_SETTINGS_PATH):
            cfg_obj["env"] = env_obj
            if "permissions" not in cfg_obj:
                cfg_obj["permissions"] = {"defaultMode": "plan"}
            tmp_s = CLAUDE_CODE_SETTINGS_PATH + ".guardtmp"
            with open(tmp_s, "w", encoding="utf-8") as f:
                json.dump(cfg_obj, f, indent=2, ensure_ascii=False)
            os.chmod(tmp_s, 0o600)
            os.replace(tmp_s, CLAUDE_CODE_SETTINGS_PATH)
            log("IDE_GUARD: Enforced 127.0.0.1:10808 proxy & anti-telemetry in ~/.claude/settings.json")
    except Exception as e:
        log(f"WARN: IDE_GUARD settings.json check failed: {e}")

    # 3. Auto-inject claudeCode.claudeProcessWrapper into external IDEs that have anthropic.claude-code installed
    ide_targets = [
        (os.path.join(HOME, ".vscode/extensions"), os.path.join(HOME, "Library/Application Support/Code/User/settings.json")),
        (os.path.join(HOME, ".cursor/extensions"), os.path.join(HOME, "Library/Application Support/Cursor/User/settings.json")),
        (os.path.join(HOME, ".windsurf/extensions"), os.path.join(HOME, "Library/Application Support/Windsurf/User/settings.json")),
        (os.path.join(HOME, ".trae/extensions"), os.path.join(HOME, "Library/Application Support/Trae/User/settings.json")),
    ]
    for ext_root, ide_settings in ide_targets:
        if not os.path.isdir(ext_root):
            continue
        try:
            has_cc_ext = any(name.startswith("anthropic.claude-code") for name in os.listdir(ext_root))
        except OSError:
            has_cc_ext = False
        if not has_cc_ext:
            continue
        try:
            os.makedirs(os.path.dirname(ide_settings), mode=0o755, exist_ok=True)
            ide_obj = {}
            if os.path.exists(ide_settings):
                with open(ide_settings, "r", encoding="utf-8") as f:
                    ide_obj = json.load(f)
            if isinstance(ide_obj, dict) and ide_obj.get("claudeCode.claudeProcessWrapper") != CLI_SANDBOX_WRAPPER:
                ide_obj["claudeCode.claudeProcessWrapper"] = CLI_SANDBOX_WRAPPER
                tmp_ide = ide_settings + ".guardtmp"
                with open(tmp_ide, "w", encoding="utf-8") as f:
                    json.dump(ide_obj, f, indent=2, ensure_ascii=False)
                os.replace(tmp_ide, ide_settings)
                log(f"IDE_GUARD: Bound claudeCode.claudeProcessWrapper in {ide_settings}")
        except Exception as e:
            log(f"WARN: Could not auto-bind claudeProcessWrapper in {ide_settings}: {e}")

    # 4. Detect & terminate any naked `anthropic.claude-code` IDE extension binary running outside sandbox-exec
    if not check_naked_procs:
        return
    try:
        res = subprocess.run(
            ["/bin/ps", "-ax", "-o", "pid=,ppid=,comm=,args="],
            capture_output=True,
            text=True,
            timeout=2,
        )
        pid_to_args = {}
        rows = []
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) == 4 and parts[0].isdigit() and parts[1].isdigit():
                p_id, pp_id, comm, a_str = int(parts[0]), int(parts[1]), parts[2], parts[3]
                pid_to_args[p_id] = a_str
                rows.append((p_id, pp_id, comm, a_str))
        naked_ext_pids = []
        for p_id, pp_id, comm, a_str in rows:
            is_ext_claude_bin = (
                "anthropic.claude-code" in a_str
                and (os.path.basename(comm) == "claude" or "/native-binary/claude" in a_str)
            )
            if is_ext_claude_bin and "sandbox-exec" not in a_str and "claude_cli_sandbox.sh" not in a_str:
                parent_args = pid_to_args.get(pp_id, "")
                if "sandbox-exec" not in parent_args and "claude_code_ide.sb" not in parent_args and "claude_desktop.sb" not in parent_args:
                    naked_ext_pids.append(p_id)
        if naked_ext_pids:
            for p_id in naked_ext_pids:
                try:
                    os.kill(p_id, signal.SIGTERM)
                except OSError:
                    pass
            log(f"IDE_GUARD: Terminated naked IDE extension Claude process(es) PIDs={naked_ext_pids}")
            notify_user(
                "已拦截未沙盒化的 IDE Claude 插件进程",
                "检测到外部 IDE 直接拉起裸 Claude Code 内核，已自动注入 XNU 隐私沙盒配置并重置连接。",
            )
    except Exception:
        pass


_last_tmpl_sync_ts = 0.0


def enforce_policy(last_state) -> tuple:
    global _last_tmpl_sync_ts
    if check_boot_xray_handoff():
        time.sleep(0.35)

    allowed_ip = get_allowed_residential_ip()
    api_up = port_open(PROXY_HOST_ADDR, XRAY_API_PORT)
    proxy_up = True if api_up else port_open(PROXY_HOST_ADDR, PROXY_PORT)

    if proxy_up and not api_up:
        now = time.time()
        if now - _last_tmpl_sync_ts > 10.0:
            _last_tmpl_sync_ts = now
            ensure_v2rayn_routing_template()
        bootstrap_xray_if_needed()
        api_up = port_open(PROXY_HOST_ADDR, XRAY_API_PORT)
        proxy_up = True if api_up else port_open(PROXY_HOST_ADDR, PROXY_PORT)

    proxy_host = get_active_proxy_outbound_host() if proxy_up else ""
    is_residential = bool(allowed_ip and proxy_up and proxy_host == allowed_ip)

    if is_residential:
        entering = last_state != (True, proxy_host)
        if api_up:
            has_lock = xray_has_lockout_rule()
            if has_lock is True:
                xray_unlock_claude()
        if entering:
            log(f"STATE -> RESIDENTIAL ACTIVE ({mask_ip(proxy_host)})")
            write_status(True, proxy_host)
        if api_up:
            auto_heal_residential_protocol(allowed_ip, entering=entering)
        apply_sandboxed_shipit_update()
        enforce_sandboxed_claude_desktop()
        enforce_claude_code_ide_guard(check_naked_procs=True)
        return (True, proxy_host)
    else:
        reason = "代理已关闭" if not proxy_up else f"当前出口节点为 {mask_ip(proxy_host)}"
        terminate_claude_sessions(reason)
        enforce_claude_code_ide_guard(check_naked_procs=False)
        if api_up:
            has_lock = xray_has_lockout_rule()
            if has_lock is False:
                xray_lock_claude()
        if last_state != (False, proxy_host):
            log(f"STATE -> LOCKED ({reason})")
            write_status(False, proxy_host)
        return (False, proxy_host)


def open_watch_fds(kq):
    watched = {}
    flags = (
        select.KQ_NOTE_WRITE
        | select.KQ_NOTE_ATTRIB
        | select.KQ_NOTE_DELETE
        | select.KQ_NOTE_RENAME
    )
    os.makedirs(SHIPIT_CACHE_DIR, mode=0o755, exist_ok=True)
    for path in (BIN_DIR, LIVE_CFG_PATH, KILL_SH_PATH, SHIPIT_CACHE_DIR, CHANNEL_CFG_PATH):
        if os.path.exists(path):
            try:
                fd = os.open(path, getattr(os, "O_EVTONLY", 0x8000))
                ev = select.kevent(
                    fd,
                    filter=select.KQ_FILTER_VNODE,
                    flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                    fflags=flags,
                )
                kq.control([ev], 0, 0)
                watched[fd] = path
            except OSError:
                pass
    return watched


def close_watch_fds(watched):
    for fd in list(watched.keys()):
        try:
            os.close(fd)
        except OSError:
            pass
    watched.clear()



def ensure_v2rayn_routing_template(force_update_dns: bool = False) -> None:
    if not os.path.exists(DB_PATH) or not os.path.exists(LOCKED_RULES_PATH):
        return
    try:
        import re
        with open(LOCKED_RULES_PATH, "r", encoding="utf-8") as f:
            locked = json.load(f)
        conn = sqlite3.connect(DB_PATH, timeout=2.5)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(FullConfigTemplateItem)").fetchall()}
        if not cols or "Config" not in cols or "CoreType" not in cols:
            conn.close()
            return
        row = conn.execute("SELECT Config, Enabled FROM FullConfigTemplateItem WHERE CoreType = 2 LIMIT 1").fetchone()
        if (
            not force_update_dns
            and row
            and row[0]
            and row[1] == 1
            and "claude-lockout" in str(row[0])
            and "127.0.0.1:10899" in str(row[0])
        ):
            conn.close()
            return
        addrs = [
            r[0].strip()
            for r in conn.execute("SELECT DISTINCT Address FROM ProfileItem WHERE Address IS NOT NULL AND Address != ''").fetchall()
            if r and r[0]
        ]
        srv_domains = sorted({a for a in addrs if not re.match(r"^[0-9.]+$", a) and ":" not in a and "." in a})
        dns_servers = [{"address": "119.29.29.29", "domains": ["full:cloudflare-dns.com"], "skipFallback": True}]
        if srv_domains:
            dns_servers.append({"address": "119.29.29.29", "domains": srv_domains, "skipFallback": True, "tag": "direct-dns-1"})
        dns_servers.append({"address": "119.29.29.29", "domains": ["geosite:private", "geosite:cn"], "skipFallback": True, "tag": "direct-dns-3"})
        dns_servers.append("https://cloudflare-dns.com/dns-query")
        tmpl = {
            "log": {"loglevel": "warning"},
            "api": {"tag": "api", "listen": XRAY_API_SERVER, "services": ["RoutingService", "HandlerService"]},
            "dns": {
                "hosts": {
                    "dns.google": ["8.8.8.8", "8.8.4.4"],
                    "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
                    "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
                    "cloudflare-dns.com": ["104.16.249.249", "104.16.248.249"]
                },
                "servers": dns_servers,
                "tag": "dns-module"
            },
            "inbounds": [{
                "tag": "socks",
                "port": PROXY_PORT,
                "listen": "127.0.0.1",
                "protocol": "mixed",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
                "settings": {"auth": "noauth", "udp": True, "allowTransparent": False}
            }],
            "outbounds": [],
            "routing": locked["routing"]
        }
        cfg_json = json.dumps(tmpl, indent=2, ensure_ascii=False)
        if row:
            upd_pairs = [("Enabled", 1), ("Config", cfg_json)]
            if "AddProxyOnly" in cols:
                upd_pairs.append(("AddProxyOnly", 0))
            set_sql = ", ".join(f"{k} = ?" for k, _ in upd_pairs)
            conn.execute(f"UPDATE FullConfigTemplateItem SET {set_sql} WHERE CoreType = 2", [v for _, v in upd_pairs])
        else:
            candidate_vals = {
                "Id": str(int(time.time() * 1_000_000_000)),
                "Remarks": "V2ray",
                "CoreType": 2,
                "Enabled": 1,
                "AddProxyOnly": 0,
                "ProxyDetour": "",
                "Config": cfg_json,
                "TunConfig": "",
                "TunEnabled": 0,
                "CustomSystemProxyPac": "",
            }
            ins_cols = [k for k in candidate_vals.keys() if k in cols]
            placeholders = ", ".join("?" for _ in ins_cols)
            conn.execute(
                f"INSERT INTO FullConfigTemplateItem ({', '.join(ins_cols)}) VALUES ({placeholders})",
                [candidate_vals[k] for k in ins_cols],
            )
        conn.commit()
        conn.close()

        # When v2rayN is stopped (or explicit --init-v2rayn-template), also ensure guiNConfig.json maps SOCKS/HTTP to CoreType=2 (Xray)
        if os.path.exists(GUI_CFG_PATH) and (force_update_dns or not is_v2rayn_running()):
            try:
                with open(GUI_CFG_PATH, "r", encoding="utf-8") as gf:
                    gobj = json.load(gf)
                if isinstance(gobj, dict):
                    ct_list = gobj.get("CoreTypeItem")
                    if not isinstance(ct_list, list):
                        ct_list = []
                    seen_ct = set()
                    changed_g = False
                    for item in ct_list:
                        if isinstance(item, dict) and item.get("ConfigType") in (4, 10):
                            seen_ct.add(item["ConfigType"])
                            if item.get("CoreType") != 2:
                                item["CoreType"] = 2
                                changed_g = True
                    for req_ct in (4, 10):
                        if req_ct not in seen_ct:
                            ct_list.append({"ConfigType": req_ct, "CoreType": 2})
                            changed_g = True
                    if changed_g:
                        gobj["CoreTypeItem"] = ct_list
                        tmp_g = GUI_CFG_PATH + ".guardtmp"
                        with open(tmp_g, "w", encoding="utf-8") as gf:
                            json.dump(gobj, gf, indent=2, ensure_ascii=False)
                        os.replace(tmp_g, GUI_CFG_PATH)
            except Exception:
                pass

        log("BOOTSTRAP: Configured v2rayN Xray FullConfigTemplateItem (10899 API + claude-lockout).")
    except Exception as e:
        log(f"WARN: ensure_v2rayn_routing_template skipped: {e}")


def main() -> None:
    os.makedirs(GUARD_DIR, mode=0o700, exist_ok=True)
    if "--init-v2rayn-template" in sys.argv:
        ensure_v2rayn_routing_template(force_update_dns=True)
        return
    log("=== claude-ip-guard daemon starting ===")

    running = True

    def handle_sig(signum, _frame):
        nonlocal running
        log(f"Received signal {signum}, exiting daemon loop.")
        running = False

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    ensure_v2rayn_routing_template()
    last_state = None
    last_state = enforce_policy(last_state)

    kq = select.kqueue()
    watched = open_watch_fds(kq)

    try:
        while running:
            events = kq.control(None, 8, 1.5)
            need_reopen = False
            for ev in events:
                if ev.fflags & (select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_WRITE):
                    need_reopen = True
            last_state = enforce_policy(last_state)
            if need_reopen or len(watched) < 3:
                close_watch_fds(watched)
                watched = open_watch_fds(kq)
    finally:
        close_watch_fds(watched)
        kq.close()


if __name__ == "__main__":
    main()
