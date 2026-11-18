#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 专属通道 · 守护进程（mihomo 版）
=====================================

这是原版 `claude_ip_guard.py`（1421 行 / 34 个函数）的 **1:1 移植**：

  · `_upstream_guard.py` 是原版文件的逐字节拷贝，34 个函数一个字没改；
  · 本文件只做「接缝替换」：把 6 个 v2rayN / Xray 数据源换成 mihomo，
    再补 4 个原版有、mihomo 没有的运行时钩子（锁死、路由模板检查等）。

原版状态机（enforce_policy）原封不动：

    allowed_ip = 绑定的唯一放行住宅身份
    proxy_host = 当前节点身份
    is_residential = allowed_ip and proxy_up and proxy_host == allowed_ip
    ├─ True  → 解锁（xray rmrules）→ 进态写 status.json → 三个 enforce
    └─ False → 杀会话 → 锁死（xray addrules）→ 进态写 status.json

mihomo 侧的等价物：
    v2rayN sqlite ProfileItem.Address  → config.json 的 `bound_node`
    xray outbound proxy address        → mihomo `GET /proxies/<group>` 的 `now`
    xray API 10899 增删规则            → 写/删 `lock.flag`（10808 桥逐连接检查）

用法:
    python3 claude_ip_guard.py              # 常驻
    python3 claude_ip_guard.py --once       # 跑一轮打印结果就退出（调试）
    CLAUDE_GUARD_DRYRUN=1 python3 ...       # 只判定不杀进程（测试用）
"""

import importlib.util
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_ENGINE_CANDIDATES = [
    os.path.abspath(os.path.join(HERE, "..")),
    os.path.abspath(os.path.join(HERE, "..", "engine")),
    os.path.expanduser("~/.local/share/claude-channel/engine"),
    os.path.expanduser("~/.config/alma/skills/claude-channel"),
]
for _cand in reversed(_ENGINE_CANDIDATES):
    if os.path.isfile(os.path.join(_cand, "channel.py")) and _cand not in sys.path:
        sys.path.insert(0, _cand)
import channel as core  # noqa: E402  mihomo 引擎（核验 / 组状态 / 状态文件）

# ── 目录（原版用 ~/.local/share/claude-ip-guard，这里与 channel.py 合并）──────
GUARD_DIR = os.path.expanduser("~/.local/share/claude-channel")
CFG_PATH = os.path.expanduser("~/.config/alma/claude-channel/config.json")
ORIGINALS_DIR = os.path.join(GUARD_DIR, "originals")
LOCK_FLAG = os.path.join(GUARD_DIR, "lock.flag")
DRY_RUN = os.environ.get("CLAUDE_GUARD_DRYRUN") == "1"


def _load_upstream():
    path = os.path.join(HERE, "_upstream_guard.py")
    spec = importlib.util.spec_from_file_location("upstream_guard", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


up = _load_upstream()


# ── 1. 路径接缝 ────────────────────────────────────────────────────────────
def _patch_paths():
    up.GUARD_DIR = GUARD_DIR
    up.CHANNEL_CFG_PATH = os.path.join(GUARD_DIR, "channel_config.json")
    up.LOCKED_RULES_PATH = os.path.join(GUARD_DIR, "locked_rules.json")
    up.SEATBELT_PROFILE_PATH = os.path.join(GUARD_DIR, "claude_desktop.sb")
    up.IDE_SEATBELT_PATH = os.path.join(GUARD_DIR, "claude_code_ide.sb")
    up.CLI_SANDBOX_WRAPPER = os.path.join(GUARD_DIR, "claude_cli_sandbox.sh")
    up.UPDATER_SEATBELT_PATH = os.path.join(GUARD_DIR, "claude_updater.sb")
    up.STATUS_PATH = os.path.join(GUARD_DIR, "status.json")
    up.LOG_PATH = os.path.join(GUARD_DIR, "guard.log")
    up.ALLOWED_IP_CACHE = os.path.join(GUARD_DIR, "allowed_ip.txt")
    up.BOOT_PID_PATH = os.path.join(GUARD_DIR, "boot_xray.pid")
    up.BOOT_META_PATH = os.path.join(GUARD_DIR, "boot_xray_meta.json")
    up.CODING_WORKSPACE_DIR = os.path.expanduser("~/ClaudeWorkspace")
    # 原版靠 10899（Xray API）判断「控制面在不在」，并在 api_up 时才增删规则。
    # mihomo 没有 10899，控制面就是我们的 10808 桥 —— 指过去，锁/解锁才会真正落盘。
    up.XRAY_API_PORT = 10808


# ── 2. 配置读写（bound_node 是原版「唯一放行住宅节点」的等价物）──────────────
def read_cfg():
    try:
        with open(CFG_PATH, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def write_cfg(cfg):
    tmp = CFG_PATH + ".tmp"
    os.makedirs(os.path.dirname(CFG_PATH), exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CFG_PATH)


def sync_wrapper_config(cfg):
    """包装器内嵌的 python 要读 channel_config.json（target_timezone）。"""
    try:
        obj = {
            "residential_index_id": cfg.get("bound_node", ""),
            "bound_ip": cfg.get("bound_ip", ""),
            "target_timezone": cfg.get("tz", "America/New_York"),
        }
        path = os.path.join(GUARD_DIR, "channel_config.json")
        os.makedirs(GUARD_DIR, exist_ok=True)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(path + ".tmp", path)
    except Exception as e:
        up.log(f"WARN: sync channel_config.json failed: {e}")


# ── 3. 六个数据源接缝 ──────────────────────────────────────────────────────
def get_allowed_residential_ip():
    """原版：读 v2rayN sqlite 里绑定的住宅 IP。这里：读 bound_node。"""
    cfg = read_cfg()
    node = str(cfg.get("bound_node") or "").strip()
    if node:
        return node
    # 首次运行：自动绑定当前节点，避免「没绑定=锁死=杀会话」这种惊吓
    try:
        cur = core.group_now(core.load_cfg())
    except Exception:
        cur = ""
    if cur:
        cfg["bound_node"] = cur
        write_cfg(cfg)
        up.log(f"BOOTSTRAP: 首次运行，自动绑定当前节点「{cur}」")
        return cur
    return ""


def get_active_proxy_outbound_host():
    """原版：读 xray config.json 里 outbound proxy 的 address。这里：mihomo 组当前节点。"""
    try:
        return core.group_now(core.load_cfg()) or ""
    except Exception as e:
        up.log(f"WARN: 读 mihomo 组状态失败: {e}")
        return ""


def is_v2rayn_running():
    """mihomo 常驻由 Clash Party 管；能读到 API 就算活着。"""
    try:
        core.api_get(core.load_cfg(), "/version")
        return True
    except Exception:
        return False


def xray_has_lockout_rule():
    return os.path.exists(LOCK_FLAG)


def xray_unlock_claude():
    try:
        if os.path.exists(LOCK_FLAG):
            os.remove(LOCK_FLAG)
        return True
    except OSError as e:
        up.log(f"WARN: 解除锁死失败: {e}")
        return False


def xray_lock_claude():
    try:
        os.makedirs(GUARD_DIR, exist_ok=True)
        with open(LOCK_FLAG, "w", encoding="utf-8") as f:
            f.write(f"当前不是绑定的住宅节点（{up.mask_ip(get_active_proxy_outbound_host())}）")
        return True
    except OSError as e:
        up.log(f"WARN: 写入 lock.flag 失败: {e}")
        return False


# ── 4. 删除 / 空实现（原版有、mihomo 无）────────────────────────────────────
def _noop(*_a, **_k):
    return None


def _never():
    return False


def _probe_claude_trace(allowed_ip, timeout_sec=6):
    """原版：curl 10808 打 claude.ai/cdn-cgi/trace 并要求 ip == allowed_ip。
    这里身份是节点名，IP 会轮换，所以交给引擎做「节点 + loc=US」双重核验。"""
    try:
        return bool(core.verify(core.load_cfg()).get("ok"))
    except Exception:
        return False


def _mask(ip_str):
    """上游 mask_ip 假定输入是 IPv4；节点名会带点，直接原样返回。"""
    if not ip_str:
        return "<none>"
    if ":" in ip_str or any(ch not in "0123456789." for ch in ip_str):
        return ip_str if len(ip_str) <= 28 else ip_str[:25] + "…"
    return up.__dict__["_MASK_ORIG"](ip_str)


# ── 5. 会话处置：保留原版逻辑，测试时只判定不动手 ───────────────────────────
def _wrap_terminate():
    orig = up.terminate_claude_sessions

    def wrapped(reason):
        if DRY_RUN:
            up.log(f"[DRYRUN] 本应终止 Claude 会话（{reason}），已跳过")
            return 0
        return orig(reason)

    up.terminate_claude_sessions = wrapped


def _remember_original_claude():
    """把接管前的 claude 真实路径记下来，包装器靠它找二进制。"""
    try:
        os.makedirs(ORIGINALS_DIR, mode=0o700, exist_ok=True)
        record = os.path.join(ORIGINALS_DIR, "claude")
        if os.path.exists(record) and os.path.getsize(record) > 0:
            return
        wrapper_real = os.path.realpath(up.CLI_SANDBOX_WRAPPER)
        for link in ("/opt/homebrew/bin/claude", os.path.expanduser("~/.local/bin/claude"),
                     "/usr/local/bin/claude"):
            if not os.path.lexists(link):
                continue
            real = os.path.realpath(link)
            if real == wrapper_real:
                continue
            if os.path.isfile(real) and os.access(real, os.X_OK):
                with open(record, "w", encoding="utf-8") as f:
                    f.write(real)
                os.chmod(record, 0o600)
                up.log(f"ORIGINAL: 记录 claude 真实路径 {real}")
                return
    except OSError as e:
        up.log(f"WARN: 记录 claude 原始路径失败: {e}")


def _wrap_ide_guard():
    orig = up.enforce_claude_code_ide_guard

    def wrapped(check_naked_procs=True):
        _remember_original_claude()
        return orig(check_naked_procs=check_naked_procs)

    up.enforce_claude_code_ide_guard = wrapped


def _wrap_shipit():
    orig = up.apply_sandboxed_shipit_update

    def wrapped():
        if not os.path.exists(up.CLAUDE_APP_BUNDLE):
            return None
        return orig()

    up.apply_sandboxed_shipit_update = wrapped


def apply_seams():
    _patch_paths()
    up._MASK_ORIG = up.mask_ip
    _write_profile = None  # 沙盒文件由 install 步骤铺好

    up.get_allowed_residential_ip = get_allowed_residential_ip
    up.get_active_proxy_outbound_host = get_active_proxy_outbound_host
    up.is_v2rayn_running = is_v2rayn_running
    up.xray_has_lockout_rule = xray_has_lockout_rule
    up.xray_unlock_claude = xray_unlock_claude
    up.xray_lock_claude = xray_lock_claude
    up.bootstrap_xray_if_needed = _noop
    up.check_boot_xray_handoff = _never
    up.ensure_v2rayn_routing_template = _noop
    up.auto_heal_residential_protocol = _noop
    up._probe_claude_trace = _probe_claude_trace
    up.mask_ip = _mask
    _wrap_terminate()
    _wrap_ide_guard()
    _wrap_shipit()
    return up


# ── 6. 主循环（原版是 kqueue 监听 v2rayN 文件；这里盯配置文件，1.5s 兜底轮询）──
def _watch_targets():
    return [CFG_PATH, os.path.join(GUARD_DIR, "channel_config.json")]


def _mtimes():
    out = []
    for p in _watch_targets():
        try:
            st = os.stat(p)
            out.append((st.st_mtime_ns, st.st_size))
        except OSError:
            out.append(None)
    return out


def main():
    mod = apply_seams()
    os.makedirs(GUARD_DIR, mode=0o700, exist_ok=True)
    os.makedirs(ORIGINALS_DIR, mode=0o700, exist_ok=True)

    once = "--once" in sys.argv
    mod.log(f"=== claude-ip-guard daemon starting (mihomo, dry_run={DRY_RUN}) ===")
    sync_wrapper_config(read_cfg())

    running = True

    def handle_sig(signum, _frame):
        nonlocal running
        mod.log(f"Received signal {signum}, exiting daemon loop.")
        running = False

    import signal
    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    last_state = mod.enforce_policy(None)
    node, host = mod.get_allowed_residential_ip(), mod.get_active_proxy_outbound_host()
    print(f"bound = {node or '<空>'}")
    print(f"active = {host or '<空>'}")
    print(f"state = {'RESIDENTIAL' if last_state[0] else 'LOCKED'}")
    print(f"lock.flag = {'存在' if os.path.exists(LOCK_FLAG) else '不存在'}")
    if once:
        return 0

    marks = _mtimes()
    while running:
        time.sleep(1.5)
        now = _mtimes()
        if now != marks:
            marks = now
            sync_wrapper_config(read_cfg())
        last_state = mod.enforce_policy(last_state)
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
