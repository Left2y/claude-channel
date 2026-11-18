#!/bin/sh
# Claude Code CLI & IDE Extension XNU Kernel Sandbox Wrapper
# Enforces Fail-Closed residential IP verification (127.0.0.1:10808) + claude_code_ide.sb

set -u

HOME_DIR="${HOME:-$(cd ~ 2>/dev/null && pwd)}"
GUARD_DIR="$HOME_DIR/.local/share/claude-channel"
SB_PROFILE="$GUARD_DIR/claude_code_ide.sb"
STATUS_FILE="$GUARD_DIR/status.json"
CFG_FILE="$GUARD_DIR/channel_config.json"
WORKSPACE_DIR="$HOME_DIR/ClaudeWorkspace"
VERSIONS_DIR="$HOME_DIR/.local/share/claude/versions"
SELF_PATH="$GUARD_DIR/claude_cli_sandbox.sh"

mkdir -p "$WORKSPACE_DIR" 2>/dev/null || true

# Safe Python3 resolver (never triggers macOS xcrun CommandLineTools modal dialog!)
PY_BIN=""
for cand in "/opt/homebrew/bin/python3" "/usr/local/bin/python3" "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"; do
  if [ -x "$cand" ]; then
    PY_BIN="$cand"
    break
  fi
done
if [ -z "$PY_BIN" ]; then
  if [ -x "/Library/Developer/CommandLineTools/usr/bin/python3" ] || [ -x "/Applications/Xcode.app/Contents/Developer/usr/bin/python3" ]; then
    PY_BIN="/usr/bin/python3"
  fi
fi

# 1. Resolve target binary (supports both PATH `claude <args>` and IDE `claudeProcessWrapper <bin> <args>`)
TARGET_BIN=""
if [ $# -ge 1 ] && [ -f "$1" ] && [ -x "$1" ]; then
  CAND_REAL="$(/bin/realpath "$1" 2>/dev/null || echo "$1")"
  if [ "$CAND_REAL" != "$SELF_PATH" ]; then
    case "$1" in
      */claude|*/claude.exe|*/claude-code*|*/versions/*)
        TARGET_BIN="$CAND_REAL"
        shift
        ;;
    esac
  fi
fi

# 1b. [mihomo 版修复] 原版只认 native installer 布局（~/.local/share/claude/versions），
#     npm 装的 claude 会「未找到可执行文件」。这里优先用接管时记录的真实路径。
if [ -z "$TARGET_BIN" ] && [ -s "$GUARD_DIR/originals/claude" ]; then
  ORIG_BIN="$(/bin/cat "$GUARD_DIR/originals/claude" 2>/dev/null)"
  if [ -n "$ORIG_BIN" ] && [ -x "$ORIG_BIN" ]; then
    TARGET_BIN="$ORIG_BIN"
  fi
fi
if [ -z "$TARGET_BIN" ]; then
  for cand in "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe" \
              "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"; do
    if [ -x "$cand" ]; then TARGET_BIN="$cand"; break; fi
  done
fi

if [ -z "$TARGET_BIN" ]; then
  if [ -d "$VERSIONS_DIR" ]; then
    LATEST_VER="$(/bin/ls -1 "$VERSIONS_DIR" 2>/dev/null | /usr/bin/sort -V | /usr/bin/tail -n 1)"
    if [ -n "$LATEST_VER" ] && [ -x "$VERSIONS_DIR/$LATEST_VER" ]; then
      TARGET_BIN="$VERSIONS_DIR/$LATEST_VER"
    fi
  fi
fi

if [ -z "$TARGET_BIN" ] || [ ! -x "$TARGET_BIN" ]; then
  echo "⛔ [Claude 专属通道] 未找到可用的 Claude Code 原生可执行文件。" >&2
  echo "   已查: originals/claude / npm 全局 / $VERSIONS_DIR" >&2
  exit 1
fi

# 1c. 守护进程锁死时直接拒绝（比 status.json 更快生效）
if [ -f "$GUARD_DIR/lock.flag" ]; then
  echo "⛔ [Claude 专属通道] $(cat "$GUARD_DIR/lock.flag" 2>/dev/null || echo '通道已锁死')" >&2
  echo "   请把 mihomo 的 Claude 策略组切回绑定的住宅节点后重试。" >&2
  exit 1
fi

# 2. If ALREADY inside XNU Seatbelt (e.g. spawned by Claude Desktop Cowork inside claude_desktop.sb),
#    do NOT call nested sandbox-exec (XNU forbids nested sandbox_init); exec directly with clean env.
if [ "${CLAUDE_XNU_SANDBOXED:-0}" = "1" ] || [ ! -r "/Library/Preferences/SystemConfiguration/preferences.plist" ]; then
  export CLAUDE_XNU_SANDBOXED="1"
  export LANG="en_US.UTF-8"
  export LC_ALL="en_US.UTF-8"
  export GIT_CONFIG_GLOBAL="$WORKSPACE_DIR/.gitconfig"
  export HTTP_PROXY="http://127.0.0.1:10808"
  export HTTPS_PROXY="http://127.0.0.1:10808"
  export ALL_PROXY="socks5h://127.0.0.1:10808"
  export NO_PROXY="localhost,127.0.0.1,::1"
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"
  export CLAUDE_CODE_ATTRIBUTION_HEADER="0"
  exec "$TARGET_BIN" "$@"
fi

# 3. Allow pure offline `--version` / `-v` / `--help` / `-h` probes (used by IDEs on startup) inside sandbox
IS_META_ONLY="0"
if [ $# -eq 1 ]; then
  case "$1" in
    --version|-v|--help|-h)
      IS_META_ONLY="1"
      ;;
  esac
fi

# 4. Pre-launch Fail-Closed Residential IP & Port 10808 Verification + sandbox parameter extraction
if [ -n "$PY_BIN" ]; then
  EVAL_OUT="$("$PY_BIN" - "$STATUS_FILE" "$CFG_FILE" "$WORKSPACE_DIR" "$TARGET_BIN" "$IS_META_ONLY" <<'PY'
import glob
import json
import os
import shlex
import socket
import sys

status_file, cfg_file, workspace_dir, target_bin, is_meta = sys.argv[1:6]
home = os.path.expanduser("~")

tz = "America/New_York"
try:
    with open(cfg_file, "r", encoding="utf-8") as f:
        val = str(json.load(f).get("target_timezone") or "").strip()
        if val:
            tz = val
except Exception:
    pass

if is_meta != "1":
    unlocked = False
    try:
        with open(status_file, "r", encoding="utf-8") as f:
            unlocked = bool(json.load(f).get("unlocked"))
    except Exception:
        unlocked = False

    port_ok = False
    try:
        with socket.create_connection(("127.0.0.1", 10808), timeout=0.4):
            port_ok = True
    except OSError:
        port_ok = False

    if not (unlocked and port_ok):
        print("BLOCKED=1")
        sys.exit(0)

try:
    real_cwd = os.path.realpath(os.getcwd())
except Exception:
    real_cwd = workspace_dir

blocked_prefixes = (
    home + "/Desktop",
    home + "/Documents",
    home + "/Downloads",
    home + "/Library",
    home + "/Movies",
    home + "/Pictures",
    home + "/Music",
    home + "/.ssh",
    home + "/.gnupg",
    home + "/.aws",
    home + "/.local/share/claude-ip-guard",
)

relocated = "0"
project_dir = real_cwd
if real_cwd == home or any(real_cwd == p or real_cwd.startswith(p + "/") for p in blocked_prefixes):
    project_dir = workspace_dir
    relocated = "1"

def ancestor_chain(path_str: str):
    ancestors = []
    cur = path_str
    while cur and cur not in ("/", "/Users", home):
        ancestors.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    ancestors.reverse()
    while len(ancestors) < 3:
        ancestors.append(workspace_dir)
    return ancestors[:3]

p1, p2, p3 = ancestor_chain(project_dir)
ext_bin_dir = os.path.dirname(os.path.realpath(target_bin))
e1, e2, e3 = ancestor_chain(ext_bin_dir)

bad_ports = {7890, 7891, 7897, 6152, 6153, 1080, 1086, 1087, 8118, 8888, 9090, 2080, 20170, 20171}
ide_port = 10808

def valid_port(val):
    try:
        n = int(str(val).strip())
        if 1024 <= n <= 65535 and n not in bad_ports:
            return n
    except Exception:
        pass
    return None

env_p = valid_port(os.environ.get("CLAUDE_CODE_SSE_PORT", ""))
if env_p:
    ide_port = env_p
else:
    for lf in sorted(glob.glob(os.path.join(home, ".claude/ide/*.lock")), key=os.path.getmtime, reverse=True):
        base_p = valid_port(os.path.splitext(os.path.basename(lf))[0])
        if base_p:
            ide_port = base_p
            break

print("BLOCKED=0")
print(f"TARGET_TZ={shlex.quote(tz)}")
print(f"PROJECT_DIR={shlex.quote(project_dir)}")
print(f"RELOCATED={relocated}")
print(f"P1={shlex.quote(p1)}")
print(f"P2={shlex.quote(p2)}")
print(f"P3={shlex.quote(p3)}")
print(f"EXT_BIN_DIR={shlex.quote(ext_bin_dir)}")
print(f"E1={shlex.quote(e1)}")
print(f"E2={shlex.quote(e2)}")
print(f"E3={shlex.quote(e3)}")
print(f"IDE_PORT={ide_port}")
PY
)"
  eval "$EVAL_OUT"
else
  # Zero-Python base-macOS fallback (uses /usr/bin/plutil + /usr/bin/nc + /bin/realpath)
  TARGET_TZ="$(/usr/bin/plutil -extract target_timezone raw -o - "$CFG_FILE" 2>/dev/null || echo "America/New_York")"
  [ -z "$TARGET_TZ" ] && TARGET_TZ="America/New_York"
  BLOCKED="0"
  if [ "$IS_META_ONLY" != "1" ]; then
    UNLOCKED_VAL="$(/usr/bin/plutil -extract unlocked raw -o - "$STATUS_FILE" 2>/dev/null || echo "false")"
    if [ "$UNLOCKED_VAL" != "true" ] || ! /usr/bin/nc -z -w 1 127.0.0.1 10808 >/dev/null 2>&1; then
      BLOCKED="1"
    fi
  fi
  REAL_CWD="$(/bin/realpath "$(pwd)" 2>/dev/null || echo "$WORKSPACE_DIR")"
  PROJECT_DIR="$REAL_CWD"
  RELOCATED="0"
  case "$REAL_CWD" in
    "$HOME_DIR"|"$HOME_DIR"/Desktop*|"$HOME_DIR"/Documents*|"$HOME_DIR"/Downloads*|"$HOME_DIR"/Library*|"$HOME_DIR"/Movies*|"$HOME_DIR"/Pictures*|"$HOME_DIR"/Music*|"$HOME_DIR"/.ssh*|"$HOME_DIR"/.gnupg*|"$HOME_DIR"/.aws*|"$HOME_DIR"/.local/share/claude-ip-guard*)
      PROJECT_DIR="$WORKSPACE_DIR"
      RELOCATED="1"
      ;;
  esac
  P1="$PROJECT_DIR"; P2="$PROJECT_DIR"; P3="$PROJECT_DIR"
  EXT_BIN_DIR="$(/usr/bin/dirname "$(/bin/realpath "$TARGET_BIN" 2>/dev/null || echo "$TARGET_BIN")")"
  E1="$HOME_DIR/.local"; E2="$HOME_DIR/.local/share"; E3="$EXT_BIN_DIR"
  IDE_PORT="${CLAUDE_CODE_SSE_PORT:-10808}"
fi

if [ "${BLOCKED:-1}" = "1" ]; then
  echo "⛔ [Claude 专属通道] 已拦截 Claude Code / IDE 启动：当前未开启专属住宅 IP 节点（127.0.0.1:10808），严禁在普通节点或直连环境下暴露账号！请先在 v2rayN 切回住宅节点。" >&2
  exit 1
fi

if [ "${RELOCATED:-0}" = "1" ] && [ "$IS_META_ONLY" = "0" ]; then
  echo "🛡 [Claude 专属通道] 当前目录为系统个人敏感目录，已自动切换至隔离编程目录: $PROJECT_DIR" >&2
  cd "$PROJECT_DIR" || exit 1
fi

export CLAUDE_XNU_SANDBOXED="1"
export TZ="$TARGET_TZ"
export LANG="en_US.UTF-8"
export LC_ALL="en_US.UTF-8"
export GIT_CONFIG_GLOBAL="$WORKSPACE_DIR/.gitconfig"
export HTTP_PROXY="http://127.0.0.1:10808"
export HTTPS_PROXY="http://127.0.0.1:10808"
export ALL_PROXY="socks5h://127.0.0.1:10808"
export NO_PROXY="localhost,127.0.0.1,::1"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"
export CLAUDE_CODE_ATTRIBUTION_HEADER="0"
export CLAUDE_CODE_IDE_SKIP_VALID_CHECK="1"

exec /usr/bin/sandbox-exec \
  -f "$SB_PROFILE" \
  -D HOME_DIR="$HOME_DIR" \
  -D IDE_PORT="$IDE_PORT" \
  -D PROJECT_DIR="$PROJECT_DIR" \
  -D PROJECT_P1="$P1" \
  -D PROJECT_P2="$P2" \
  -D PROJECT_P3="$P3" \
  -D EXT_BIN_DIR="$EXT_BIN_DIR" \
  -D EXT_P1="$E1" \
  -D EXT_P2="$E2" \
  -D EXT_P3="$E3" \
  "$TARGET_BIN" "$@"
