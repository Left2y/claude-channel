#!/bin/sh
# Guarded entry point for both the CLI and IDE extensions on macOS.
set -u
umask 077

fail() { echo "[Claude 专属通道] $*" >&2; exit 1; }

port_number() {
  case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}

valid_ide_port() {
  port_number "$1" || return 1
  case "$1" in 108[0-9]|208[01]|615[23]|789[0-9]|8118|8888|9090|9097|1080[89]|2017[0-2]) return 1 ;; esac
  case ",$2," in *",$1,"*) return 1 ;; esac
}

safe_path() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "$1" in *[[:cntrl:]]*|*'"'*|*'('*|*')'*|*'\'*) return 1 ;; esac
}

safe_project() {
  safe_path "$1" && [ "$1" != / ] || return 1
  case "$HOME_DIR/" in "$1/"*) return 1 ;; esac
  case "$1/" in
    /|/Users/|/Volumes/|/Applications/*|/Library/*|/System/*|/etc/*|/dev/*|/usr/*|/bin/*|/sbin/*|/opt/*) return 1 ;;
    "$HOME_DIR/Applications/"*|"$HOME_DIR/Desktop/"|"$HOME_DIR/Library/"*|"$HOME_DIR/Movies/"|"$HOME_DIR/Music/"|"$HOME_DIR/Pictures/"|"$HOME_DIR/.ssh/"*|"$HOME_DIR/.gnupg/"*|"$HOME_DIR/.aws/"*|"$HOME_DIR/.config/"*|"$HOME_DIR/.local/"*|"$HOME_DIR/.kube/"*|"$HOME_DIR/.docker/"*|"$HOME_DIR/.claude/"*) return 1 ;;
    "$HOME_DIR/"*) return 0 ;;
    /private/*|/tmp/*|/var/*) return 1 ;;
  esac
}

json_field() { /usr/bin/plutil -extract "$2" raw -expect "$3" -o - "$1" 2>/dev/null; }

fresh_status() {
  [ "$(json_field "$STATUS_FILE" unlocked bool)" = true ] || return 1
  stamp=$(json_field "$STATUS_FILE" updated_at integer) || return 1
  now=$(/bin/date +%s) || return 1
  case "$stamp" in ''|*[!0-9]*|0*) return 1 ;; esac
  [ "${#stamp}" -le 10 ] && [ "$stamp" -le "$now" ] && [ "$((now - stamp))" -le 30 ]
}

resolve_target() {
  for target in "$@"; do
    [ -f "$target" ] && [ -x "$target" ] || continue
    target=$(/bin/realpath "$target") || continue
    if safe_path "$target" && [ "$target" != "$SELF" ]; then
      printf '%s\n' "$target"; return 0
    fi
  done
  return 1
}

kernel_confined() {
  # An inherited marker alone never proves confinement. A missing runtime
  # or kernel API forces a fresh sandbox-exec, whose failure blocks launch.
  [ "${CLAUDE_XNU_SANDBOXED:-}" = 1 ] || return 1
  selected=$(json_field "$CFG_FILE" guard_python string) || selected=''
  for py in "$selected" /opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /Library/Developer/CommandLineTools/usr/bin/python3 /Applications/Xcode.app/Contents/Developer/usr/bin/python3; do
    case "$py" in /*) ;; *) continue ;; esac
    [ -x "$py" ] || continue
    "$py" -I -B -S -c 'import ctypes, os, sys
check = ctypes.CDLL("/usr/lib/libSystem.B.dylib").sandbox_check
check.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
pid = os.getpid()
status, cfg = (ctypes.c_char_p(os.fsencode(p)) for p in sys.argv[1:])
ok = (check(pid, None, 0) == 1 and check(pid, b"file-read-data", 1, status) == 0
      and check(pid, b"file-write-data", 1, status) == 1 and check(pid, b"file-read-data", 1, cfg) == 1)
sys.exit(0 if ok else 1)' "$STATUS_FILE" "$HOME_DIR/.config/alma/claude-channel/config.json"
    return $?
  done
  return 1
}

ide_lock_port() {
  for lock in "$HOME_DIR"/.claude/ide/*.lock; do
    [ -f "$lock" ] && [ ! -L "$lock" ] || continue
    candidate=${lock##*/}; candidate=${candidate%.lock}
    valid_ide_port "$candidate" "$RESERVED" || continue
    pid=$(json_field "$lock" pid integer) || continue
    case "$pid" in ''|*[!0-9]*|0*) continue ;; esac
    # The lock's port must actually be listened on by the named IDE process.
    exe=$(/bin/ps -p "$pid" -o comm= 2>/dev/null) || continue
    case "$exe" in
      */Visual\ Studio\ Code.app/Contents/*|*/Cursor.app/Contents/*|*/Windsurf.app/Contents/*|*/Trae.app/Contents/*|*/Zed.app/Contents/*|*/IntelliJ\ IDEA.app/Contents/*) ;;
      *) continue ;;
    esac
    [ "$(/usr/sbin/lsof -nP -a -u "$(/usr/bin/id -u)" -p "$pid" -iTCP:"$candidate" -sTCP:LISTEN -t 2>/dev/null)" = "$pid" ] || continue
    printf '%s\n' "$candidate"; return 0
  done
  return 1
}

resolve_git_worktree() {
  dot_git="$1/.git"
  [ -f "$dot_git" ] && [ ! -L "$dot_git" ] || return 1
  IFS= read -r line < "$dot_git" || return 1
  case "$line" in 'gitdir: '*) raw_wt=${line#'gitdir: '} ;; *) return 1 ;; esac
  [ -n "$raw_wt" ] || return 1
  case "$raw_wt" in /*) wt_cand=$raw_wt ;; *) wt_cand="$1/$raw_wt" ;; esac
  wt_dir=$(/bin/realpath "$wt_cand" 2>/dev/null) || return 1
  [ -d "$wt_dir" ] && [ ! -L "$wt_dir" ] && safe_path "$wt_dir" || return 1
  [ -f "$wt_dir/commondir" ] && [ ! -L "$wt_dir/commondir" ] || return 1
  [ -f "$wt_dir/gitdir" ] && [ ! -L "$wt_dir/gitdir" ] || return 1
  IFS= read -r common_rel < "$wt_dir/commondir" || return 1
  IFS= read -r back_rel < "$wt_dir/gitdir" || return 1
  [ -n "$common_rel" ] && [ -n "$back_rel" ] || return 1
  case "$common_rel" in /*) common_cand=$common_rel ;; *) common_cand="$wt_dir/$common_rel" ;; esac
  case "$back_rel" in /*) back_cand=$back_rel ;; *) back_cand="$wt_dir/$back_rel" ;; esac
  common_dir=$(/bin/realpath "$common_cand" 2>/dev/null) || return 1
  back_file=$(/bin/realpath "$back_cand" 2>/dev/null) || return 1
  [ "${common_dir##*/}" = ".git" ] && [ -d "$common_dir" ] && [ ! -L "$common_dir" ] && safe_path "$common_dir" || return 1
  [ "$(/usr/bin/dirname "$wt_dir")" = "$common_dir/worktrees" ] || return 1
  [ "$back_file" = "$dot_git" ] || return 1
  common_parent=$(/usr/bin/dirname "$common_dir")
  safe_project "$common_parent" || return 1
  printf '%s\n' "$common_dir"
}

trusted_config_root() {
  raw_cfg=${1:-}
  [ -n "$raw_cfg" ] && [ -d "$raw_cfg" ] && [ ! -L "$raw_cfg" ] || return 1
  cfg_real=$(/bin/realpath "$raw_cfg" 2>/dev/null) || return 1
  safe_path "$cfg_real" || return 1
  case "$cfg_real/" in
    "$HOME_DIR/Library/Application Support/orca/claude-profiles/"*|"$HOME_DIR/.claude/")
      printf '%s\n' "$cfg_real"
      return 0
      ;;
  esac
  return 1
}

main() {
  HOME_DIR=$(/bin/realpath "${HOME:?}") || fail '无法解析主目录'
  safe_path "$HOME_DIR" && [ "$HOME_DIR" != / ] || fail '主目录无效'
  GUARD_DIR="$HOME_DIR/.local/share/claude-channel"
  STATUS_FILE="$GUARD_DIR/status.json"
  CFG_FILE="$GUARD_DIR/channel_config.json"
  SELF=$(/bin/realpath "$GUARD_DIR/claude_cli_sandbox.sh") || fail '找不到已安装的包装器'
  [ ! -e "$GUARD_DIR/lock.flag" ] && [ ! -L "$GUARD_DIR/lock.flag" ] || fail '通道已锁定'
  fresh_status || fail '守护状态无效、已过期或已锁定'
  LISTEN_HOST=$(json_field "$CFG_FILE" listen_host string) || fail '缺少通道监听地址'
  case "$LISTEN_HOST" in 127.0.0.1) authority=$LISTEN_HOST ;; ::1) authority='[::1]' ;; *) fail '监听地址无效' ;; esac
  LISTEN_PORT=$(json_field "$CFG_FILE" listen_port integer) && port_number "$LISTEN_PORT" || fail '通道端口无效'
  SCREENSHOTS=$(json_field "$CFG_FILE" screenshots string) || SCREENSHOTS="$HOME_DIR/Desktop"
  RESERVED=$(json_field "$CFG_FILE" reserved_ports string) || fail '缺少受保护的端口列表'
  case "$RESERVED" in ''|*[!0-9,]*) fail '受保护的端口列表无效' ;; esac
  case ",$RESERVED," in *",$LISTEN_PORT,"*) ;; *) fail '通道配置未同步' ;; esac
  /usr/bin/nc -z -w 1 "$LISTEN_HOST" "$LISTEN_PORT" >/dev/null 2>&1 || fail '通道未监听'

  target=''
  if [ "$#" -ge 1 ]; then
    case "$1" in */claude|*/claude.exe|*/claude-code*|*/versions/*) target=$(resolve_target "$1") && shift ;; esac
  fi
  if [ -z "$target" ]; then
    original=$(/bin/cat "$GUARD_DIR/originals/claude" 2>/dev/null) || original=''
    target=$(resolve_target "$original" /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe) || target=''
  fi
  if [ -z "$target" ]; then
    versions="$HOME_DIR/.local/share/claude/versions"
    latest=$(/bin/ls -1 "$versions" 2>/dev/null | /usr/bin/sort -V | /usr/bin/tail -n 1)
    target=$(resolve_target "$versions/$latest") || fail '找不到可执行的 Claude Code'
  fi
  workspace="$HOME_DIR/ClaudeWorkspace"
  project=$(pwd -P) || fail '无法解析项目路径'
  if ! safe_project "$project"; then
    [ ! -L "$workspace" ] && /bin/mkdir -p "$workspace" && [ "$(/bin/realpath "$workspace")" = "$workspace" ] || fail '隔离工作区路径无效'
    cd "$workspace" || fail '无法进入隔离工作区'
    project=$workspace
  fi
  IDE_PORT=''
  SSE_PORT=''
  if valid_ide_port "${CLAUDE_CODE_SSE_PORT:-}" "$RESERVED"; then
    SSE_PORT=$CLAUDE_CODE_SSE_PORT
    IDE_PORT=$SSE_PORT
  elif [ -z "${CLAUDE_CODE_SSE_PORT:-}" ]; then
    SSE_PORT=$(ide_lock_port) || SSE_PORT=''
    IDE_PORT=$SSE_PORT
  fi
  if [ -z "$IDE_PORT" ] && valid_ide_port "${ORCA_AGENT_HOOK_PORT:-}" "$RESERVED"; then
    IDE_PORT=$ORCA_AGENT_HOOK_PORT
  fi
  CFG_ROOT=$(trusted_config_root "${CLAUDE_CONFIG_DIR:-}") || CFG_ROOT=''
  unset CLAUDE_CONFIG_DIR CLAUDE_CODE_SSE_PORT
  if [ -n "$CFG_ROOT" ]; then
    export CLAUDE_CONFIG_DIR="$CFG_ROOT"
  else
    CFG_ROOT="$HOME_DIR/.claude"
  fi
  if [ -n "$SSE_PORT" ]; then export CLAUDE_CODE_SSE_PORT="$SSE_PORT"; fi
  TZ=$(json_field "$CFG_FILE" target_timezone string) || fail '通道时区无效'
  export TZ LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
  if [ -s "$workspace/.gitconfig" ]; then
    export GIT_CONFIG_GLOBAL="$workspace/.gitconfig"
  else
    unset GIT_CONFIG_GLOBAL
  fi
  export HTTP_PROXY="http://$authority:$LISTEN_PORT" HTTPS_PROXY="http://$authority:$LISTEN_PORT"
  export ALL_PROXY="socks5h://$authority:$LISTEN_PORT" NO_PROXY='localhost,127.0.0.1,::1'
  export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY" no_proxy="$NO_PROXY"
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  export DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 DISABLE_AUTOUPDATER=1 DO_NOT_TRACK=1 CLAUDE_CODE_ATTRIBUTION_HEADER=0
  [ ! -e "$GUARD_DIR/lock.flag" ] && [ ! -L "$GUARD_DIR/lock.flag" ] && fresh_status || fail '守护已锁定'
  if [ -x "$GUARD_DIR/engine/tools/claude-pasteboard" ] && [ -x "$GUARD_DIR/engine/tools/osascript" ]; then
    export PATH="$GUARD_DIR/engine/tools:$PATH"
  fi
  if kernel_confined; then exec "$target" "$@"; fi
  export CLAUDE_XNU_SANDBOXED=1
  ext=$(/usr/bin/dirname "$target")
  p1=$(/usr/bin/dirname "$project"); p2=$(/usr/bin/dirname "$p1"); p3=$(/usr/bin/dirname "$p2")
  p4=$(/usr/bin/dirname "$p3"); p5=$(/usr/bin/dirname "$p4"); p6=$(/usr/bin/dirname "$p5")
  e2=$(/usr/bin/dirname "$ext"); e3=$(/usr/bin/dirname "$e2")
  set -- -- "$target" "$@"
  if GIT_COMMON=$(resolve_git_worktree "$project"); then
    gp1=$(/usr/bin/dirname "$GIT_COMMON")
    gp2=$(/usr/bin/dirname "$gp1"); gp3=$(/usr/bin/dirname "$gp2")
    gp4=$(/usr/bin/dirname "$gp3"); gp5=$(/usr/bin/dirname "$gp4"); gp6=$(/usr/bin/dirname "$gp5")
    set -- -D "GIT_COMMON_DIR=$GIT_COMMON" \
      -D "GIT_P1=$gp1" -D "GIT_P2=$gp2" -D "GIT_P3=$gp3" \
      -D "GIT_P4=$gp4" -D "GIT_P5=$gp5" -D "GIT_P6=$gp6" "$@"
  fi
  exec /usr/bin/sandbox-exec -f "$GUARD_DIR/claude_code_ide.sb" \
    -D "HOME_DIR=$HOME_DIR" -D "SCREENSHOTS=$SCREENSHOTS" -D "PROJECT_DIR=$project" -D "PROXY_PORT=$LISTEN_PORT" \
    -D "IDE_PORT=${IDE_PORT:-$LISTEN_PORT}" -D "CLAUDE_CONFIG_ROOT=$CFG_ROOT" \
    -D "PROJECT_P1=$p1" -D "PROJECT_P2=$p2" -D "PROJECT_P3=$p3" \
    -D "PROJECT_P4=$p4" -D "PROJECT_P5=$p5" -D "PROJECT_P6=$p6" \
    -D "EXT_BIN_PATH=$target" -D "EXT_BIN_DIR=$ext" -D "EXT_P1=$ext" -D "EXT_P2=$e2" -D "EXT_P3=$e3" "$@"
}

main "$@"
