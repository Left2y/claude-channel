#!/usr/bin/env python3
"""Guard the dedicated bridge and Claude entry points. --once runs one decision.

CLAUDE_GUARD_DRYRUN=1 performs read-only checks and prints the decision. HTTP
controllers requiring a stored credential remain locked during a dry run.
"""
import sys
sys.dont_write_bytecode = True

import ctypes
import json
import os
import signal
import subprocess
from functools import lru_cache
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for engine in (HERE.parent / 'engine', HERE.parent):
    if (engine / 'channel.py').is_file():
        sys.path.insert(0, str(engine))
        break
else:
    raise SystemExit('找不到随包通道引擎')

import channel as core
import project_permissions
import runtime_evidence

HOME = Path.home().resolve()
GUARD_DIR = Path(core.STATE_DIR)
LOCK_FLAG = GUARD_DIR / 'lock.flag'
STATUS_PATH = GUARD_DIR / 'status.json'
CHANNEL_CFG_PATH = GUARD_DIR / 'channel_config.json'
IDE_PROFILE = GUARD_DIR / 'claude_code_ide.sb'
DESKTOP_PROFILE = GUARD_DIR / 'claude_desktop.sb'
WRAPPER = GUARD_DIR / 'claude_cli_sandbox.sh'
DESKTOP_BIN = '/Applications/Claude.app/Contents/MacOS/Claude'
DRY_RUN = os.environ.get('CLAUDE_GUARD_DRYRUN') == '1'
IDE_TARGETS = (('.vscode', 'Code'), ('.cursor', 'Cursor'), ('.windsurf', 'Windsurf'), ('.trae', 'Trae'))
STARTUP_IDENTITY = {}


def log(message):
    if DRY_RUN:
        return
    try:
        with core._open_private_append(GUARD_DIR / 'guard.log') as stream:
            if os.fstat(stream.fileno()).st_size > 1024 * 1024:
                stream.truncate(0)
            print(time.strftime('[%Y-%m-%d %H:%M:%S]'), message, file=stream)
    except OSError:
        print(message, file=sys.stderr)


def _static_cfg_snapshot(cfg):
    """Compare only persistent config + listener/screenshot inputs; exclude dynamic effective tz."""
    snap = {k: v for k, v in cfg.items() if k not in ('tz', 'saved_tz', 'tz_valid')}
    snap['tz'] = cfg.get('saved_tz', core.validate_tz(cfg.get('tz')))
    return snap


def read_cfg():
    cfg = dict(core.DEFAULTS)
    cfg.update(core._read_config_file())
    cfg['listen_host'] = core._validate_loopback_host(cfg['listen_host'])
    cfg['upstream_host'] = core._validate_loopback_host(cfg['upstream_host'])
    for key, minimum in (('listen_port', 1024), ('upstream_port', 1)):
        value = str(cfg[key])
        if not value.isascii() or not value.isdecimal() or value.startswith('0') or len(value) > 5 or not minimum <= int(value) <= 65535:
            raise ValueError(f'无效的通道端口：{key}')
        cfg[key] = int(value)
    if type(cfg['verify_interval']) is not int or cfg['verify_interval'] <= 0:
        raise ValueError('出口核验间隔无效')
    project_permissions.profile_name(cfg)
    cfg['_screenshots'] = project_permissions.screenshot_dir()
    cfg.pop('_service_ports', None)
    if not DRY_RUN and cfg.get('bound_node'):
        cfg['_service_ports'] = core.active_listeners(cfg)
    cfg['tz_mode'] = core.validate_tz_mode(cfg.get('tz_mode'))
    cfg['saved_tz'] = core.validate_tz(cfg.get('tz'))
    cfg['tz'] = core.effective_tz(cfg)
    return cfg


def refresh_profiles(cfg):
    level = project_permissions.profile_name(cfg)
    for src, target in ((Path(core.PROFILE_DIR) / f'claude_{level}.sb', IDE_PROFILE),
                        (HERE / 'profiles/claude_desktop.sb', DESKTOP_PROFILE),
                        (HERE / 'profiles/claude_updater.sb', GUARD_DIR / 'claude_updater.sb')):
        core._write_private_text(target, project_permissions.guard_profile_text(src))
    project_permissions.install_for_guard(cfg=cfg)
    if not WRAPPER.is_file() or not os.access(WRAPPER, os.X_OK):
        raise ValueError('守护包装器未正确安装')


def sync_wrapper_config(cfg):
    # Only the guard needs the controller configuration and credentials. The
    # wrapper reads this non-secret snapshot even inside the paranoid profile.
    data = {'target_timezone': cfg['tz'], 'listen_host': cfg['listen_host'], 'listen_port': cfg['listen_port'],
            'sandbox_profile': project_permissions.profile_name(cfg),
            'screenshots': cfg.get('_screenshots') or str(HOME / 'Desktop'),
            'guard_python': str(Path(sys.executable).resolve(strict=True)),
            'reserved_ports': ','.join(map(str, sorted(project_permissions._reserved_ports(cfg))))}
    core.write_json(CHANNEL_CFG_PATH, data, mode=0o600)


def write_status(unlocked, node):
    core.write_json(STATUS_PATH, {'unlocked': unlocked, 'masked_outbound': core.mask(node) if node else '',
                                  'updated_at': int(time.time()), 'pid': os.getpid(),
                                  'credential_store_version': 2, 'runtime': STARTUP_IDENTITY}, mode=0o600)


def lock(reason, node=''):
    # Either record independently blocks new wrappers if its peer cannot be written.
    try:
        core._write_private_text(LOCK_FLAG, reason or '通道已锁定')
    finally:
        write_status(False, node)


@lru_cache(maxsize=1)
def _proc_path_fn():
    proc = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidpath
    proc.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    return proc


def _proc_path(pid):
    buf = ctypes.create_string_buffer(4096)
    proc = _proc_path_fn()
    return os.fsdecode(buf.value) if proc(pid, buf, len(buf)) > 0 else ''


def _confined(pid):
    check = ctypes.CDLL('/usr/lib/libSystem.B.dylib').sandbox_check
    check.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
    # The application's live policy must protect the guard status, independently
    # of the executable's argv or whether sandbox-exec survived as a parent.
    status = ctypes.c_char_p(os.fsencode(STATUS_PATH))
    config = ctypes.c_char_p(os.fsencode(core.CFG_PATH))
    return (check(pid, None, 0) == 1 and check(pid, b'file-read-data', 1, status) == 0 and
            check(pid, b'file-write-data', 1, status) == 1 and check(pid, b'file-read-data', 1, config) == 1)


def _known_cli_paths():
    paths = set()
    record = GUARD_DIR / 'originals' / 'claude'
    if record.is_file():
        value = record.read_text(encoding='utf-8').strip()
        if os.path.isabs(value):
            paths.add(os.path.realpath(value))
    links = GUARD_DIR / 'originals' / 'links.json'
    if links.is_file():
        for link, record in json.loads(links.read_text(encoding='utf-8')).items():
            if link not in core._CLI_WRAPPER_LOCATIONS:
                continue
            if isinstance(record, str):  # Pre-journal absolute target.
                target = record
            elif isinstance(record, dict) and isinstance(record.get('symlink'), str):
                target = os.path.join(os.path.dirname(link), record['symlink'])
            elif isinstance(record, dict) and isinstance(record.get('file'), str):
                name = record['file']
                if name != os.path.basename(name) or not name.startswith('cli-'):
                    continue
                target = links.parent / name
            else:
                continue
            paths.add(os.path.realpath(target))
    return paths


def _process_role(path, args, cli_paths):
    if not path:
        return ''
    if path == DESKTOP_BIN:
        return 'desktop'
    if path.startswith('/Applications/Claude.app/Contents/'):
        return 'desktop-helper'
    if (path.startswith('/Applications/Google Chrome.app/Contents/') and
            f'--user-data-dir={GUARD_DIR}/claude-web-profile' in args):
        return 'web'
    if (path in cli_paths or path.startswith(str(HOME / '.local/share/claude/versions') + '/') or
            any(path.startswith(root + '/lib/node_modules/@anthropic-ai/claude-code/') for root in ('/opt/homebrew', '/usr/local'))):
        return 'cli'
    for directory, _ in IDE_TARGETS:
        if (path.startswith(str(HOME / directory / 'extensions') + '/anthropic.claude-code-') and
                os.path.basename(path) in ('claude', 'claude.exe')):
            return 'ide'
    return ''


def user_sessions():
    uid = os.getuid()
    result = subprocess.run(['/bin/ps', '-u', str(uid), '-o', 'uid=,pid=,args='], check=True,
                            capture_output=True, text=True, errors='replace', timeout=8)
    cli_paths = _known_cli_paths()
    sessions = []
    for line in result.stdout.splitlines():
        fields = line.strip().split(None, 2)
        if len(fields) != 3 or fields[0] != str(uid) or not fields[1].isdigit():
            continue
        pid = int(fields[1])
        path = _proc_path(pid)
        role = _process_role(path, fields[2], cli_paths)
        if role and pid != os.getpid():
            sessions.append((pid, path, role))
    return sessions


def stop_sessions(sessions):
    if not sessions:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid, path, _ in sessions:
            if _proc_path(pid) == path:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
        if sig == signal.SIGTERM:
            time.sleep(0.25)


def enforce_wrappers(cfg):
    for link in core._CLI_WRAPPER_LOCATIONS:
        if os.path.lexists(link):
            core.take_over_cli(link, str(WRAPPER))
    _, _, http, socks = core._proxy_env_urls(cfg)
    bypass = 'localhost,127.0.0.1,::1'
    env = {'HTTP_PROXY': http, 'HTTPS_PROXY': http, 'ALL_PROXY': socks, 'NO_PROXY': bypass}
    env.update({key.lower(): value for key, value in env.items()})
    env.update(CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1', DISABLE_TELEMETRY='1',
               DISABLE_ERROR_REPORTING='1', DISABLE_AUTOUPDATER='1', DO_NOT_TRACK='1',
               CLAUDE_CODE_ATTRIBUTION_HEADER='0', CLAUDE_CODE_DISABLE_TERMINAL_TITLE='1')
    lang = cfg.get('lang') or core.DEFAULTS['lang']
    tz = core.validate_tz(cfg.get('tz'))
    env.update(TZ=tz, LANG=lang, LC_ALL=lang)
    core.apply_guard_settings(str(HOME / '.claude/settings.json'), env, env=True)
    for directory, app in IDE_TARGETS:
        settings = HOME / f'Library/Application Support/{app}/User/settings.json'
        try:
            extensions = HOME / directory / 'extensions'
            if extensions.is_dir() and any(extensions.glob('anthropic.claude-code-*')):
                core.apply_guard_settings(str(settings), {'claudeCode.claudeProcessWrapper': str(WRAPPER)}, jsonc=True)
        except (OSError, ValueError, RecursionError) as err:
            log(f'跳过异常 IDE 配置 {settings}：{err}')


def enforce_sessions(cfg, state):
    sessions = user_sessions()
    naked = [row for row in sessions if row[2] in ('cli', 'ide', 'desktop') and not _confined(row[0])]
    desktop = any(row[2] == 'desktop' for row in naked)
    stop_sessions(naked)
    if not desktop or time.monotonic() - state.last_desktop < 5:
        return
    workspace = HOME / 'ClaudeWorkspace'
    if workspace.is_symlink():
        raise ValueError('隔离工作区不能为符号链接')
    workspace.mkdir(mode=0o700, exist_ok=True)
    _, _, http, socks = core._proxy_env_urls(cfg)
    lang = cfg.get('lang') or core.DEFAULTS['lang']
    env = dict(os.environ, TZ=cfg['tz'], LANG=lang, LC_ALL=lang,
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1', CLAUDE_XNU_SANDBOXED='1')
    for key, value in {'HTTP_PROXY': http, 'HTTPS_PROXY': http, 'ALL_PROXY': socks, 'NO_PROXY': 'localhost,127.0.0.1,::1'}.items():
        env[key] = env[key.lower()] = value
    core.add_pasteboard_tools(env)
    flags = ['-D', f'HOME_DIR={HOME}']
    for key, value in core._desktop_profile_params(cfg).items():
        flags.extend(['-D', f'{key}={value}'])
    proc = subprocess.Popen(['/usr/bin/sandbox-exec', *flags,
                             '-f', str(DESKTOP_PROFILE), '--', DESKTOP_BIN, f'--proxy-server={http}',
                             '--proxy-bypass-list=<-loopback>', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
                             '--webrtc-ip-handling-policy=disable_non_proxied_udp', *core._apple_locale_args(lang)],
                            env=env, cwd=workspace, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        core.client_evidence.record_desktop(core, proc.pid, cfg['tz'], core.listen_port(cfg))
    except (OSError, ValueError):
        pass
    state.last_desktop = time.monotonic()


class PolicyState:
    def __init__(self):
        self.config = None
        self.effective_tz = None
        self.last_verify = None
        self.last_enforce = None
        self.last_heartbeat = None
        self.last_desktop = float('-inf')
        self.last_result = None


def check_route(cfg, state):
    bound = cfg.get('bound_node')
    if not isinstance(bound, str) or not bound.strip():
        raise ValueError('未绑定住宅节点')
    listening, owned, _, _ = core._bridge_running(cfg)
    if not listening or not owned:
        raise ValueError('配置的监听端口未由专属通道占用')
    options = {'secret': ''} if DRY_RUN else {}
    # selected_node checks the controller's rule mode, selector, bound node
    # type and currently selected node on every iteration.
    try:
        current = core.selected_node(cfg, **options)
    except ValueError:
        if not DRY_RUN and cfg.get('follow_group_switch', True) is True:
            try:
                candidate = core.group_now(cfg, **options)
            except Exception:
                candidate = ''
            if candidate and candidate != bound:
                lock('检测到策略组变化，正在重新核验')
                followed = core.try_follow_group_switch(cfg, candidate, **options)
                if followed is not None:
                    updated_cfg, result = followed
                    had_screenshots = '_screenshots' in cfg
                    screenshots = cfg.get('_screenshots')
                    had_service_ports = '_service_ports' in cfg
                    service_ports = cfg.get('_service_ports')
                    cfg.clear()
                    cfg.update(updated_cfg)
                    if had_screenshots:
                        cfg['_screenshots'] = screenshots
                    if had_service_ports:
                        cfg['_service_ports'] = service_ports
                    cfg['saved_tz'] = core.validate_tz(cfg.get('tz'))
                    cfg['tz'] = core.effective_tz(dict(cfg, tz=cfg['saved_tz']), state=result)
                    state.config = _static_cfg_snapshot(cfg)
                    state.effective_tz = cfg['tz']
                    sync_wrapper_config(cfg)
                    enforce_wrappers(cfg)
                    state.last_verify = time.monotonic()
                    return cfg['bound_node']
        raise
    if current != bound:
        raise ValueError('当前节点与绑定节点不匹配')
    now = time.monotonic()
    if state.last_verify is None or now - state.last_verify >= cfg['verify_interval']:
        verify_opts = {'secret': '', 'persist': False} if DRY_RUN else {}
        result = core.verify(cfg, **verify_opts)
        if result.get('ok') is not True or result.get('node') != bound or not result.get('ip'):
            raise ValueError('真实出口核验未通过')
        if not DRY_RUN:
            try:
                core.save_state(result)
            except OSError:
                pass
        resolved_tz = core.effective_tz(dict(cfg, tz=cfg.get('saved_tz', cfg['tz'])), state=result)
        cfg['tz'] = resolved_tz
        if resolved_tz != state.effective_tz:
            state.effective_tz = resolved_tz
            if not DRY_RUN:
                sync_wrapper_config(cfg)
                enforce_wrappers(cfg)
        state.last_verify = now
    return bound


def _read_transition():
    try:
        return core.active_transition(with_seq=True)
    except TypeError:
        return core.active_transition(), None


def enforce_policy(state):
    node = ''
    trans_before, seq_before = ('', None) if DRY_RUN else _read_transition()
    try:
        cfg = read_cfg()
        static_cfg = _static_cfg_snapshot(cfg)
        prev_static = _static_cfg_snapshot(state.config) if isinstance(state.config, dict) else state.config
        if static_cfg != prev_static:
            state.last_verify = state.last_enforce = state.last_heartbeat = None
            if not DRY_RUN:
                lock('正在应用通道配置')
                refresh_profiles(cfg)
                sync_wrapper_config(cfg)
            state.config = static_cfg
            state.effective_tz = cfg['tz']
        elif state.effective_tz is not None and cfg['tz'] != state.effective_tz:
            state.effective_tz = cfg['tz']
            if not DRY_RUN:
                sync_wrapper_config(cfg)
                enforce_wrappers(cfg)
        now = time.monotonic()
        if not DRY_RUN and (state.last_enforce is None or now - state.last_enforce >= 8):
            enforce_wrappers(cfg)
            state.last_enforce = now
        node = check_route(cfg, state)
        if not DRY_RUN:
            enforce_sessions(cfg, state)
            hb_now = time.monotonic()
            if state.last_heartbeat is None or hb_now - state.last_heartbeat >= 5 or not STATUS_PATH.exists():
                write_status(True, node)
                state.last_heartbeat = hb_now
            LOCK_FLAG.unlink(missing_ok=True)
        result = (True, node, '')
    except Exception as error:
        reason = str(error) or type(error).__name__
        state.last_verify = state.last_heartbeat = None
        if not DRY_RUN:
            trans_after, seq_after = _read_transition()
            trans = trans_after or trans_before
            lock_reason = f'正在切换通道端口或节点（{trans}）' if trans else reason
            reason = lock_reason
            try:
                lock(lock_reason)
            finally:
                if not trans:
                    try:
                        stop_sessions(user_sessions())
                    except Exception as stop_error:
                        log(f'停止会话失败：{stop_error}')
        result = (False, '', reason)
    if result != state.last_result:
        log('通道已解锁' if result[0] else f'通道已锁定：{result[2]}')
        state.last_result = result
    return result


def main():
    global STARTUP_IDENTITY
    once = '--once' in sys.argv
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    state = PolicyState()
    if not DRY_RUN:
        STARTUP_IDENTITY = runtime_evidence.startup_identity(core, HERE)
        core._ensure_private_dir(GUARD_DIR)
        lock('守护正在启动')
    try:
        while running:
            unlocked, _, reason = enforce_policy(state)
            if once:
                print('state = ' + ('RESIDENTIAL' if unlocked else 'LOCKED'))
                if reason:
                    print('reason = ' + reason)
                break
            time.sleep(1.5)
    finally:
        if not DRY_RUN and not once:
            lock('守护已停止')
    return 0


if __name__ == '__main__':
    sys.exit(main())
