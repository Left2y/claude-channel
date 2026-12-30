"""Read-only channel and macOS project diagnostics."""

import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import policy_evidence
import project_permissions


_FILE_PROBE = r'''
import errno, json, os, stat, sys


def check(path, mode):
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return errno.EINVAL
        if mode == 'write':
            flags = os.O_WRONLY | os.O_NOFOLLOW
        else:
            flags = os.O_RDONLY
        os.close(os.open(path, flags | os.O_NONBLOCK))
        if mode == 'exec' and not os.access(path, os.X_OK):
            return errno.EACCES
        return 0
    except OSError as error:
        return error.errno if error.errno is not None else errno.EIO


print(json.dumps([check(path, mode) if path else None for path, mode in json.load(sys.stdin)]))
'''

_KEYCHAIN_PROBE = r'''
import ctypes as c
import json

security = c.CDLL('/System/Library/Frameworks/Security.framework/Security')
foundation = c.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
security.SecKeychainCopyDomainDefault.argtypes = (c.c_int, c.POINTER(c.c_void_p))
security.SecKeychainCopyDomainDefault.restype = c.c_int32
security.SecKeychainGetStatus.argtypes = (c.c_void_p, c.POINTER(c.c_uint32))
security.SecKeychainGetStatus.restype = c.c_int32
foundation.CFRelease.argtypes = (c.c_void_p,)
foundation.CFRelease.restype = None

keychain = c.c_void_p()
status = c.c_uint32()
error = security.SecKeychainCopyDomainDefault(0, c.byref(keychain))  # kSecPreferencesDomainUser
if error == 0 and keychain.value:
    try:
        error = security.SecKeychainGetStatus(keychain, c.byref(status))
    finally:
        foundation.CFRelease(keychain)
print(json.dumps([error, status.value]))
'''

_PORT_PROBE = r'''
import errno, json, socket, sys
from concurrent.futures import ThreadPoolExecutor


def connect(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=0.4):
            return 0
    except (TimeoutError, socket.timeout):
        return errno.ETIMEDOUT
    except OSError as error:
        return error.errno if error.errno is not None else errno.EIO


ports = json.load(sys.stdin)
with ThreadPoolExecutor(max_workers=16) as pool:
    results = list(pool.map(connect, ports))
print(json.dumps(results))
'''


def _item(key, title, state, detail):
    return dict(key=key, title=title, state=state, detail=detail)


def _tcp_open(core, cfg, host_key, port_key):
    try:
        return core.port_open(cfg[host_key], int(cfg[port_key]))
    except (OSError, KeyError, TypeError, ValueError, OverflowError):
        return False


def _mihomo(core, cfg):
    try:
        connected = bool(core.api_get(cfg, '/version', timeout=2.0).get('version'))
    except Exception:
        connected = False
    listening = _tcp_open(core, cfg, 'upstream_host', 'upstream_port')
    return [
        _item('mihomo', 'Mihomo 控制器', 'ok' if connected else 'fail',
              '控制器已返回版本信息。' if connected else '控制器未返回版本信息，请检查客户端、端点和授权。'),
        _item('mihomo_mixed', 'Mihomo 混合端口', 'ok' if listening else 'fail',
              '已建立 TCP 连接。' if listening else '无法连接配置的混合端口。'),
    ]


def _bridge(core, cfg):
    listening = _tcp_open(core, cfg, 'listen_host', 'listen_port')
    locked = bool(core.forced_lock())
    return [
        _item('bridge', '专属通道监听', 'ok' if listening else 'fail',
              '监听端口可连接。' if listening else '无法连接配置的监听端口。'),
        _item('bridge_lock', '强制锁定', 'fail' if locked else 'ok',
              '守护进程已强制锁定通道。' if locked else '未检测到强制锁定标记。'),
    ]


def _route_error(detail):
    # The verifier may include controller data, exact addresses or node names.
    known = (
        ('请先在接入向导绑定节点', '请先在接入向导绑定节点。'),
        ('不包含可手动选择', '策略组不包含可手动选择的绑定节点。'),
        ('请选择实际代理节点', '绑定目标必须是实际代理节点。'),
        ('请在代理客户端', '请将策略组切换到绑定节点。'),
        ('拒绝授权', 'Mihomo 控制器拒绝授权。'),
        ('在报告代理链前关闭探测连接', 'Mihomo 在报告代理链前关闭探测连接，请检查所选节点的连通性。'),
        ('等待 Mihomo 报告代理链超时', '等待 Mihomo 报告代理链超时，请检查所选节点的连通性。'),
        ('未报告', 'Mihomo 未确认此连接的代理链。'),
        ('走了 WARP', '实测出口使用了 WARP。'),
        ('走了 ', '实测代理链与绑定不符。'),
        ('出口地区', '实测出口地区与配置不符。'),
        ('绑定 IP', '实测出口与绑定 IP 不符。'),
        ('HTTP ', '目标返回了不符合预期的 HTTP 状态。'),
        ('SOCKS5', 'Mihomo 混合端口的 SOCKS5 握手失败。'),
        ('拒绝探测连接', 'Mihomo 拒绝建立探测连接。'),
        ('timed out', '连接或读取探测目标超时。'),
        ('CERTIFICATE_VERIFY_FAILED', '目标的 TLS 证书未通过校验。'),
        ('Connection refused', '探测连接被拒绝。'),
    )
    return next((message for fragment, message in known if fragment in detail), '')


def _routes(core, cfg):
    try:
        verified = core.verify(cfg, all_hosts=True, persist=False)
    except Exception:
        verified = {}
    checks = {check['host']: check for check in verified.get('checks', ())}
    reasons = verified.get('reasons') or ['']
    prerequisite = _route_error(reasons[0]) or '请检查控制器和节点绑定。'
    items = []
    for host in core.PROBE_HOSTS:
        check = checks.get(host)
        if check is None:
            state, detail = 'warn', f'未完成实测。{prerequisite}'
        elif check['ok']:
            state, detail = 'ok', '已通过绑定代理链实测。'
            if host == 'claude.ai' and verified.get('ip'):
                detail += f'出口 {core.mask(verified["ip"])}。'
        else:
            state = 'fail'
            detail = _route_error(check.get('detail', '')) or '未通过目标的连接、TLS 或绑定代理链核验。'
        items.append(_item(f'route:{host}', host, state, detail))
    return items


def _run(argv, project, timeout, *, input_data=None, env=None, stdout=subprocess.PIPE):
    try:
        result = subprocess.run(argv, cwd=project, timeout=timeout, input=input_data,
                                stdin=subprocess.DEVNULL if input_data is None else None,
                                stdout=stdout, stderr=subprocess.PIPE, env=env)
    except subprocess.TimeoutExpired:
        return None, '诊断子进程超时。'
    except (OSError, ValueError):
        return None, '无法启动诊断子进程。'
    return result, ''


def _python_probe(prefix, project, code, payload=None, timeout=5):
    payload = None if payload is None else json.dumps(payload).encode('ascii')
    result, error = _run([*prefix, '-I', '-B', '-S', '-c', code], project, timeout, input_data=payload)
    if error:
        return None, error
    if result.returncode == 0:
        try:
            return json.loads(result.stdout), ''
        except ValueError:
            pass
    return None, '诊断子进程未返回可用结果。'


def _keychain_status(prefix, project):
    data, error = _python_probe(prefix, project, _KEYCHAIN_PROBE)
    if error:
        state, detail = 'warn', error
    else:
        status, flags = data
        if status == -25294:  # errSecNoSuchKeychain
            state, detail = 'na', '未设置可访问的默认用户钥匙串。'
        elif status:
            state, detail = 'warn', f'无法查询默认用户钥匙串状态（OSStatus {status}）。'
        elif flags & 1:  # kSecUnlockStateStatus
            state, detail = 'ok', '默认用户钥匙串已解锁。'
        else:
            state, detail = 'warn', '默认用户钥匙串已锁定。'
    return _item('keychain_status', '默认用户钥匙串', state, detail)


def _file_access(prefix, project):
    home = Path.home()
    db = home / 'Library/Keychains/login.keychain-db'
    app = next((path for path in (Path('/Applications/ego lite.app'), home / 'Applications/ego lite.app')
                if path.is_dir()), None)
    app_label = '~/Applications/ego lite.app' if app and app.is_relative_to(home) else '/Applications/ego lite.app'
    default_cli = home / '.local/bin/ego-browser'
    cli = shutil.which('ego-browser') or (default_cli if default_cli.is_file() else None)
    active = home / '.local/share/ego/active_version_dir'
    bundled = app / 'Contents/Frameworks/ego Framework.framework/Versions/Current' if app else None
    helper = next((path for root in (active, bundled) if root
                   if (path := root / 'Helpers/ego-browser').is_file()), None)
    payload = [[str(db), 'write'], [str(cli) if cli else '', 'exec'], [str(helper) if helper else '', 'read']]
    results, error = _python_probe(prefix, project, _FILE_PROBE, payload)
    db_err, cli_err, runtime_err = results if results is not None else (None, None, None)

    if error:
        keychain = ('warn', error)
    elif db_err == 0:
        keychain = ('ok', '沙盒可按写入方式打开 login.keychain-db。本次未写入，未验证临时文件创建权限。')
    elif db_err == errno.ENOENT:
        keychain = ('na', '未找到登录钥匙串数据库。')
    elif db_err in (errno.EACCES, errno.EPERM, errno.EROFS):
        keychain = ('warn', '沙盒无法按写入方式打开登录钥匙串数据库。')
    else:
        keychain = ('warn', '无法检查登录钥匙串数据库的写入访问。')

    def ego_access(path, result, ready, unavailable, denied):
        if not path:
            return 'na', unavailable
        if error:
            return 'warn', error
        return ('ok', ready) if result == 0 else ('warn', denied)

    return [
        _item('keychain_write', '登录钥匙串数据库', *keychain),
        _item('ego_app', 'Ego Lite 应用', 'ok' if app else 'na',
              f'宿主机安装位置为 {app_label}。' if app else '在系统和用户的「应用程序」目录中未找到。'),
        _item('ego_cli', 'ego-browser 命令', *ego_access(cli, cli_err,
              '启动文件可读取，且有执行权限。本次未启动浏览器。',
              '宿主机未找到 ego-browser 启动文件。', '宿主机有启动文件，沙盒无法读取或执行它。')),
        _item('ego_runtime', 'Ego Lite 运行时', *ego_access(helper, runtime_err,
              'Ego Lite 框架中的 CLI 运行文件可读取。脚本由宿主浏览器进程执行。',
              '未找到 Ego Lite 框架中的 CLI 运行文件。', '宿主机有 CLI 运行文件，沙盒无法读取它。')),
    ]


def _git_executable():
    # Avoid xcrun's installation prompt when the developer tools are absent.
    for path in ('/Library/Developer/CommandLineTools/usr/bin/git',
                 '/Applications/Xcode.app/Contents/Developer/usr/bin/git',
                 '/opt/homebrew/bin/git', '/usr/local/bin/git'):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _git(prefix, project):
    git = _git_executable()
    commands = (
        ('git_index', 'Git 索引', ['ls-files', '--cached', '-z']),
        ('git_history', 'Git 提交历史', ['log', '-1', '--format=%H', '--no-show-signature', '--no-notes', '--']),
    )
    if not git:
        return [_item(key, title, 'na', '未找到可用的 Git。') for key, title, _ in commands]
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(LC_ALL='C', GIT_ALLOW_PROTOCOL='', GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
    base = [git, '--no-pager', '--no-optional-locks', '-c', 'core.fsmonitor=false']
    host_repository = None
    items = []
    for key, title, args in commands:
        result, error = _run([*prefix, *base, *args], project, 4, env=env, stdout=subprocess.DEVNULL)
        if error:
            state, detail = 'warn', error
        elif result.returncode == 0:
            state = 'ok'
            detail = '已读取已跟踪文件的索引。' if key == 'git_index' else '已读取当前分支最近一条提交。'
        elif b'does not have any commits yet' in result.stderr:
            state, detail = 'na', '当前分支还没有提交。'
        elif b'not a git repository' in result.stderr:
            if host_repository is None:
                baseline, _ = _run([*base, 'rev-parse', '--git-dir'], project, 4,
                                   env=env, stdout=subprocess.DEVNULL)
                if baseline is not None:
                    host_repository = baseline.returncode == 0
            if host_repository is False:
                state, detail = 'na', '未检测到可读取的 Git 仓库。'
            else:
                state, detail = 'warn', '沙盒内未找到 Git 元数据，请检查 worktree 和共享元数据的读取权限。'
        elif any(marker in result.stderr for marker in (b'Operation not permitted', b'Permission denied')):
            state, detail = 'warn', '沙盒内无法读取 Git 文件或执行 Git，请检查仓库权限。'
        elif b'dubious ownership' in result.stderr:
            state, detail = 'warn', 'Git 因仓库归属检查拒绝读取。'
        else:
            state, detail = 'warn', 'Git 读取失败，请检查仓库或 worktree 的元数据是否完整。'
        items.append(_item(key, title, state, detail))
    return items


def _ports(prefix, project, permissions, cfg=None):
    try:
        configured = permissions.project_settings(project, cfg=cfg)['ports']
    except (OSError, TypeError, ValueError, KeyError):
        return [_item('loopback', '项目回环端口', 'warn', '无法读取保存的项目端口。')]
    ports = sorted({int(p) for p in configured if isinstance(p, int) and 1024 <= p <= 65535})
    if not ports:
        return [_item('loopback', '项目回环端口', 'na', '未配置项目回环端口。')]
    results, error = _python_probe(prefix, project, _PORT_PROBE, ports, timeout=10)
    if error:
        return [_item('loopback', '项目回环端口', 'warn', error)]
    items = []
    for port, result in zip(ports, results):
        if result == 0:
            state, detail = 'ok', '沙盒内已建立 TCP 连接。'
        elif result == errno.ECONNREFUSED:
            state, detail = 'warn', '连接被拒绝，该端口可能没有监听服务。'
        elif result in (errno.EPERM, errno.EACCES):
            state, detail = 'warn', '沙盒内连接被权限策略拦截。'
        else:
            state, detail = 'warn', '沙盒内未能建立 TCP 连接。'
        items.append(_item(f'loopback:{port}', f'127.0.0.1:{port}', state, detail))
    return items


def _sandbox(core, cfg, project):
    installed = Path(core.GUARD_DIR) / 'claude_code_ide.sb'
    is_installed = installed.is_file()
    import project_permissions as permissions
    level = permissions.profile_name(cfg)
    profile = installed if is_installed else Path(core.PROFILE_DIR) / f'claude_{level}.sb'
    label = '已安装守护沙盒' if is_installed else f'随包 {level} 沙盒'
    if sys.platform != 'darwin':
        return label, [_item('sandbox', '沙盒模拟', 'na', 'XNU 沙盒诊断需要 macOS。')]
    if not profile.is_file() or not os.access('/usr/bin/sandbox-exec', os.X_OK):
        return label, [_item('sandbox', '沙盒模拟', 'warn', '找不到沙盒规则或 sandbox-exec。')]

    try:
        args = permissions.sandbox_args(profile, project, proxy_port=cfg['listen_port'], executable=sys.executable)
    except (KeyError, OSError, ValueError) as error:
        return label, [_item('sandbox', '沙盒模拟', 'fail', str(error))]
    python = [*args, '--', sys.executable]
    result, error = _python_probe(python, project, 'print("true")')
    if error or result is not True:
        return label, [_item('sandbox', '沙盒模拟', 'warn', error or '无法运行沙盒探测。')]

    if permissions.has_managed_policy(profile):
        detail = '使用含托管权限导入的规则启动新子进程。旧规则也可能放行。'
    elif is_installed:
        detail = '使用未导入托管权限的已安装规则启动新子进程。'
    else:
        detail = '未找到已安装规则，使用随包规则启动新子进程。'
    items = [_item('sandbox', '沙盒模拟', 'ok', detail + '结果适用于本次模拟。')]
    with ThreadPoolExecutor(max_workers=4) as pool:
        git = pool.submit(_git, [*args, '--'], project)
        keychain = pool.submit(_keychain_status, python, project)
        files = pool.submit(_file_access, python, project)
        ports = pool.submit(_ports, python, project, permissions, cfg)
        items.extend([*git.result(), keychain.result(), *files.result(), *ports.result()])
    return label, items


def evidence_report(core, cfg, project=None, *, profile='paranoid'):
    """Read a local snapshot without launching clients, creating a project or restarting services."""
    import client_evidence
    import runtime_evidence

    if project is None:
        default = Path(core.HOME) / 'ClaudeWorkspace'
        project = default if default.is_dir() and not default.is_symlink() else None
    if project is not None:
        project = project_permissions.project_path(project)
    if profile == 'off':
        policy = [_item('policy_off', '启动中心沙盒已关闭', 'na',
                        '启动中心将直接调用 claude。若 CLI 已由守护包装器接管，包装器仍会应用自己的规则；可切换至守护 CLI / IDE 查看。')]
    elif project is not None:
        policy = policy_evidence.rows(core, cfg, project, profile=profile)
    else:
        policy = policy_evidence.profile_rows(core, cfg, None, profile=profile)
        policy.append(_item('policy_project', '尚未选择项目', 'na', '在「项目权限」选择文件夹后运行诊断。'))
    components = runtime_evidence.rows(core, cfg, policy_rows=policy if profile == cfg.get('sandbox_profile', 'strict') else None)
    return dict(ok=True, ts=int(time.time()), profile=profile, project=str(project) if project is not None else None,
                clients=client_evidence.rows(core, cfg), components=components, policy=policy)


def report(core, cfg, project):
    """Return a completed report regardless of individual probe outcomes."""
    project = Path(project)
    with ThreadPoolExecutor(max_workers=4) as pool:
        mihomo = pool.submit(_mihomo, core, cfg)
        bridge = pool.submit(_bridge, core, cfg)
        routes = pool.submit(_routes, core, cfg)
        sandbox = pool.submit(_sandbox, core, cfg, project)
        profile, sandbox_items = sandbox.result()
        items = [*mihomo.result(), *bridge.result(), *routes.result(), *sandbox_items]
        if hasattr(core, 'desktop_client_check'):
            items.append(core.desktop_client_check())
    return dict(ok=True, project=str(project), profile=profile, policy=policy_evidence.rows(core, cfg, project, profile=cfg.get('sandbox_profile', 'strict')), items=items)
