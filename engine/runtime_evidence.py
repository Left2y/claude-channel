"""Read-only provenance checks and the two services' private startup evidence."""
import asyncio
import ctypes
import hashlib
import json
import os
import plistlib
import re
import stat
import sys
import time
from contextlib import asynccontextmanager, suppress
from functools import lru_cache
from pathlib import Path
from xml.parsers.expat import ExpatError


# These Python modules are imported by the bridge and by the guard's copy of channel.
# The guard additionally executes its own script. Profiles are compared separately.
ENGINE_MODULES = ('channel.py', 'bridge_policy.py', 'mihomo.py', 'project_permissions.py', 'client_evidence.py',
                  'runtime_evidence.py', 'clash_override.py', 'exit_history.py')
TOOLS = ('claude-pasteboard', 'osascript')
GUARD_SCRIPT = 'claude_ip_guard.py'
WRAPPER = 'claude_cli_sandbox.sh'
BRIDGE_RECORD = 'bridge-runtime.json'
HEARTBEAT_INTERVAL = 10
MAX_AGE = 45
BUNDLE_ID = 'app.alma.claude-channel-1to1'


class _ProcBsdInfo(ctypes.Structure):
    # sys/proc_info.h: PROC_PIDTBSDINFO. Its timeval identifies a process across PID reuse.
    _fields_ = [('flags_status_xstatus', ctypes.c_uint32 * 3), ('pid', ctypes.c_uint32),
                ('ppid', ctypes.c_uint32), ('uid', ctypes.c_uint32),
                ('other_ids_reserved', ctypes.c_uint32 * 6), ('names', ctypes.c_char * 48),
                ('file_job_tty_fields', ctypes.c_uint32 * 6),
                ('start_sec', ctypes.c_uint64), ('start_usec', ctypes.c_uint64)]


@lru_cache(maxsize=1)
def _proc_pidinfo():
    func = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidinfo
    func.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    func.restype = ctypes.c_int
    return func


def process_start(pid):
    """Kernel start time of this user's process, or an empty string when unverifiable."""
    if sys.platform != 'darwin' or type(pid) is not int or not 1 < pid <= 0x7fffffff:
        return ''
    info = _ProcBsdInfo()
    size = ctypes.sizeof(info)
    try:
        count = _proc_pidinfo()(pid, 3, 0, ctypes.byref(info), size)
    except (OSError, AttributeError):
        return ''
    if count == size and info.pid == pid and info.uid == os.getuid() and info.start_sec and info.start_usec < 1000000:
        return f'{info.start_sec}.{info.start_usec:06d}'
    return ''


def _digest(root, names, *, started_ns=None, engine_digest='', executable=False):
    """Fingerprint the fixed public source files. Reject swaps or edits during capture."""
    result = hashlib.sha256(b'claude-channel-runtime-v1\0' + engine_digest.encode('ascii'))
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            original = os.fstat(directory)
            if started_ns is not None and original.st_ctime_ns > started_ns:
                return ''
            for name in names:
                fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
                with os.fdopen(fd, 'rb') as stream:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or (started_ns is not None and info.st_ctime_ns > started_ns):
                        return ''
                    if executable and not os.access(root / name, os.X_OK):
                        return ''
                    content = hashlib.sha256()
                    for block in iter(lambda: stream.read(65536), b''):
                        content.update(block)
                    if os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
                        return ''
                    result.update(name.encode('ascii') + b'\0' + content.digest())
            latest = os.stat(root, follow_symlinks=False)
            if not os.path.samestat(original, latest) or original.st_ctime_ns != latest.st_ctime_ns:
                return ''
        finally:
            os.close(directory)
    except (OSError, ValueError):
        return ''
    return result.hexdigest()


def _guard_digest(engine_digest, daemon_dir, started_ns=None):
    return _digest(daemon_dir, (GUARD_SCRIPT,), started_ns=started_ns, engine_digest=engine_digest) if engine_digest else ''


def _guard_install_digest(code, engine, daemon, wrapper_dir, *, installed=False):
    """Inputs consumed by refresh_profiles, the staged wrapper and its actual launch copy."""
    if not code:
        return ''
    resources = ((engine / 'profiles', ('claude_paranoid.sb', 'claude_strict.sb', 'claude_daily.sb')),
                 (daemon / 'profiles', ('claude_desktop.sb', 'claude_updater.sb')),
                 (daemon, (WRAPPER,)))
    for root, names in resources:
        code = _digest(root, names, engine_digest=code)
        if not code:
            return ''
    return _digest(wrapper_dir, (WRAPPER,), engine_digest=code, executable=installed)


def startup_identity(core, guard_dir=None):
    """Called once on service startup. Future heartbeats reuse this snapshot."""
    start = process_start(os.getpid())
    if not start:
        return {}
    seconds, micros = start.split('.')
    # Do not attribute a file generation published after the process started to its loaded code.
    started_ns = int(seconds) * 1000000000 + int(micros) * 1000 + 999
    digest = _digest(Path(core.__file__).parent, ENGINE_MODULES, started_ns=started_ns)
    if guard_dir is not None:
        digest = _guard_digest(digest, guard_dir, started_ns)
    return {'start': start, 'digest': digest} if digest else {}


def _publish_bridge(core, path, identity):
    core._ensure_private_dir(core.STATE_DIR)
    core.write_json(path, {'pid': os.getpid(), 'updated_at': int(time.time()), 'runtime': identity})


async def _pulse(core, identity):
    path = Path(core.STATE_DIR) / BRIDGE_RECORD
    while True:
        try:
            await asyncio.to_thread(_publish_bridge, core, path, identity)
        except OSError:
            pass  # A reporting failure expires the evidence without interrupting the listener.
        await asyncio.sleep(HEARTBEAT_INTERVAL)


@asynccontextmanager
async def bridge_heartbeat(core):
    identity = startup_identity(core)
    if not identity:
        yield
        return
    task = asyncio.create_task(_pulse(core, identity))
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


def _small_file(root, name, *, private=False):
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if private and (parent.st_uid != os.getuid() or parent.st_mode & 0o077):
            raise ValueError('unsafe evidence directory')
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (private and (info.st_uid != os.getuid() or
                                                               info.st_mode & 0o077 or info.st_nlink != 1)):
                raise ValueError('unsafe evidence file')
            data = stream.read(65537)
            if len(data) > 65536:
                raise ValueError('oversized evidence file')
            return data
    finally:
        os.close(directory)


def _live_digest(path, pid):
    try:
        record = json.loads(_small_file(path.parent, path.name, private=True))
        if not isinstance(record, dict) or type(record.get('pid')) is not int or record['pid'] != pid:
            return ''
        timestamp = record.get('updated_at')
        runtime = record.get('runtime')
        if type(timestamp) is not int or not 0 <= int(time.time()) - timestamp <= MAX_AGE or not isinstance(runtime, dict):
            return ''
        digest = runtime.get('digest')
        if isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest):
            start = process_start(pid)
            if start and start == runtime.get('start') and int(start.partition('.')[0]) <= timestamp:
                return digest
    except (OSError, ValueError, RecursionError):
        pass
    return ''


def bridge_matches(core, pid):
    """Require a fresh, PID-bound fingerprint matching this engine's bridge policy."""
    expected = _digest(Path(core.__file__).resolve().parent, ENGINE_MODULES)
    return bool(expected and expected == _live_digest(Path(core.STATE_DIR) / BRIDGE_RECORD, pid))


def _row(key, title, state, label, detail):
    return dict(key=key, title=title, state=state, label=label, detail=detail)


def _origin(engine, installed):
    app = engine.parent.parent
    is_bundle = engine.name == 'Resources' and engine.parent.name == 'Contents' and app.suffix == '.app'
    if not is_bundle:
        if engine == installed:
            return _row('runtime_app', 'App 发行版本', 'na', '已安装 CLI', '当前从持久化引擎运行，未读取 App 发行信息。'), '当前安装副本'
        return _row('runtime_app', 'App 发行版本', 'na', '源码 CLI', '当前从源码 CLI 运行，使用源码目录作为版本比较基准。'), '当前源码'
    try:
        info = plistlib.loads(_small_file(engine.parent, 'Info.plist'))
        version, build = info.get('CFBundleShortVersionString'), info.get('CFBundleVersion')
        if (info.get('CFBundleIdentifier') == BUNDLE_ID and isinstance(version, str) and isinstance(build, str)
                and all(re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,8}){0,2}', value) for value in (version, build))):
            return _row('runtime_app', 'App 发行版本', 'ok', '应用包', f'v{version}（构建 {build}） · {BUNDLE_ID}'), '当前应用包'
    except (OSError, ValueError, AttributeError, ExpatError, plistlib.InvalidFileException):
        pass
    return _row('runtime_app', 'App 发行版本', 'warn', '未知', '当前应用包的版本、构建号或标识无法确认。'), '当前应用包'


def _disk_row(key, title, root, expected, actual, baseline, action):
    try:
        os.lstat(root)
    except FileNotFoundError:
        return _row(key, title, 'na', '未安装', f'未找到持久化副本。{action}')
    except OSError:
        return _row(key, title, 'warn', '未知', '无法读取持久化目录。')
    if not actual:
        return _row(key, title, 'warn', '待刷新', f'持久化资源缺失、权限异常、读取失败或正在更换。{action}')
    if not expected:
        return _row(key, title, 'warn', '待比对', f'磁盘指纹 {actual[:12]}。{baseline}的代码缺失或无法读取，请核对来源。')
    detail = f'{baseline} {expected[:12]} · 磁盘 {actual[:12]}。'
    if actual != expected:
        return _row(key, title, 'warn', '有差异', detail + action)
    if baseline == '当前安装副本':
        return _row(key, title, 'na', '待比对', f'磁盘指纹 {actual[:12]}。请从 App 打开诊断以核对发行包。')
    return _row(key, title, 'ok', '一致', detail)


def _running_row(key, title, path, pid, expected, actual, baseline, name):
    digest = _live_digest(path, pid)
    if not digest:
        return _row(key, title, 'warn', '未知', f'已检测到{name} PID {pid}，缺少与该进程匹配的近期启动指纹。稍后复查，旧版进程需重新启动。')
    detail = f'PID {pid} · 启动指纹 {digest[:12]}。'
    if not expected:
        return _row(key, title, 'na', '待比对', detail + f'无法读取{baseline}的参考指纹。')
    if expected == digest:
        return _row(key, title, 'ok', '一致', detail + f'与{baseline}一致。')
    reason = '磁盘已更新，' if actual == expected else f'与{baseline}不同，'
    return _row(key, title, 'warn', '待刷新', detail + reason + f'请从当前 App 重新启动{name}后复查。')


def _bridge_row(core, cfg, path, reference, disk, baseline):
    key, title = 'runtime_bridge', '桥接引擎 · 运行中'
    listening, owned, _, pid = core._bridge_running(cfg)
    if listening and owned and pid > 1:
        return _running_row(key, title, path, pid, reference, disk, baseline, '通道')
    # A reconfigured bridge stays alive on its original endpoint until restarted.
    pids = {pid for pid in (core._launchd_pid(core.PLIST_LABEL), core._standalone_pid()) if pid > 1}
    if pids:
        details = [_running_row(key, title, path, pid, reference, disk, baseline, '通道')['detail'] for pid in sorted(pids)]
        return _row(key, title, 'warn', '监听待核对', ' '.join(details) + ' 当前配置地址未确认由上述进程监听。请核对监听设置并重新启动通道。')
    if listening:
        return _row(key, title, 'warn', '未知', '监听端口已打开，无法确认属于本通道。请核对端口占用。')
    return _row(key, title, 'na', '未检测到', '当前配置的地址未检测到通道监听。请核对设置，按需启动通道。')


def _policy_row(core, cfg, policy_rows, baseline):
    key, title = 'runtime_ide_policy', '已安装 IDE 策略'
    profile = Path(core.GUARD_DIR) / 'claude_code_ide.sb'
    try:
        if not stat.S_ISREG(profile.lstat().st_mode):
            return _row(key, title, 'warn', '未知', '已安装策略文件类型异常，无法核对。')
        if policy_rows is None:
            import policy_evidence
            policy_rows = policy_evidence.profile_rows(core, cfg, None, profile=cfg.get('sandbox_profile', 'strict'))
        snapshot = {item['key']: item for item in policy_rows}
        source = snapshot.get('policy_source', {})
        if source.get('installed') is not True or source.get('state') != 'ok':
            return _row(key, title, 'na', '未知', '本次规则快照未能确认已安装策略及其基线。请重新检测。')
        compared = [snapshot.get(k, {}).get('state') for k in ('policy_base', 'policy_managed')]
    except FileNotFoundError:
        return _row(key, title, 'na', '未安装', '未找到守护安装的 IDE 策略。需要此策略时请启用守护后复查。')
    except (OSError, ValueError):
        return _row(key, title, 'warn', '未知', '无法读取或比较已安装策略。')
    if compared == ['ok', 'ok']:
        if baseline == '当前安装副本':
            return _row(key, title, 'na', '待比对', '策略与持久化引擎的基线和托管增补相符。从 App 打开诊断可核对发行包。')
        return _row(key, title, 'ok', '一致', f'磁盘策略与{baseline}的基线、守护增补和托管授权相符。策略指纹见 IDE 策略检查。')
    if 'warn' in compared or 'fail' in compared:
        return _row(key, title, 'warn', '待核对', '已安装基线或托管增补有差异或无法确认。请查看 IDE 策略检查，再决定是否刷新守护。')
    return _row(key, title, 'na', '未知', '证据不足，未能确认已安装基线和托管授权。')


def rows(core, cfg, *, policy_rows=None):
    """Compare the report source, persistent installs and kernel-bound startup records."""
    engine = Path(core.__file__).resolve().parent
    installed = Path(core.INSTALLED_ENGINE_DIR)
    installed = installed.parent.resolve() / installed.name
    state = Path(core.STATE_DIR)
    guard_dir = Path(core.GUARD_DIR)
    app_row, baseline = _origin(engine, installed)
    reference_daemon = engine / 'daemon'
    if baseline == '当前源码' and not reference_daemon.exists():
        reference_daemon = engine.parent / 'daemon'
    reference = _digest(engine, ENGINE_MODULES)
    disk = reference if engine == installed else _digest(installed, ENGINE_MODULES)
    guard_code = _guard_digest(disk, guard_dir / 'daemon')
    reference_files, disk_files = reference, disk
    if (engine / 'tools').exists() or (installed / 'tools').exists():
        reference_files = _digest(engine / 'tools', TOOLS, engine_digest=reference, executable=True) if reference else ''
        disk_files = _digest(installed / 'tools', TOOLS, engine_digest=disk, executable=True) if disk else ''
    packaged_code = _guard_digest(reference, reference_daemon)
    guard_disk = _guard_install_digest(guard_code, installed, guard_dir / 'daemon', guard_dir, installed=True)
    guard_ref = _guard_install_digest(packaged_code, engine, reference_daemon, reference_daemon)
    engine_row = _disk_row('runtime_engine_disk', '桥接引擎 · 磁盘', installed, reference_files, disk_files, baseline,
                           '从当前 App 启动通道可刷新引擎。')
    guard_disk_row = _disk_row('runtime_guard_disk', '守护引擎 · 磁盘', guard_dir / 'daemon', guard_ref, guard_disk,
                               baseline, '请从当前 App 重新启用守护，以刷新脚本、可执行包装器和沙盒规则。')
    bridge = _bridge_row(core, cfg, state / BRIDGE_RECORD, reference, disk, baseline)
    guard_pid = core._launchd_pid(core.GUARD_LABEL)
    if guard_pid > 1:
        guard = _running_row('runtime_guard', '守护引擎 · 运行中', guard_dir / 'status.json', guard_pid,
                             guard_code if engine == installed else packaged_code, guard_code, baseline, '守护')
    else:
        guard = _row('runtime_guard', '守护引擎 · 运行中', 'na', '未检测到', 'launchd 未提供运行中的守护 PID。按需启用守护后复查。')
    return [app_row, engine_row, bridge, guard_disk_row, guard, _policy_row(core, cfg, policy_rows, baseline)]
