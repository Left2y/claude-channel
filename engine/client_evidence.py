"""Last observed, route-checked Claude service tunnels, without destination history."""

import asyncio
import ctypes
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import time
from functools import lru_cache

import mihomo
import runtime_evidence


CLIENTS = {'code': 'Claude Code / IDE', 'chrome': '专属 Chrome', 'desktop': 'Claude Desktop'}
MAX_AGE = 300
REFRESH_INTERVAL = 30
_CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
_CHROME_HELPER = re.compile(r'/Applications/Google Chrome\.app/Contents/Frameworks/Google Chrome Framework\.framework/'
                            r'Versions/[0-9]+(?:\.[0-9]+)+/Helpers/(?P<helper>Google Chrome Helper(?: \(Aperitif\))?)'
                            r'\.app/Contents/MacOS/(?P=helper)')
_DESKTOP = '/Applications/Claude.app/Contents/MacOS/Claude'
_DESKTOP_HELPER = '/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper'
_NETWORK_SERVICE = {b'--type': b'utility', b'--utility-sub-type': b'network.mojom.NetworkService'}


def service_target(host, port):
    return port == 443 and host.lower().removesuffix('.') in ('claude.ai', 'api.anthropic.com')


def _binding(cfg):
    # Hash the effective config so even a controller or policy-only change invalidates the observation.
    payload = json.dumps(cfg, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _record_path(core, client):
    return os.path.join(core.STATE_DIR, 'client-' + client + '.json')


def _read_record(core, client):
    fd = os.open(_record_path(core, client), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or info.st_size > 1024):
            raise ValueError('untrusted evidence')
        record = json.loads(stream.read(1025))
    if (not isinstance(record, dict) or record.get('version') != 1 or type(record.get('at')) is not int
            or not 0 < record['at'] < 2**34 or type(record.get('pid')) is not int or record['pid'] <= 1
            or not isinstance(record.get('start'), str) or not isinstance(record.get('binding'), str)
            or not re.fullmatch('[a-f0-9]{64}', record['binding']) or type(record.get('current')) is not bool):
        raise ValueError('invalid evidence')
    return record


def rows(core, cfg):
    records = {}
    for client in CLIENTS:
        try:
            records[client] = _read_record(core, client)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError):
            records[client] = None
    now = time.time()
    pid, start = 0, ''
    binding = _binding(cfg)
    if any(record and record['current'] and record['binding'] == binding and 0 <= now - record['at'] <= MAX_AGE
           for record in records.values()):
        if not core.forced_lock() and (core.fresh_state(cfg) or {}).get('ok'):
            up, owned, _, bridge_pid = core._bridge_running(cfg)
            if up and owned and bridge_pid > 1:
                pid, start = bridge_pid, runtime_evidence.process_start(bridge_pid)
    items = []
    for key, title in CLIENTS.items():
        state, label = 'na', '尚未观测'
        detail = '尚未观测到此客户端经通道访问 Claude 服务的已核验连接。'
        record = records.get(key)
        if key in records and record is None:
            state, label, detail = 'warn', '无法读取', '观测记录不可读取或格式无效。'
        elif record:
            at = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(record['at']))
            if (start and record['pid'] == pid and record['start'] == start and record['binding'] == binding
                    and record['current'] and 0 <= now - record['at'] <= MAX_AGE):
                state, label = 'ok', '近期已观测'
                detail = f'{at} 此客户端的一次 Claude 服务连接经本通道通过绑定代理链核验。'
            else:
                label = '历史记录'
                detail = f'上次观测于 {at}。当前时段、配置及运行中的通道尚无可确认的连接记录。'
        items.append(dict(key='client_' + key, title=title, state=state, label=label, detail=detail))
    return items


@lru_cache(maxsize=1)
def _sysctl():
    fn = ctypes.CDLL('/usr/lib/libSystem.B.dylib').sysctl
    fn.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                   ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t)
    fn.restype = ctypes.c_int
    return fn


def _switches_match(data, size, expected):
    # Darwin KERN_PROCARGS2 is argc, executable path, padding, argv, then environment.
    # Inspect only the named switches, respecting NUL boundaries, argc, and `--`.
    if size < 4:
        return False
    argc = struct.unpack_from('=i', data)[0]
    end = data.find(0, 4, size)
    if end < 0 or not 1 <= argc <= 65536:
        return False
    pos = end
    while pos < size and not data[pos]:
        pos += 1
    seen = set()
    for index in range(argc):
        end = data.find(0, pos, size)
        if end < 0:
            return False
        if index and data.startswith(b'--', pos, end):
            if end == pos + 2:
                break
            for switch, value in expected.items():
                if data.startswith(switch, pos, end):
                    after = pos + len(switch)
                    if after == end or data[after] == ord('='):
                        if switch in seen or data[pos:end] != switch + b'=' + value:
                            return False
                        seen.add(switch)
        pos = end + 1
    return len(seen) == len(expected)


def _has_switches(pid, expected):
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
    size = ctypes.c_size_t()
    fn = _sysctl()
    if fn(mib, 3, None, ctypes.byref(size), None, 0) or not 4 <= size.value <= 2**22:
        return False
    data = bytearray(size.value)
    buf = (ctypes.c_ubyte * len(data)).from_buffer(data)
    return fn(mib, 3, buf, ctypes.byref(size), None, 0) == 0 and _switches_match(data, size.value, expected)


def _signed(pid, team, identifier):
    # A numeric target checks the running code object. No signer data comes from argv or a filename.
    requirement = f'anchor apple generic and certificate leaf[subject.OU] = "{team}" and identifier "{identifier}"'
    return subprocess.run(['/usr/bin/codesign', '--verify', '-R=' + requirement, str(pid)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2).returncode == 0


def _parent(pid):
    result = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'ppid='], capture_output=True, timeout=1)
    text = result.stdout.strip()
    return int(text) if result.returncode == 0 and text.isdigit() else 0


def _cli_path(core, path):
    name = os.path.basename(path)
    if os.path.dirname(path) == os.path.join(core.HOME, '.local/share/claude/versions'):
        return bool(re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?', name))
    if os.path.dirname(path) == os.path.join(core.GUARD_DIR, 'originals'):
        return bool(re.fullmatch(r'cli-[a-zA-Z0-9_-]+', name))
    if path in core._CLI_WRAPPER_LOCATIONS:
        return True
    npm_suffix = '/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe'
    if path in (base + npm_suffix for base in ('/opt/homebrew', '/usr/local', core.HOME + '/.npm-global')):
        return True
    if re.fullmatch(r'/(?:opt/homebrew|usr/local)/Caskroom/claude-code/[0-9.]+/claude(?:-darwin-(?:arm64|x64))?', path):
        return True
    return bool(re.fullmatch(re.escape(core.HOME) + r'/\.(?:vscode|cursor|windsurf|trae)/extensions/'
                             r'anthropic\.claude-code-\d+\.\d+\.\d+(?:-darwin-(?:arm64|x64))?/'
                             r'resources/native-binary/claude', path))


def identify(core, client, skip):
    pid, peer, local = client
    try:
        path = mihomo._process_path(pid)
        if path == _CHROME or _CHROME_HELPER.fullmatch(path):
            kind, main, team, identifier = 'chrome', _CHROME, 'EQHXZ8M8AV', 'com.google.Chrome'
        elif path in (_DESKTOP, _DESKTOP_HELPER):
            kind, main, team, identifier = 'desktop', _DESKTOP, 'Q6L2SF6YDW', 'com.anthropic.claudefordesktop'
        elif _cli_path(core, path):
            kind, main, team, identifier = 'code', path, 'Q6L2SF6YDW', 'com.anthropic.claude-code'
        else:
            return None
        if kind in skip:
            return None
        root = pid
        if path != main:
            root = _parent(pid)
            if (root <= 1 or mihomo._process_path(root) != main or not _has_switches(pid, _NETWORK_SERVICE)
                    or not _signed(pid, team, identifier + '.helper')):
                return None
        if kind == 'chrome':
            profile = os.path.join(core.GUARD_DIR, 'claude-web-profile')
            if not _has_switches(root, {b'--user-data-dir': os.fsencode(profile)}):
                return None
        if not _signed(root, team, identifier):
            return None
        # Recheck the directional socket after inspecting the process to exclude exits/PID reuse.
        if core._same_user_client_pid(peer, local) == pid:
            return kind
    except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired):
        pass
    return None


class Session:
    def __init__(self, core):
        self.core = core
        self.pid = os.getpid()
        self.start = runtime_evidence.process_start(self.pid)
        self.records = {}
        self.pending = set()
        self.epoch = 0

    def schedule(self, client, cfg):
        # Never delay application traffic for optional attribution, or queue an unbounded backlog.
        if not self.start or len(self.pending) >= 4:
            return
        task = asyncio.create_task(self._capture(client, cfg, self.epoch))
        self.pending.add(task)
        task.add_done_callback(self.pending.discard)

    async def _capture(self, client, cfg, epoch):
        now = time.time()
        recent = {key for key, record in self.records.items() if record['current']
                  and 0 <= now - record['at'] < REFRESH_INTERVAL}
        kind = await asyncio.to_thread(identify, self.core, client, recent)
        if (kind and self.epoch == epoch and self.core.STATE.get('cfg') is cfg
                and self.core.STATE.get('ok') and not self.core.forced_lock()):
            self.observe(kind, cfg)

    def _save(self, kind, record):
        try:
            self.core._ensure_private_dir(self.core.STATE_DIR)
            self.core.write_json(_record_path(self.core, kind), record)
        except OSError:
            return False
        return True

    def observe(self, kind, cfg):
        now = int(time.time())
        previous = self.records.get(kind)
        if previous and previous['current'] and 0 <= now - previous['at'] < REFRESH_INTERVAL:
            return
        record = dict(version=1, current=True, at=now, pid=self.pid, start=self.start, binding=_binding(cfg))
        if self._save(kind, record):
            self.records[kind] = record

    def invalidate(self):
        # Keep the last timestamp as history. Subsequent successful tunnels repopulate each client separately.
        self.epoch += 1
        for kind, record in self.records.items():
            if record['current'] and self._save(kind, dict(record, current=False)):
                record['current'] = False


def record_browser(core, pid, timezone, port):
    """Only the profile owner can supply a durable launch observation."""
    start = runtime_evidence.process_start(pid)
    profile = os.path.join(core.GUARD_DIR, 'claude-web-profile')
    if (not start or not core.is_valid_tz(timezone) or not 1024 <= port <= 65535
            or mihomo._process_path(pid) != _CHROME
            or not _has_switches(pid, {b'--user-data-dir': os.fsencode(profile)})
            or runtime_evidence.process_start(pid) != start):
        raise ValueError('无法核实专属浏览器进程')
    core.write_json(os.path.join(core.STATE_DIR, 'browser-launch.json'),
                    dict(pid=pid, start=start, tz=timezone, listen_port=port))


def browser_restart_required(core, cfg):
    try:
        record = core._json_object(os.path.join(core.STATE_DIR, 'browser-launch.json'))
        start = record.get('start')
        pid = record['pid']
        current_tz = core.effective_tz(cfg) if hasattr(core, 'effective_tz') else cfg['tz']
        return bool(start and runtime_evidence.process_start(pid) == start
                    and mihomo._process_path(pid) == _CHROME
                    and (record['tz'] != current_tz or record['listen_port'] != cfg['listen_port']))
    except (OSError, KeyError, ValueError, TypeError):
        return False


def record_desktop(core, pid, timezone, port):
    """Record a sandboxed Claude Desktop launch observation for TZ/port drift detection."""
    start = runtime_evidence.process_start(pid)
    if not start or not core.is_valid_tz(timezone) or not 1024 <= port <= 65535:
        raise ValueError('无法核实桌面端进程')
    core.write_json(os.path.join(core.STATE_DIR, 'desktop-launch.json'),
                    dict(pid=pid, start=start, tz=timezone, listen_port=port))


def desktop_restart_required(core, cfg):
    try:
        record = core._json_object(os.path.join(core.STATE_DIR, 'desktop-launch.json'))
        start = record.get('start')
        pid = record['pid']
        current_tz = core.effective_tz(cfg) if hasattr(core, 'effective_tz') else cfg['tz']
        proc_path = mihomo._process_path(pid)
        if proc_path and proc_path != _DESKTOP:
            return False
        return bool(start and runtime_evidence.process_start(pid) == start
                    and (record['tz'] != current_tz or record['listen_port'] != cfg['listen_port']))
    except (OSError, KeyError, ValueError, TypeError):
        return False
