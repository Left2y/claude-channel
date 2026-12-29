"""Persist user-approved project grants as an atomic macOS Seatbelt include."""

import fcntl
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

HOME = Path.home()
CONFIG_DIR = HOME / '.config/alma/claude-channel'
GUARD_DIR = Path(os.environ.get('CLAUDE_CHANNEL_STATE') or HOME / '.local/share/claude-channel')
PROFILE_NAME = 'claude_code_ide.sb'
RULES_NAME = 'project-permissions.sb'
HEADER = ';; Claude Channel project permissions '
MARKER = ';; Claude Channel managed permissions'
PROFILES = ('strict', 'daily', 'paranoid')
BLOCKED_PORTS = {
    *range(1080, 1090), 2080, 2081, 6152, 6153, *range(7890, 7900),
    8118, 8888, 9090, 9097, 10808, 10809, 20170, 20171, 20172,
}
LISTENERS = ('port', 'socks-port', 'mixed-port', 'redir-port', 'tproxy-port')


def profile_name(cfg):
    level = cfg.get('sandbox_profile', 'strict')
    if level not in PROFILES:
        raise ValueError('未知的守护沙盒档位')
    return level


def installed_level(path):
    try:
        with Path(path).open(encoding='utf-8') as stream:
            header = stream.read(256)
    except (ValueError, OSError):
        return None
    for level in PROFILES:
        if f'claude_{level}.sb' in header:
            return level
    return 'paranoid'  # Legacy policies predate the profile selector.


def listener_ports(settings):
    ports = set()
    for key in LISTENERS:
        value = settings.get(key, 0)
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError(f'Mihomo 端口无效：{key}')
        if value:
            ports.add(value)
    for key in ('external-controller', 'external-controller-tls'):
        endpoint = settings.get(key)
        if endpoint:
            address = endpoint if '://' in endpoint else 'http://' + endpoint
            port = urlsplit(address).port
            if port:
                ports.add(port)
    return sorted(ports)


def local_rules(cfg, level):
    """Only widen loopback after receiving a fresh controller listener snapshot."""
    if not cfg.get('_service_ports'):
        return ''
    bridge = int(cfg['listen_port'])
    if bridge in cfg['_service_ports']:
        raise ValueError('通道端口与代理监听端口冲突')
    blocked = _reserved_ports(cfg) - {bridge}
    rules = []
    if level in ('daily', 'strict'):
        rules.append('(allow network-outbound (remote tcp "localhost:*"))')
    rules.append('(deny network-outbound')
    rules.extend(f'  (remote tcp "localhost:{port}")' for port in sorted(blocked))
    return '\n'.join(rules) + ')\n'


def screenshot_dir():
    try:
        with (HOME / 'Library/Preferences/com.apple.screencapture.plist').open('rb') as stream:
            value = plistlib.load(stream).get('location')
        if not isinstance(value, str) or not value.startswith(('/', '~/')):
            return None
        folder = (HOME / value[2:] if value.startswith('~/') else Path(value)).resolve(strict=True)
        if HOME in folder.parents and folder.is_dir() and not _has_unsafe_sbpl_chars(folder):
            if not _protected_project(folder) or folder.relative_to(HOME).parts[0] in ('Desktop', 'Pictures'):
                return str(folder)
    except (AttributeError, OSError, ValueError, RuntimeError, plistlib.InvalidFileException):
        pass
    return None


def _has_unsafe_sbpl_chars(value):
    text = str(value)
    return any(ord(c) < 32 or ord(c) == 127 or c in '"()\\' for c in text)


def _is_home_or_ancestor(path):
    return path in (Path('/'), Path('/Users'), HOME) or path in HOME.parents


def _protected_project(path):
    if _is_home_or_ancestor(path):
        return True
    if HOME in path.parents:
        if path in (HOME / 'Desktop', HOME / 'Pictures', HOME / 'Movies', HOME / 'Music'):
            return True
        return path.relative_to(HOME).parts[0] in {
            'Applications', 'Library', '.ssh', '.aws', '.gnupg', '.config', '.local', '.kube', '.docker', '.claude',
        }
    return path.parts[1] in {
        'Applications', 'Library', 'System', 'etc', 'var', 'tmp', 'private', 'usr', 'bin', 'sbin', 'dev', 'opt',
    } or path == Path('/Volumes')


def project_path(value, *, must_exist=True):
    try:
        path = Path(value).expanduser().resolve(strict=must_exist)
    except RuntimeError as exc:
        raise ValueError('无法解析项目目录') from exc
    if _protected_project(path) or (must_exist and not path.is_dir()):
        raise ValueError('请选择具体的项目文件夹')
    if _has_unsafe_sbpl_chars(path):
        raise ValueError('项目路径包含无效字符')
    return path


def _quote(value):
    text = str(value)
    if _has_unsafe_sbpl_chars(text):
        raise ValueError('沙盒规则路径包含无效字符')
    return json.dumps(text, ensure_ascii=False)


def _load_active_cfg():
    cfg_path = os.environ.get('CLAUDE_CHANNEL_CONFIG') or HOME / '.config/alma/claude-channel/config.json'
    try:
        with open(cfg_path, encoding='utf-8') as stream:
            data = json.load(stream)
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError('通道配置格式无效')
    return data


def _reserved_ports(cfg=None):
    if cfg is None:
        cfg = _load_active_cfg()
    reserved = set(BLOCKED_PORTS) | {10808}
    if isinstance(cfg, dict):
        for port in cfg.get('_service_ports', ()):
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('代理监听端口无效')
            reserved.add(port)
        for key in ('listen_port', 'upstream_port', 'mixed_port', 'mixed-port', 'controller_port'):
            val = cfg.get(key)
            if val is None:
                continue
            if not re.fullmatch(r'[1-9][0-9]{0,4}', str(val)) or int(val) > 65535:
                raise ValueError(f'通道配置端口无效：{key}')
            reserved.add(int(val))
        endpoint = str(cfg.get('controller_endpoint') or '').strip()
        if endpoint and (cfg.get('controller_transport') == 'http' or '://' in endpoint or ':' in endpoint):
            if not endpoint.startswith('/'):
                address = endpoint if '://' in endpoint else 'http://' + endpoint
                try:
                    port = urlsplit(address).port
                    if port is not None:
                        reserved.add(port)
                except ValueError as error:
                    raise ValueError('控制器端口无效') from error
    return reserved


def _filter_ports(ports, reserved):
    cleaned = []
    if not isinstance(ports, list):
        return cleaned
    for port in ports:
        if isinstance(port, int) and not isinstance(port, bool) and 1024 <= port <= 65535 and port not in reserved:
            cleaned.append(port)
    return sorted(set(cleaned))


def _read_projects(cfg=None):
    try:
        with (GUARD_DIR / RULES_NAME).open(encoding='utf-8') as stream:
            header = stream.readline()
    except FileNotFoundError:
        return {}
    return _parse_projects_header(header, cfg=cfg)


def _parse_projects_header(header, cfg=None):
    if not header.startswith(HEADER):
        raise ValueError('项目权限文件格式无效')
    projects = json.loads(header[len(HEADER):])
    if not isinstance(projects, dict):
        raise ValueError('项目权限文件格式无效')
    reserved = _reserved_ports(cfg)
    sanitized = {}
    for key, entry in projects.items():
        if not isinstance(entry, dict) or entry.get('path') != key or not Path(key).is_absolute():
            raise ValueError('项目权限记录格式无效')
        if _has_unsafe_sbpl_chars(key) or _protected_project(Path(key)):
            continue
        item = _blank(key)
        for grant in ('git_read', 'ego', 'keychain_write'):
            item[grant] = entry.get(grant) is True
        if item['git_read']:
            pinned = entry.get('git_common_dir')
            if isinstance(pinned, str) and not _has_unsafe_sbpl_chars(pinned):
                item['git_common_dir'] = pinned
            else:
                item['git_read'] = False  # Legacy grants require renewed approval.
        item['ports'] = _filter_ports(entry.get('ports', []), reserved)
        if not _is_blank_entry(item):
            sanitized[key] = item
    return sanitized


def _blank(project):
    return {'path': str(project), 'git_read': False, 'ego': False, 'keychain_write': False, 'ports': []}


def _is_blank_entry(entry):
    return not (
        entry.get('git_read')
        or entry.get('ego')
        or entry.get('keychain_write')
        or entry.get('ports')
    )


def project_settings(project, cfg=None):
    return _read_projects(cfg=cfg).get(str(project), _blank(project))


def _atomic_write(path, text):
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(text)
            stream.close()
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _git_executable():
    # Never fall back to /usr/bin/git xcrun stub (triggers CLT dialog / fails on clean Macs).
    for candidate in (
        '/Library/Developer/CommandLineTools/usr/bin/git',
        '/Applications/Xcode.app/Contents/Developer/usr/bin/git',
        '/opt/homebrew/bin/git',
        '/usr/local/bin/git',
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _metadata_pointer(file, prefix=''):
    # Worktree pointer files are single UTF-8 lines. Never block on a FIFO or
    # follow a substituted symlink when refreshing another project's grants.
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Git 元数据文件无效')
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('Git 元数据路径过长')
    text = raw.decode('utf-8').removesuffix('\n')
    if not text.startswith(prefix):
        raise ValueError('Git 元数据指向无效')
    value = text[len(prefix):]
    if not value or _has_unsafe_sbpl_chars(value):
        raise ValueError('Git 元数据路径无效')
    return (file.parent / value).resolve(strict=True)


def _worktree_matches(project, shared):
    try:
        worktree = _metadata_pointer(project / '.git', 'gitdir: ')
        return (not _has_unsafe_sbpl_chars(worktree) and shared.name == '.git' and
                shared == shared.resolve(strict=True) and worktree.parent == shared / 'worktrees' and
                _metadata_pointer(worktree / 'gitdir') == project / '.git' and
                _metadata_pointer(worktree / 'commondir') == shared)
    except (OSError, ValueError, RuntimeError):
        return False


def _validated_worktree_common(project):
    """Resolve bidirectional Git linked-worktree metadata without spawning external git."""
    try:
        project = Path(project).resolve(strict=True)
        dot_git = project / '.git'
        if _has_unsafe_sbpl_chars(project) or not dot_git.is_file() or dot_git.is_symlink():
            return None
        worktree = _metadata_pointer(dot_git, 'gitdir: ')
        if _has_unsafe_sbpl_chars(worktree) or not worktree.is_dir() or worktree.is_symlink():
            return None
        shared = _metadata_pointer(worktree / 'commondir')
        if (shared.name != '.git' or not shared.is_dir() or shared.is_symlink() or
                _has_unsafe_sbpl_chars(shared) or worktree.parent != shared / 'worktrees' or
                _metadata_pointer(worktree / 'gitdir') != dot_git):
            return None
        protected = (HOME / '.config/alma/claude-channel', GUARD_DIR, HOME / 'Library/Keychains')
        if (_is_home_or_ancestor(shared) or _protected_project(shared.parent) or
                any(shared == p or p in shared.parents or shared in p.parents for p in protected)):
            return None
        return shared
    except (OSError, ValueError, RuntimeError):
        return None


def _git_common(project):
    project = Path(project).resolve(strict=False)
    dot_git = project / '.git'
    if _has_unsafe_sbpl_chars(project) or not dot_git.is_file() or dot_git.is_symlink():
        return None
    git = _git_executable()
    if not git:
        return None
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(
        LC_ALL='C',
        GIT_ALLOW_PROTOCOL='',
        GIT_NO_LAZY_FETCH='1',
        GIT_TERMINAL_PROMPT='0',
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM='1',
    )
    try:
        result = subprocess.run(
            [git, '-c', 'core.fsmonitor=false', 'rev-parse', '--show-toplevel',
             '--absolute-git-dir', '--path-format=absolute', '--git-common-dir'],
            cwd=project,
            env=env,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if result.returncode != 0:
            return None
        lines = result.stdout.splitlines()
        if len(lines) != 3:
            return None
        root, worktree, shared = (Path(line).resolve(strict=True) for line in lines)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        return None

    if root != project or shared.name != '.git' or worktree.parent != shared / 'worktrees':
        return None
    if _has_unsafe_sbpl_chars(shared) or _has_unsafe_sbpl_chars(worktree):
        return None

    if not _worktree_matches(project, shared):
        return None

    # Refuse exposing sensitive channel/keychain/root directories as git common dir.
    protected = (HOME / '.config/alma/claude-channel', GUARD_DIR, HOME / 'Library/Keychains')
    if _is_home_or_ancestor(shared) or any(shared == p or p in shared.parents or shared in p.parents for p in protected):
        return None
    return shared


def _grant_rules(entry, reserved=None):
    project = Path(entry['path'])
    if not project.is_absolute() or _has_unsafe_sbpl_chars(project) or _protected_project(project):
        return ''
    if reserved is None:
        reserved = _reserved_ports()
    clauses = []
    pinned = entry.get('git_common_dir')
    if entry.get('git_read') and isinstance(pinned, str) and not _has_unsafe_sbpl_chars(pinned):
        shared = Path(pinned)
        if shared.is_absolute() and _worktree_matches(project, shared):
            ancestors = [f'(literal {_quote(p)})' for p in reversed(shared.parents) if p not in (Path('/'), HOME)]
            if ancestors:
                clauses.append(f'(allow file-read-metadata {" ".join(ancestors)})')
            clauses.append(f'(allow file-read* file-write* (subpath {_quote(shared)}))')
    if entry.get('ego'):
        aliases = HOME / '.local/share/ego'
        user_apps = HOME / 'Applications'
        ego_sock = GUARD_DIR / 'workbench-ego.sock'
        clauses.append(f'(allow file-read-metadata (literal {_quote(aliases)}) (literal {_quote(user_apps)}))')
        paths = (*[aliases / name for name in ('active_version_dir', 'ego-skills')], HOME / '.local/bin/ego-browser', ego_sock)
        selectors = ' '.join(f'(literal {_quote(p)})' for p in paths)
        clauses.append(f'(allow file-read* (subpath "/Applications/ego lite.app") '
                       f'(subpath {_quote(user_apps / "ego lite.app")}) {selectors})')
        clauses.append(f'(allow network-outbound (literal {_quote(ego_sock)}))')
    if entry.get('keychain_write'):
        directory = _quote(HOME / 'Library/Keychains')
        database = _quote(HOME / 'Library/Keychains/login.keychain-db')
        clauses.extend([
            f'(allow file-read-metadata file-write* (literal {directory}))',
            f'(allow file-read* file-write* (literal {database}) (require-all (subpath {directory}) '
            '(regex #"/Library/Keychains/([.]fl[0-9A-Fa-f]+|lck~login[.]keychain-db|login[.]keychain-db([.][-A-Za-z0-9_]+)?)$")))',
            '(allow mach-lookup (global-name "com.apple.SecurityServer"))',
        ])
    valid_ports = _filter_ports(entry.get('ports', []), reserved)
    if valid_ports:
        remotes = ' '.join(f'(remote tcp "localhost:{port}")' for port in valid_ports)
        clauses.append(f'(allow network-outbound {remotes})')
    if clauses:
        return f'(if (string=? (param "PROJECT_DIR") {_quote(project)}) (begin\n  ' + '\n  '.join(clauses) + '))\n'
    return ''


def _write_projects(projects, cfg=None):
    reserved = _reserved_ports(cfg)
    cleaned = {}
    for key, entry in projects.items():
        item = dict(entry)
        item['ports'] = _filter_ports(item.get('ports', []), reserved)
        cleaned[key] = item
    rules = ''.join(_grant_rules(entry, reserved=reserved) for entry in cleaned.values())
    _atomic_write(GUARD_DIR / RULES_NAME, HEADER + json.dumps(cleaned, ensure_ascii=False) + '\n' + rules)


def has_managed_policy(profile):
    try:
        return (GUARD_DIR / RULES_NAME).is_file() and MARKER in Path(profile).read_text(encoding='utf-8')
    except FileNotFoundError:
        return False


def managed_suffix():
    config_dir = HOME / '.config/alma/claude-channel'
    suffix = (
        f'\n\n{MARKER}\n'
        f'(import {_quote(GUARD_DIR / RULES_NAME)})\n'
        f'(deny file-read* file-write* (subpath {_quote(config_dir)}))\n'
        f'(deny file-write* (subpath {_quote(GUARD_DIR)}))\n'
    )
    network = GUARD_DIR / 'guard-network.sb'
    if network.is_file():
        suffix += f'(import {_quote(network)})\n'
    if os.environ.get('CLAUDE_CHANNEL_CONFIG'):
        config_file = Path(os.environ['CLAUDE_CHANNEL_CONFIG']).resolve()
        suffix += (f'(deny file-read* file-write* (literal {_quote(config_file)}) '
                   f'(literal {_quote(config_file.parent / ".controller_secret")}))\n')
    return suffix


def _attach(profile, cfg=None):
    profile = Path(profile)
    if not profile.is_file():
        return
    original = profile.read_text(encoding='utf-8')
    if not (GUARD_DIR / RULES_NAME).exists():
        _write_projects({}, cfg=cfg)
    base = original.split(f'\n{MARKER}\n', 1)[0].rstrip('\n')
    updated = base + managed_suffix()
    if updated != original:
        _atomic_write(profile, updated)


def guard_profile_text(source, *, text=None):
    """Give nested wrappers read access to the interpreter chosen by the guard."""
    source = Path(source)
    if text is None:
        text = source.read_text(encoding='utf-8')
    if source.name not in ('claude_desktop.sb', 'claude_paranoid.sb'):
        return text
    python = Path(sys.executable).resolve(strict=True)
    stdlib = {Path(sysconfig.get_path(kind)).resolve(strict=True) for kind in ('stdlib', 'platstdlib')}
    framework = next((p for p in (*python.parents, *Path(sys.base_prefix).resolve().parents)
                      if p.name in ('Python.framework', 'Python3.framework')), None)
    directories = {framework} if framework is not None and all(framework in p.parents for p in stdlib) else stdlib
    if any(p == Path('/') or p == HOME or p in HOME.parents for p in directories):
        raise ValueError('Python 运行时根目录无效')
    # The interpreter is supplied by the host launcher. JSON string escaping
    # also preserves spaces and parentheses in a renamed Xcode installation.
    def selector(kind, path):
        return f'({kind} {json.dumps(str(path), ensure_ascii=False)})'
    ancestors = {parent for path in (python, *directories) for parent in path.parents}
    files = [selector('literal', python), *(selector('subpath', p) for p in sorted(directories))]
    return (text + '\n(allow file-read-metadata ' + ' '.join(selector('literal', p) for p in sorted(ancestors)) + ')\n'
            + '(allow file-read* ' + ' '.join(files) + ')\n')


@contextmanager
def _permission_lock():
    GUARD_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(GUARD_DIR / '.project-permissions.lock', flags, 0o600)
    with os.fdopen(fd, 'r+b') as lock:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError('项目权限锁无效')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield


def install_for_guard(cfg=None):
    with _permission_lock():
        cfg = {**(cfg or {}), **_load_active_cfg()}
        if (GUARD_DIR / RULES_NAME).exists():
            projects = _read_projects(cfg=cfg)
            _write_projects(projects, cfg=cfg)
        _atomic_write(GUARD_DIR / 'guard-network.sb', local_rules(cfg, profile_name(cfg)) or ';; bridge only\n')
        _attach(GUARD_DIR / PROFILE_NAME, cfg=cfg)


def revalidate_for_config(cfg, *, publish=None):
    """Publish service ports and their exclusion from project grants under the same lock."""
    rules = GUARD_DIR / RULES_NAME
    if publish is None and not rules.exists():
        return
    with _permission_lock():
        previous = None
        if rules.exists():
            previous = rules.read_text(encoding='utf-8')
            projects = _read_projects(cfg=cfg)
            _write_projects(projects, cfg=cfg)
        if publish is not None:
            try:
                publish()
            except Exception:
                if previous is not None:
                    _atomic_write(rules, previous)
                raise


def _ports(value, cfg):
    if not value.strip():
        return []
    raw = re.split(r'[\s,，]+', value.strip())
    if any(not re.fullmatch(r'[1-9][0-9]{3,4}', part) for part in raw):
        raise ValueError('请输入以逗号分隔的 TCP 端口')
    ports = sorted({int(part) for part in raw})
    reserved = _reserved_ports(cfg)
    if any(not 1024 <= port <= 65535 or port in reserved for port in ports):
        raise ValueError('端口必须在 1024–65535 之间，且不能是代理或专属通道端口')
    return ports


def command(args, cfg):
    profile = GUARD_DIR / PROFILE_NAME
    project = project_path(args.project, must_exist=False) if args.action != 'list' else None
    if args.action == 'set':
        if os.environ.get('CLAUDE_XNU_SANDBOXED') == '1':
            raise ValueError('请在专属通道应用或宿主终端中管理项目权限')
        selected = {
            'path': str(project),
            'git_read': bool(args.git_read),
            'ego': bool(args.ego),
            'keychain_write': bool(args.keychain_write),
        }
        if args.git_read:
            shared = _git_common(project)
            if shared is None:
                raise ValueError('所选目录未检测到有效的双向关联 Git worktree 元数据，请选择 linked worktree 根目录')
            selected['git_common_dir'] = str(shared)
        with _permission_lock():
            cfg = {**(cfg or {}), **_load_active_cfg()}
            selected['ports'] = _ports(args.ports, cfg)
            if not _is_blank_entry(selected) and not project.is_dir():
                raise ValueError('请选择仍存在的项目文件夹')
            projects = _read_projects(cfg=cfg)
            previous = projects.get(str(project), {})
            if (selected.get('git_read') and previous.get('git_read') and
                    selected['git_common_dir'] != previous.get('git_common_dir')):
                raise ValueError('共享 Git 元数据已变更，请撤销旧授权后重新授权')
            _attach(profile, cfg=cfg)
            if _is_blank_entry(selected):
                projects.pop(str(project), None)
            else:
                projects[str(project)] = selected
            _write_projects(projects, cfg=cfg)
    else:
        projects = _read_projects(cfg=cfg)
    result = {
        'ok': True,
        'projects': sorted(projects.values(), key=lambda item: item['path']),
        'active_policy': has_managed_policy(profile),
    }
    if project is not None:
        result['project'] = projects.get(str(project), _blank(project))
    return result


def _trusted_config_root():
    raw = os.environ.get('CLAUDE_CONFIG_DIR') or ''
    if raw:
        try:
            cand = Path(raw).resolve(strict=True)
            orca_root = (HOME / 'Library/Application Support/orca/claude-profiles').resolve(strict=False)
            if (cand.is_dir() and not Path(raw).is_symlink() and not _has_unsafe_sbpl_chars(cand) and
                    (cand == HOME / '.claude' or orca_root in cand.parents)):
                return cand
        except (OSError, RuntimeError):
            pass
    return HOME / '.claude'


def sandbox_args(profile, project, *, proxy_port=10808, executable='/usr/bin/python3', network_rules=''):
    """Build a sandbox command for the selected project and executable."""
    excluded = {Path('/'), Path('/Users'), HOME, *HOME.parents}

    def parents(path, limit=3, pad=True):
        roots = [str(p) for p in [path, *path.parents] if p not in excluded]
        if pad:
            return (roots + [str(HOME / 'ClaudeWorkspace')] * limit)[:limit]
        return roots[:limit]

    project = project_path(project)
    binary = Path(shutil.which(executable) or executable).resolve()
    ext = binary.parent
    if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
        raise ValueError('通道监听端口无效')
    args = ['/usr/bin/sandbox-exec', '-f', str(profile)]
    if network_rules:
        args = ['/usr/bin/sandbox-exec', '-p', Path(profile).read_text(encoding='utf-8') + '\n' + network_rules]
    fields = {
        'HOME_DIR': HOME,
        'SCREENSHOTS': screenshot_dir() or HOME / 'Desktop',
        'PROJECT_DIR': project,
        'EXT_BIN_DIR': ext,
        'EXT_BIN_PATH': binary,
        'PROXY_PORT': proxy_port,
        # Installed v3.2 profiles interpolate IDE_PORT even for non-IDE processes.
        # Reusing the bridge adds no additional endpoint to the network policy.
        'IDE_PORT': proxy_port,
        'CLAUDE_CONFIG_ROOT': _trusted_config_root(),
    }
    proj_roots = parents(project, limit=6, pad=False)
    for i, p in enumerate((proj_roots + [str(HOME / 'ClaudeWorkspace')] * 3)[:3], 1):
        fields[f'PROJECT_P{i}'] = p
    for i, p in enumerate(proj_roots[3:6], 4):
        fields[f'PROJECT_P{i}'] = p
    fields.update({f'EXT_P{i}': p for i, p in enumerate(parents(ext, limit=3, pad=True), 1)})
    shared_git = _validated_worktree_common(project)
    if shared_git is not None:
        fields['GIT_COMMON_DIR'] = shared_git
        git_ancestors = [str(p) for p in shared_git.parents if p not in excluded]
        for i, ancestor in enumerate(git_ancestors[:6], 1):
            fields[f'GIT_P{i}'] = ancestor
    for key, value in fields.items():
        args.extend(['-D', f'{key}={value}'])
    return args
