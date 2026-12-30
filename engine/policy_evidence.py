"""Read-only evidence for the profile selected by a new guarded CLI/IDE launch."""
import difflib
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

import project_permissions as permissions


# sandbox_check is variadic. Declaring its fixed arguments is required on arm64.
# Query existing filesystem objects only. No opening, creation or directory listing.
_CHECK = '''
import ctypes, json, os, sys
check = ctypes.CDLL('/usr/lib/libsandbox.1.dylib').sandbox_check
check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
check.restype = ctypes.c_int
result = []
for path in json.load(sys.stdin):
    target = ctypes.c_char_p(os.fsencode(path))
    result.append([check(os.getpid(), op, 1, target)
                   for op in (b'file-read-data', b'file-write-data')])
print(json.dumps(result))
'''


def _item(key, title, state, detail):
    return dict(key=key, title=title, state=state, detail=detail)


def _paths(core, level):
    if level not in ('daily', 'strict', 'paranoid'):
        raise ValueError('未知沙盒档位')
    baseline = Path(core.PROFILE_DIR) / f'claude_{level}.sb'
    installed = Path(core.GUARD_DIR) / permissions.PROFILE_NAME
    return (installed if permissions.installed_level(installed) == level else baseline), baseline


def _origin(core):
    engine = Path(core.PROFILE_DIR).absolute().parent
    installed = Path(getattr(core, 'INSTALLED_ENGINE_DIR', Path(core.GUARD_DIR) / 'engine')).absolute()
    if engine == installed:
        return '持久化 CLI 副本'
    if engine.name == 'Resources' and engine.parent.name == 'Contents' and engine.parent.parent.suffix == '.app':
        return '当前 App 包'
    return '源码 CLI'


def _generation(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return None
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _selection(core, level):
    selected, baseline = _paths(core, level)
    paths = [selected, baseline]
    if selected != baseline:
        paths.append(Path(core.GUARD_DIR) / permissions.RULES_NAME)
        network = Path(core.GUARD_DIR) / 'guard-network.sb'
        if network.exists() or network.is_symlink():
            paths.append(network)
    return selected, baseline, {path: _generation(path) for path in paths}


def _snapshot(path):
    limit = 4 * 1024 * 1024
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise OSError('规则文件无法安全读取')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise OSError('规则文件过大')
        return data


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _diff(before, after):
    left, right = before.splitlines(), after.splitlines()
    added, removed = [], 0
    for tag, i, j, k, l in difflib.SequenceMatcher(None, left, right, autojunk=False).get_opcodes():
        if tag != 'equal':
            removed += j - i
            added.extend(right[k:l])
    names = [name for name in ('Documents', 'Downloads') if any(
        name in line and not line.lstrip().startswith(';') for line in added)]
    hint = ('；新增行提及 ' + '、'.join(names)) if names else ''
    return f'增加 {len(added)} 行，移除 {removed} 行{hint}。'


def _base(profile, bundle, text, shipped, origin):
    installed = profile != bundle
    expected = permissions.guard_profile_text(bundle, text=shipped) if installed else shipped
    if text.rstrip('\n') == expected.rstrip('\n'):
        return 'ok', f'与{origin}基础规则及当前解释器的安装渲染一致。' if installed else f'使用{origin}基础规则。'
    if text.rstrip('\n') == shipped.rstrip('\n'):
        return 'warn', f'与{origin}基础规则原文一致，未附加当前解释器的安装规则。'
    return 'warn', '相对' + ('当前解释器的预期安装规则' if installed else origin + '规则') + '有文本差异。' + _diff(expected, text)


def _fallback_service_ports(cfg):
    cfg_path = Path(permissions.GUARD_DIR) / 'channel_config.json'
    try:
        data = json.loads(_snapshot(cfg_path).decode('utf-8'))
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None
    raw = data.get('reserved_ports')
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        bridge = int(cfg.get('listen_port')) if cfg.get('listen_port') is not None else None
    except (TypeError, ValueError):
        bridge = None
    ports = []
    for token in raw.split(','):
        token = token.strip()
        if token.isascii() and token.isdecimal():
            port = int(token)
            if 1 <= port <= 65535 and port != bridge:
                ports.append(port)
    return sorted(set(ports)) or None


def _effective_cfg(core, cfg):
    if not isinstance(cfg, dict):
        return cfg
    eff = dict(cfg)
    if eff.get('bound_node') and '_service_ports' not in eff:
        ports = None
        if core is not None and hasattr(core, 'active_listeners'):
            try:
                ports = core.active_listeners(eff)
            except Exception:
                ports = None
        if ports is None:
            ports = _fallback_service_ports(eff)
        if ports:
            eff['_service_ports'] = ports
    return eff


def _managed(profile, bundle, marker, attached, project, cfg, *, core=None):
    if not marker:
        return ('warn' if profile != bundle else 'ok'), '未检测到标准托管导入段。'
    if profile == bundle:
        return 'warn', '该档位的基础规则出现了额外的托管授权段。'
    expected = permissions.managed_suffix().split('\n' + permissions.MARKER + '\n', 1)[1]
    if attached != expected:
        return 'warn', '托管段的导入、保护规则或附加内容与当前安装格式有差异。' + _diff(expected, attached)
    rules = Path(permissions.GUARD_DIR) / permissions.RULES_NAME
    if not rules.is_file():
        return 'warn', f'已声明导入，找不到托管规则文件 {rules}。'
    eff_cfg = _effective_cfg(core, cfg)
    data = _snapshot(rules)
    header, _, body = data.decode('utf-8').partition('\n')
    entries = permissions._parse_projects_header(header, cfg=eff_cfg)
    reserved = permissions._reserved_ports(eff_cfg)
    expected_body = ''.join(permissions._grant_rules(entry, reserved) for entry in entries.values())
    scope = '' if project is None else ('；所选项目有授权记录' if str(project) in entries else '；所选项目无授权记录')
    detail = f'托管规则 {rules}{scope}。'
    if body != expected_body:
        return 'warn', detail + '导入规则与当前记录重新生成的规则有差异。' + _diff(expected_body, body)
    network = Path(permissions.GUARD_DIR) / 'guard-network.sb'
    if network.exists() or network.is_symlink():
        net_data = _snapshot(network)
        net_text = net_data.decode('utf-8')
        expected_net = permissions.local_rules(eff_cfg, permissions.profile_name(eff_cfg)) or ';; bridge only\n'
        detail += f' guard-network.sb SHA-256 {_digest(net_data)[:12]}。'
        if net_text != expected_net:
            return 'warn', detail + 'guard-network.sb 与当前通道/端口策略预期不一致。' + _diff(expected_net, net_text)
    return 'ok', detail + '导入段和规则正文与当前生成结果一致。'


def profile_rows(core, cfg, project, *, profile='paranoid'):
    eff_cfg = _effective_cfg(core, cfg)
    selection = _selection(core, profile)
    selected, baseline, _ = selection
    items = _profile_rows(selected, baseline, eff_cfg, project, _origin(core), profile, core=core)
    if _selection(core, profile) != selection:
        _invalidate(items)
    return items


def _invalidate(items):
    for item in items:
        item.update(state='na', detail='诊断期间规则来源或文件版本发生变化，本次结果未知。')
        if 'installed' in item:
            item['installed'] = None


def _profile_rows(profile, bundle, cfg, project, origin, level, *, core=None):
    source = '已安装守护规则' if profile != bundle else origin + '规则'
    items = []
    snapshots = {}
    for path in dict.fromkeys((profile, bundle)):
        try:
            snapshots[path] = _snapshot(path)
        except OSError:
            pass
    paths = f'{level} · {source} {profile} · SHA-256 ' + (_digest(snapshots[profile]) if profile in snapshots else '未知')
    if profile != bundle:
        paths += f'；{origin}基线 {bundle} · SHA-256 ' + (_digest(snapshots[bundle]) if bundle in snapshots else '未知')
    items.append(_item('policy_source', 'CLI / IDE 规则来源', 'ok' if profile in snapshots and bundle in snapshots else 'na',
                       paths + '。范围为新启动的沙盒进程。摘要仅覆盖主文件，额外或间接导入的规则未逐项核验。'))
    items[-1]['installed'] = profile != bundle
    base = managed = ('na', '未知，无法读取规则。')
    try:
        text = snapshots[profile].decode('utf-8')
        prefix, marker, attached = text.partition('\n' + permissions.MARKER + '\n')
        try:
            base = _base(profile, bundle, prefix, snapshots[bundle].decode('utf-8'), origin)
        except (OSError, KeyError, ValueError, RuntimeError):
            base = ('na', '未知，无法读取基线或计算解释器安装规则。')
        try:
            managed = _managed(profile, bundle, marker, attached, project, cfg, core=core)
        except (OSError, ValueError, RuntimeError):
            managed = ('na', '未知，无法校验托管导入文件或权限记录。')
    except (KeyError, UnicodeError):
        pass
    items.extend((_item('policy_base', '基础规则差异', *base), _item('policy_managed', '托管项目授权', *managed)))
    return items


def _query(profile, project, cfg, targets):
    from doctor import _python_probe

    if sys.platform != 'darwin':
        return None, '需要 macOS Seatbelt'
    try:
        prefix = permissions.sandbox_args(profile, project, proxy_port=cfg['listen_port'], executable=sys.executable)
    except (KeyError, OSError, ValueError, RuntimeError):
        return None, '项目或启动参数不可用'
    result, error = _python_probe([*prefix, '--', sys.executable], project, _CHECK, [str(path) for path in targets])
    if error or not isinstance(result, list) or len(result) != len(targets):
        return None, error or '无有效查询结果'
    for pair in result:
        if not isinstance(pair, list) or len(pair) != 2 or any(type(v) is not int for v in pair):
            return None, '查询结果格式无效'
    return result, ''


def _identity(path, is_file):
    # sandbox_check can return 'denied' for missing paths even under an allow rule.
    try:
        info = path.lstat()
        if (stat.S_ISREG if is_file else stat.S_ISDIR)(info.st_mode):
            return info.st_dev, info.st_ino, info.st_mode
    except OSError:
        pass
    return None


def _access_pair(values):
    return {name: {0: True, 1: False}.get(value) for name, value in zip(('read', 'write'), values)}


def rows(core, cfg, project, *, profile='paranoid'):
    eff_cfg = _effective_cfg(core, cfg)
    selection = _selection(core, profile)
    selected, baseline, _ = selection
    project = Path(project).expanduser()
    try:
        project = project.resolve()
    except (OSError, RuntimeError):
        project = project.absolute()  # sandbox_args reports unavailable projects.
    items = _profile_rows(selected, baseline, eff_cfg, project, _origin(core), profile, core=core)
    home = Path(core.HOME)
    targets = [('project', '所选项目', project), ('documents', 'Documents', home / 'Documents'),
               ('downloads', 'Downloads', home / 'Downloads'), ('config', '通道配置文件', Path(core.CFG_PATH).absolute()),
               ('guard', '守护目录', Path(core.GUARD_DIR))]
    paths = [path for _, _, path in targets]
    identities = [_identity(path, key == 'config') for key, _, path in targets]
    current = clean = None
    error = clean_error = '规则文件版本无法确认。'
    fingerprints = selection[2]
    def regular(path):
        generation = fingerprints[path]
        return isinstance(generation, tuple) and stat.S_ISREG(generation[2])

    rules = Path(core.GUARD_DIR) / permissions.RULES_NAME
    if regular(selected) and (rules not in fingerprints or fingerprints[rules] == 'missing' or regular(rules)):
        current, error = _query(selected, project, cfg, paths)
    changed = _selection(core, profile) != selection
    if selected == baseline:
        clean, clean_error = current, error
    elif not changed and regular(baseline):
        clean, clean_error = _query(baseline, project, cfg, paths)
    if changed or _selection(core, profile) != selection:
        _invalidate(items)
        current = clean = None
        error = clean_error = '规则来源或版本已变化。'
    for index, (key, title, path) in enumerate(targets):
        if identities[index] is None or _identity(path, key == 'config') != identities[index]:
            item = _item('policy_' + key, title, 'na', '目标类型不符、不存在或无法稳定确认，读写权限未知。')
            items.append(dict(item, current=_access_pair((None, None)), baseline=_access_pair((None, None))))
            continue
        active = current[index] if current is not None else (None, None)
        default = clean[index] if clean is not None else (None, None)
        labels = {0: '允许', 1: '限制'}
        changes = []
        for name, a, b in zip(('读', '写'), active, default):
            comparison = '未知' if a not in labels or b not in labels else (
                '一致' if a == b else ('扩大' if a == 0 else '收紧'))
            changes.append(f'{name}：当前{labels.get(a, "未知")} / 基线{labels.get(b, "未知")}（{comparison}）')
        state = 'warn' if any(a in labels and b in labels and a != b for a, b in zip(active, default)) else (
            'ok' if all(v in labels for v in (*active, *default)) else 'na')
        detail = '；'.join(changes) + '。'
        if (key == 'config' and 0 in active) or (key == 'guard' and active[1] == 0):
            state = 'warn'
            detail += ' 当前策略允许访问受保护的通道配置。' if key == 'config' else ' 当前策略允许写守护目录。'
        if error or clean_error:
            detail += ' '.join(dict.fromkeys(reason for reason in (error, clean_error) if reason))
        detail += ' 查询配置文件本身的数据访问策略。' if key == 'config' else ' 查询目录本身的数据访问策略，子文件可能有单独规则。'
        items.append(dict(_item('policy_' + key, title, state, detail), current=_access_pair(active), baseline=_access_pair(default)))
    return items
