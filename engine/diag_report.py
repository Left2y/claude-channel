"""Aggregate diagnostics and render a redacted Markdown troubleshooting report."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import getpass
import ipaddress
import os
import platform
import re
import stat
import time


_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9./])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])("
    r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{0,4}"
    r"|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}"
    r")(?![0-9A-Fa-f:/])"
)
_USER_PATH_RE = re.compile(r"(/(?:Users|home)/)([^/\s\"'`<>|;,)}\]]+)")
_URL_CRED_RE = re.compile(r"(://)([^/\s:@]+):([^/\s@]+)(@)")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{6,})")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:secret|token|api[_-]?key|password|passwd|authorization|cookie)\b\s*[:=]\s*[\"']?)([^\"'\s,;}\]]+)"
)


def _redact_ipv4(match):
    raw = match.group(0)
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return raw
    if addr.is_loopback or raw == "0.0.0.0":
        return raw
    octets = raw.split(".")
    return f"{octets[0]}.*.*.{octets[3]}"


def _redact_ipv6(match):
    raw = match.group(0)
    if raw.count(":") < 2:
        return raw
    # Avoid redacting timestamps such as 12:34:56.
    if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", raw):
        return raw
    try:
        addr = ipaddress.IPv6Address(raw)
    except ValueError:
        return raw
    if addr.is_loopback or addr.is_unspecified:
        return raw
    segs = addr.exploded.split(":")
    return f"{segs[0]}:{segs[1]}:****:{segs[-1]}"


def redact_text(text, *, extra_usernames=None):
    """Mask public IP middle segments, home directory usernames, and secret values."""
    if not isinstance(text, str) or not text:
        return ""
    out = text
    out = _URL_CRED_RE.sub(r"\1<redacted>\4", out)
    out = _BEARER_RE.sub(r"\1<redacted>", out)
    out = _TOKEN_PREFIX_RE.sub("<redacted>", out)
    out = _KV_SECRET_RE.sub(r"\1<redacted>", out)
    out = _USER_PATH_RE.sub(r"\1<user>", out)
    for username in extra_usernames or ():
        if isinstance(username, str) and len(username) >= 2:
            out = out.replace(f"/{username}/", "/<user>/")
    out = _IPV4_RE.sub(_redact_ipv4, out)
    out = _IPV6_RE.sub(_redact_ipv6, out)
    return out


def _read_redacted_log_tail(path, max_lines=20, extra_usernames=None):
    if not path:
        return []
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return []
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return []
        size = info.st_size
        read_len = min(size, 32768)
        if size > read_len:
            os.lseek(fd, size - read_len, os.SEEK_SET)
        raw = os.read(fd, read_len).decode("utf-8", errors="replace")
    except OSError:
        return []
    finally:
        os.close(fd)
    lines = [line for line in raw.splitlines() if line.strip()]
    return [redact_text(line, extra_usernames=extra_usernames) for line in lines[-max_lines:]]


def _safe_call(fn, default):
    try:
        return fn(), ""
    except Exception as exc:
        return default, str(exc)


def _current_usernames(core):
    names = set()
    home = getattr(core, "HOME", "") or os.path.expanduser("~")
    base = os.path.basename(home.rstrip(os.sep))
    if base:
        names.add(base)
    try:
        user = getpass.getuser()
        if user:
            names.add(user)
    except Exception:
        pass
    return tuple(sorted(names))


def collect_report(core, cfg, *, project=None, profile="paranoid", cached_checks=False, probe_timeout=1.5):
    """Collect all diagnostic sections safely without mutating user proxy configs."""
    import doctor
    import exit_history
    import negative_probe

    now = int(time.time())
    usernames = _current_usernames(core)

    def load_checks():
        if cached_checks and os.path.isfile(core.CHECK_CACHE_PATH):
            obj = core._json_object(core.CHECK_CACHE_PATH)
            if isinstance(obj, dict) and isinstance(obj.get("items"), list) and obj["items"]:
                if hasattr(core, 'local_access_check'):
                    obj["items"] = [item for item in obj["items"] if item.get("key") != "local_access"]
                    obj["items"].append(core.local_access_check(cfg))
                if hasattr(core, 'desktop_client_check'):
                    obj["items"] = [item for item in obj["items"] if item.get("key") != "desktop_client"]
                    obj["items"].append(core.desktop_client_check())
                return obj
        return core.collect_checks(cfg, persist=False)

    def load_probes():
        return negative_probe.run_probes(timeout=probe_timeout)

    def load_evidence():
        return doctor.evidence_report(core, cfg, project, profile=profile)

    def load_routes():
        items = core.audit_routes(cfg, with_hits=True)
        counts = {"pass": 0, "fail": 0, "pending": 0, "info": 0}
        for row in items:
            counts[row.get("status", "info")] = counts.get(row.get("status", "info"), 0) + 1
        return {
            "total": len(items),
            "counts": counts,
            "items": items,
        }

    def load_exit_history():
        state = core.read_state() or {}
        current_ip = state.get("ip", "") if isinstance(state, dict) else ""
        return exit_history.get_summary(core.STATE_DIR, current_ip=current_ip, now_ts=now)

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_checks = pool.submit(_safe_call, load_checks, {"ts": now, "items": []})
        f_probes = pool.submit(_safe_call, load_probes, {"ts": now, "items": [], "summary": {}})
        f_evidence = pool.submit(
            _safe_call,
            load_evidence,
            {"ts": now, "profile": profile, "project": None, "clients": [], "components": [], "policy": []},
        )
        f_routes = pool.submit(_safe_call, load_routes, {"total": 0, "counts": {}, "items": []})

        checks, checks_err = f_checks.result()
        probes, probes_err = f_probes.result()
        evidence, evidence_err = f_evidence.result()
        routes, routes_err = f_routes.result()

    exit_summary, exit_err = _safe_call(load_exit_history, {
        "window_hours": 48,
        "unique_ips": 0,
        "drift_count": 0,
        "locs": [],
        "recent": [],
        "snapshot": {"active_snapshot": False, "post_reset_ip_collision": False},
        "post_reset_ip_collision": False,
    })

    bridge_log_path = getattr(core, "LOG_PATH", os.path.join(core.STATE_DIR, "bridge.log"))
    guard_log_path = os.path.join(getattr(core, "GUARD_DIR", core.STATE_DIR), "guard.log")
    logs = {
        "bridge": _read_redacted_log_tail(bridge_log_path, max_lines=20, extra_usernames=usernames),
        "guard": _read_redacted_log_tail(guard_log_path, max_lines=20, extra_usernames=usernames),
    }

    errors = {}
    for key, err in (
        ("checks", checks_err),
        ("negative_probes", probes_err),
        ("evidence", evidence_err),
        ("routes", routes_err),
        ("exit_history", exit_err),
    ):
        if err:
            errors[key] = redact_text(err, extra_usernames=usernames)

    tz_info = core.resolve_tz(cfg) if hasattr(core, "resolve_tz") else {
        "tz": cfg.get("tz", ""),
        "tz_mode": cfg.get("tz_mode", "auto"),
        "colo_tz": "",
        "tz_mismatch": False,
    }
    meta = {
        "app_version": getattr(core, "APP_VERSION", "3.54"),
        "generated_at": datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ts": now,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "group": cfg.get("group", ""),
        "bound_node": redact_text(cfg.get("bound_node", ""), extra_usernames=usernames),
        "listen": f"{cfg.get('listen_host', '127.0.0.1')}:{cfg.get('listen_port', 10808)}",
        "tz": tz_info.get("tz", ""),
        "tz_mode": tz_info.get("tz_mode", "auto"),
        "tz_source": tz_info.get("tz_source", ""),
        "ip_tz": tz_info.get("ip_tz", ""),
        "colo_tz": tz_info.get("colo_tz", ""),
        "inferred_tz": tz_info.get("inferred_tz") or tz_info.get("ip_tz") or tz_info.get("colo_tz") or "",
        "tz_mismatch": bool(tz_info.get("tz_mismatch")),
        "follow_group_switch": cfg.get("follow_group_switch", True) is True,
        "profile": profile,
        "project": redact_text(str(evidence.get("project") or ""), extra_usernames=usernames),
    }

    payload = {
        "ok": True,
        "ts": now,
        "meta": meta,
        "checks": checks,
        "negative_probes": probes,
        "exit_history": exit_summary,
        "policy": evidence.get("policy", []),
        "clients": evidence.get("clients", []),
        "components": evidence.get("components", []),
        "routes": routes,
        "logs": logs,
        "errors": errors,
    }
    payload["markdown"] = render_markdown(payload, extra_usernames=usernames)
    return payload


def _state_badge(state):
    return {
        "ok": "PASS",
        "warn": "WARN",
        "fail": "FAIL",
        "na": "N/A",
        "off": "OFF",
    }.get(state, str(state or "UNKNOWN").upper())


def render_markdown(report, *, extra_usernames=None):
    """Format a collected diagnostic report as redacted Markdown."""
    meta = report.get("meta") or {}
    errors = report.get("errors") or {}
    lines = [
        f"# Claude 专属通道 脱敏诊断报告 (v{meta.get('app_version', '3.54')})",
        "",
        f"- 生成时间（UTC）：`{meta.get('generated_at', '')}`",
        f"- 系统 / 架构：`{meta.get('platform', '')}` (`{meta.get('machine', '')}`)",
        f"- Python：`{meta.get('python', '')}`",
        f"- 策略组 / 绑定节点：`{meta.get('group', '')}` → `{meta.get('bound_node') or '未绑定'}`",
        f"- 本机通道 / 时区：`{meta.get('listen', '')}` / `{meta.get('tz', '')}`"
        + (f"（{'自动' if meta.get('tz_mode') == 'auto' else '手动'}"
           + (f" · 来源 {meta.get('tz_source')}" if meta.get("tz_source") else "")
           + (f"，与出口推断 {meta.get('inferred_tz') or meta.get('colo_tz')} 不一致"
              if meta.get("tz_mismatch") and (meta.get("inferred_tz") or meta.get("colo_tz")) else "")
           + "）" if meta.get("tz_mode") else ""),
        f"- 检查沙盒档位：`{meta.get('profile', 'paranoid')}`"
        + (f"（项目：`{meta.get('project')}`）" if meta.get("project") else ""),
        "",
        "## 1. 全链路安全核验",
    ]

    checks = (report.get("checks") or {}).get("items") or []
    if errors.get("checks"):
        lines.append(f"- 采集异常：{errors['checks']}")
    elif not checks:
        lines.append("- 无核验项结果。")
    else:
        lines.append("| 项目 | 状态 | 详情 |")
        lines.append("| :--- | :--- | :--- |")
        for item in checks:
            title = str(item.get("title") or item.get("key") or "").replace("|", "\\|")
            detail = str(item.get("detail") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {title} | `{_state_badge(item.get('state'))}` | {detail} |")

    lines.extend(["", "## 2. 主动负向探测（绕过代理直连）"])
    probes = (report.get("negative_probes") or {}).get("items") or []
    if errors.get("negative_probes"):
        lines.append(f"- 探测异常：{errors['negative_probes']}")
    elif not probes:
        lines.append("- 未执行主动负向探测。")
    else:
        lines.append("| 探针 | 结果 | 耗时 | 详情 |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for item in probes:
            title = str(item.get("title") or item.get("key") or "").replace("|", "\\|")
            label = str(item.get("label") or item.get("exposure") or "")
            elapsed = f"{item.get('elapsed_ms', 0)} ms"
            detail = str(item.get("detail") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {title} | `{label}` | {elapsed} | {detail} |")

    lines.extend(["", "## 3. 出口 48 小时历史与清理前 IP 碰撞状态"])
    eh = report.get("exit_history") or {}
    snap = eh.get("snapshot") or {}
    if errors.get("exit_history"):
        lines.append(f"- 读取异常：{errors['exit_history']}")
    else:
        collision = bool(eh.get("post_reset_ip_collision") or snap.get("post_reset_ip_collision"))
        lines.append(f"- 48h 唯一出口 IP 数：`{eh.get('unique_ips', 0)}`")
        lines.append(f"- 48h 出口漂移次数：`{eh.get('drift_count', 0)}`")
        locs = ", ".join(eh.get("locs") or []) or "无记录"
        lines.append(f"- 观察地区：`{locs}`")
        lines.append(
            f"- 清理前快照状态：`{'已激活（' + str(snap.get('snapshot_ip_count', 0)) + ' 个 IP）' if snap.get('active_snapshot') else '未激活'}`"
        )
        lines.append(
            f"- 清理后撞旧 IP 告警：`{'⚠️ 命中碰撞（post_reset_ip_collision）' if collision else '无碰撞'}`"
        )
        if collision and snap.get("message"):
            lines.append(f"  - {snap['message']}")

    lines.extend(["", "## 4. 沙盒规则基线对比（policy_evidence）"])
    policy = report.get("policy") or []
    if errors.get("evidence"):
        lines.append(f"- 采集异常：{errors['evidence']}")
    elif not policy:
        lines.append("- 无目录规则基线记录。")
    else:
        for item in policy:
            title = item.get("title") or item.get("key") or ""
            detail = item.get("detail") or ""
            lines.append(f"- [{_state_badge(item.get('state'))}] **{title}**：{detail}")

    lines.extend(["", "## 5. 客户端连接归属（client_evidence）"])
    clients = report.get("clients") or []
    if not clients:
        lines.append("- 无客户端连接记录。")
    else:
        for item in clients:
            lines.append(
                f"- [{_state_badge(item.get('state'))}] **{item.get('title', '')}**（{item.get('label', '')}）：{item.get('detail', '')}"
            )

    lines.extend(["", "## 6. 路由审计摘要（routes）"])
    routes = report.get("routes") or {}
    if errors.get("routes"):
        lines.append(f"- 路由审计不可用：{errors['routes']}")
    else:
        rc = routes.get("counts") or {}
        lines.append(
            f"- 审计域名总数：`{routes.get('total', 0)}`（合规 `{rc.get('pass', 0)}` / "
            f"异常 `{rc.get('fail', 0)}` / 待核验 `{rc.get('pending', 0)}` / 仅观察 `{rc.get('info', 0)}`）"
        )
        attention = [row for row in (routes.get("items") or []) if row.get("status") in ("fail", "pending")]
        if attention:
            lines.append("")
            lines.append("| 域名 | 分类 | 状态 | 当前目标 | 预期 | 规则 |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for row in attention:
                rule_cell = str(row.get("rule") or "").replace("|", "\\|")
                lines.append(
                    f"| `{row.get('domain', '')}` | {row.get('class', '')} | `{row.get('status', '')}` "
                    f"| `{row.get('target') or '待核验'}` | `{row.get('expect', '')}` "
                    f"| {rule_cell} |"
                )

    lines.extend(["", "## 7. 运行组件指纹（runtime_evidence）"])
    components = report.get("components") or []
    if not components:
        lines.append("- 无组件指纹记录。")
    else:
        for item in components:
            lines.append(
                f"- [{_state_badge(item.get('state'))}] **{item.get('title', '')}**（{item.get('label', '')}）：{item.get('detail', '')}"
            )

    lines.extend(["", "## 8. 脱敏日志摘要"])
    logs = report.get("logs") or {}
    for key, label in (("bridge", "bridge.log"), ("guard", "guard.log")):
        tail = logs.get(key) or []
        lines.append(f"### {label}（最近 {len(tail)} 行）")
        if tail:
            lines.append("```text")
            lines.extend(tail)
            lines.append("```")
        else:
            lines.append("_暂无日志记录_")

    raw_md = "\n".join(lines).rstrip() + "\n"
    return redact_text(raw_md, extra_usernames=extra_usernames)
