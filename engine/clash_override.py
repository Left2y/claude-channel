#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 专属住宅 IP 分流覆写规则生成器（2026.12 核实版）
=====================================================
作为单一事实源，同时服务于 Clash Party / Mihomo（YAML 与 JS 覆写）
及 Shadowrocket（小火箭 `.conf` 模板）。零第三方依赖。
"""
from __future__ import annotations

import json


# ---------------------------------------------------------------------------
# 2026.12 核实版清单常量（单一事实源）
# ---------------------------------------------------------------------------

TELEMETRY_REJECT_DOMAINS = (
    "sentry.io",
    "ingest.sentry.io",
    "statsig.com",
    "statsigapi.net",
    "segment.io",
    "segment.com",
    "datadoghq.com",
    "usefathom.com",
)

QUIC_REJECT_DOMAINS = (
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "stripe.com",
    "stripe.network",
    "challenges.cloudflare.com",
    "hcaptcha.com",
)

OFFICIAL_SUFFIX_DOMAINS = (
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "claudemcpclient.com",
    "claudemcpcontent.com",
    "anthropic.auth0.com",
    "claude.app",
    "clau.de",
    "claude.dev",
    "claude.site",
    "claude.new",
    "claudeacademy.com",
    "claudepages.dev",
    "claudestudio.com",
    "chatbotclaude.com",
    "ant.dev",
    "antspace.dev",
    "anthropic.team",
)

OFFICIAL_EXACT_DOMAINS = (
    "anthropic-com.ghost.io",
    "anthropic.com.cdn.cloudflare.net",
    "servd-anthropic-website.b-cdn.net",
)

PAYMENT_KYC_SUPPORT_DOMAINS = (
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "siftscience.com",
    "withpersona.com",
    "frompersona.com",
    "yoti.com",
    "intercom.io",
    "intercomcdn.com",
    "intercomassets.com",
    "intercom-messenger.com",
)

CAPTCHA_DOMAINS = (
    "challenges.cloudflare.com",
    "hcaptcha.com",
)

ANTHROPIC_IP_CIDRS = (
    "160.79.104.0/21",
    "153.61.208.0/20",
    "153.61.224.0/22",
)

MAX_GROUP_NAME_LEN = 64

_FORBIDDEN_GROUP_CHARS = frozenset(",'\"`\\;:#[]{}()*&!%@|><$=")
_FORBIDDEN_GROUP_SEQUENCES = ("/*", "*/", "//")
_UNICODE_LINE_BREAKS = frozenset("\u0085\u2028\u2029")
_RESERVED_POLICY_NAMES = frozenset({
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
})
_SUPPORTED_FORMATS = ("yaml", "js", "json")


def _check_no_control_chars(value: str, label: str) -> None:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch in _UNICODE_LINE_BREAKS:
            raise ValueError(f"{label}不能包含控制字符或换行符")


def validate_group_name(group: str) -> str:
    """校验并返回规范化后的策略组名，防范规则/YAML/JS 注入。"""
    if not isinstance(group, str):
        raise ValueError("策略组名必须是字符串")

    _check_no_control_chars(group, "策略组名")

    cleaned = group.strip()
    if not cleaned:
        raise ValueError("策略组名不能为空")
    if len(cleaned) > MAX_GROUP_NAME_LEN:
        raise ValueError(f"策略组名长度不能超过 {MAX_GROUP_NAME_LEN} 个字符")

    if cleaned[0] in ("-", "?"):
        raise ValueError("策略组名不能以 '-' 或 '?' 开头")

    for ch in cleaned:
        if ch in _FORBIDDEN_GROUP_CHARS:
            raise ValueError(f"策略组名包含非法字符：{ch!r}")

    for seq in _FORBIDDEN_GROUP_SEQUENCES:
        if seq in cleaned:
            raise ValueError(f"策略组名不能包含注释序列：{seq}")

    if cleaned.upper() in _RESERVED_POLICY_NAMES:
        raise ValueError(f"策略组名不能使用保留策略名：{cleaned}")

    return cleaned


def _validate_node_regex(node_regex: str) -> str:
    if not isinstance(node_regex, str):
        raise ValueError("节点筛选正则必须是字符串")
    _check_no_control_chars(node_regex, "节点筛选正则")
    cleaned = node_regex.strip()
    if not cleaned:
        raise ValueError("节点筛选正则不能为空")
    return cleaned


def _rule_sections(group: str) -> list[tuple[str, list[str]]]:
    valid_group = validate_group_name(group)
    return [
        (
            "1. 永久拦截遥测与设备指纹上报（全部 REJECT）",
            [f"DOMAIN-SUFFIX,{domain},REJECT" for domain in TELEMETRY_REJECT_DOMAINS],
        ),
        (
            "2. 阻断核心与支付/人机验证域名 QUIC (UDP 443)",
            [
                f"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT"
                for domain in QUIC_REJECT_DOMAINS
            ],
        ),
        (
            "3. Claude / Anthropic 官方核心与生态域名",
            [f"DOMAIN-SUFFIX,{domain},{valid_group}" for domain in OFFICIAL_SUFFIX_DOMAINS],
        ),
        (
            "4. Anthropic 官方 CDN / 托管精确域名",
            [f"DOMAIN,{domain},{valid_group}" for domain in OFFICIAL_EXACT_DOMAINS],
        ),
        (
            "5. 支付、反欺诈、KYC 与客服域名",
            [f"DOMAIN-SUFFIX,{domain},{valid_group}" for domain in PAYMENT_KYC_SUPPORT_DOMAINS],
        ),
        (
            "6. 人机验证域名",
            [f"DOMAIN-SUFFIX,{domain},{valid_group}" for domain in CAPTCHA_DOMAINS],
        ),
        (
            "7. Anthropic 官方 IP 段（不触发本地 DNS 解析）",
            [f"IP-CIDR,{cidr},{valid_group},no-resolve" for cidr in ANTHROPIC_IP_CIDRS],
        ),
    ]


def build_rules(group: str) -> list[str]:
    """按严格优先级顺序生成 Mihomo / Clash 规则列表。"""
    rules: list[str] = []
    for _, section_rules in _rule_sections(group):
        rules.extend(section_rules)
    return rules


def render_yaml(group: str) -> str:
    """生成带中文分组注释的 `prepend-rules:` YAML 覆写片段（适用于 Clash Party / Mihomo）。"""
    valid_group = validate_group_name(group)
    sections = _rule_sections(valid_group)

    lines = [
        "# Claude 专属住宅 IP 覆写规则（2026.12 核实版，适用于 Clash Party / Mihomo）",
        f"# 目标策略组：{valid_group}",
        "prepend-rules:",
    ]
    for comment, section_rules in sections:
        lines.append(f"  # {comment}")
        for rule in section_rules:
            # 使用 JSON 双引号序列化保证含空格或特殊前缀的策略组名均为严格合法 YAML
            lines.append(f"  - {json.dumps(rule, ensure_ascii=False)}")
    return "\n".join(lines) + "\n"


def render_js(group: str) -> str:
    """生成 Clash Party / Clash Verge Rev / FlClash JavaScript 覆写脚本。"""
    valid_group = validate_group_name(group)
    sections = _rule_sections(valid_group)
    total_rules = sum(len(section_rules) for _, section_rules in sections)

    lines = [
        "// Claude 专属住宅 IP 覆写脚本（2026.12 核实版，适用于 Clash Party / Clash Verge Rev / FlClash）",
        f"// 目标策略组：{valid_group}",
        "function main(config) {",
        '  if (!config || typeof config !== "object") {',
        "    return config;",
        "  }",
        "",
        "  const claudeRules = [",
    ]

    emitted = 0
    for comment, section_rules in sections:
        lines.append(f"    // {comment}")
        for rule in section_rules:
            emitted += 1
            comma = "," if emitted < total_rules else ""
            lines.append(f"    {json.dumps(rule, ensure_ascii=False)}{comma}")

    lines.extend([
        "  ];",
        "",
        "  const existing = Array.isArray(config.rules) ? config.rules : [];",
        "  const seen = new Set();",
        "  const merged = [];",
        "",
        "  for (const rule of claudeRules) {",
        "    if (!seen.has(rule)) {",
        "      seen.add(rule);",
        "      merged.push(rule);",
        "    }",
        "  }",
        "  for (const rule of existing) {",
        "    if (!seen.has(rule)) {",
        "      seen.add(rule);",
        "      merged.push(rule);",
        "    }",
        "  }",
        "",
        "  config.rules = merged;",
        "  return config;",
        "}",
    ])
    return "\n".join(lines) + "\n"


def render_shadowrocket_conf(
    group_name: str = "Claude住宅专线",
    node_regex: str = "(美国家宽|America.*家宽|COX|ATT|Frontier|T-Mobile)",
) -> str:
    """生成完整 2026.12 核实版 Shadowrocket（小火箭）.conf 分流模板。"""
    valid_group = validate_group_name(group_name)
    valid_regex = _validate_node_regex(node_regex)

    lines = [
        "# Claude 专属美国住宅 IP 防漏锁死分流（Shadowrocket / 小火箭，2026.12 核实版）",
        "# 使用：小火箭导入本文件 → 首页「全局路由」选「配置 (Config)」",
        "#      设置 → IPv6 关闭；设置 → UDP → 转发 关闭",
        "",
        "[General]",
        "ipv6 = false",
        "bypass-system = true",
        "block-quic = all-proxy",
        "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.2.0/24, 192.168.111.0/24, localhost, *.local, captive.apple.com",
        "tun-excluded-routes = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32",
        "dns-server = 223.5.5.5, 119.29.29.29",
        "fallback-dns-server = https://cloudflare-dns.com/dns-query",
        "hijack-dns = *:53",
        "",
        "[Proxy Group]",
        "# 只装美国住宅家宽节点：不含日常机场/日本家宽/DIRECT。节点缺失即为空组自动断流，绝不串 IP",
        f"{valid_group} = select, policy-regex-filter={valid_regex}",
        "",
        "[Rule]",
        "# 1. 永久拦截 Claude 遥测与设备指纹上报",
    ]
    lines.extend(f"DOMAIN-SUFFIX,{domain},REJECT" for domain in TELEMETRY_REJECT_DOMAINS)

    lines.extend([
        "",
        "# 2. 瞬时阻断 QUIC (UDP 443)",
        "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP",
        "",
        "# 3. Claude / Anthropic 官方生态域名锁到住宅专线",
    ])
    lines.extend(f"DOMAIN-SUFFIX,{domain},{valid_group}" for domain in OFFICIAL_SUFFIX_DOMAINS)
    lines.extend(f"DOMAIN,{domain},{valid_group}" for domain in OFFICIAL_EXACT_DOMAINS)

    lines.extend([
        "",
        "# 4. 支付、反欺诈、KYC、客服与人机验证域名锁到住宅专线",
    ])
    lines.extend(f"DOMAIN-SUFFIX,{domain},{valid_group}" for domain in PAYMENT_KYC_SUPPORT_DOMAINS)
    lines.extend(f"DOMAIN-SUFFIX,{domain},{valid_group}" for domain in CAPTCHA_DOMAINS)

    lines.extend([
        "",
        "# 5. Anthropic 官方 IP 段（须位于内网/CN 规则之前）",
    ])
    lines.extend(f"IP-CIDR,{cidr},{valid_group},no-resolve" for cidr in ANTHROPIC_IP_CIDRS)

    lines.extend([
        "",
        "# 6. 内网/国内直连，其余走首页当前节点",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "GEOIP,CN,DIRECT",
        "FINAL,PROXY,dns-failed",
    ])
    return "\n".join(lines) + "\n"


def generate(group: str, fmt: str = "yaml") -> dict:
    """生成指定格式（yaml / js / json）的覆写结果字典。"""
    if not isinstance(fmt, str):
        raise ValueError("输出格式必须是字符串，仅支持 yaml、js、json")
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in _SUPPORTED_FORMATS:
        raise ValueError(f"不支持的输出格式：{fmt}，仅支持 yaml、js、json")

    valid_group = validate_group_name(group)
    rules = build_rules(valid_group)
    yaml_text = render_yaml(valid_group)
    js_text = render_js(valid_group)

    if norm_fmt == "yaml":
        content = yaml_text
    elif norm_fmt == "js":
        content = js_text
    else:
        content = json.dumps(
            {
                "group": valid_group,
                "rule_count": len(rules),
                "rules": rules,
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"

    return {
        "ok": True,
        "group": valid_group,
        "format": norm_fmt,
        "rule_count": len(rules),
        "rules": rules,
        "yaml": yaml_text,
        "js": js_text,
        "content": content,
    }
