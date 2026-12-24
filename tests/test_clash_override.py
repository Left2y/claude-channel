import json
import re
import unittest
from pathlib import Path

import clash_override


class ClashOverrideTests(unittest.TestCase):
    def test_valid_group_names(self):
        cases = [
            ("Claude", "Claude"),
            ("  Claude  ", "Claude"),
            ("Claude住宅专线", "Claude住宅专线"),
            ("Claude 住宅-专线", "Claude 住宅-专线"),
            ("US-Residential 01", "US-Residential 01"),
            ("美国家宽_01.v2", "美国家宽_01.v2"),
            ("A" * 64, "A" * 64),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(clash_override.validate_group_name(raw), expected)

    def test_invalid_group_names_rejected(self):
        invalid_cases = [
            None,
            123,
            ["Claude"],
            "",
            "   ",
            "A" * 65,
            "Claude\nDOMAIN-SUFFIX,evil.com,DIRECT",
            "Claude\r\n",
            "Claude\n",
            "\tClaude",
            "Claude\x00",
            "Claude\x1f",
            "Claude\x7f",
            "Claude\u2028next",
            "Claude\u2029next",
            "Claude,DIRECT",
            "Claude'inject",
            'Claude"inject',
            "Claude`inject",
            "Claude\\inject",
            "Claude;alert(1)",
            "Claude:value",
            "Claude #comment",
            "Claude[0]",
            "Claude]0",
            "Claude{a}",
            "Claude}a",
            "Claude(1)",
            "Claude)1",
            "Claude*all",
            "Claude&ref",
            "Claude!tag",
            "Claude%YAML",
            "Claude@host",
            "Claude|pipe",
            "Claude>fold",
            "Claude<tag",
            "Claude$var",
            "Claude=val",
            "-Claude",
            "?Claude",
            "Claude/*comment",
            "Claude*/comment",
            "Claude//comment",
            "DIRECT",
            "direct",
            "Direct",
            "REJECT",
            "reject",
            "REJECT-DROP",
            "reject-drop",
            "PASS",
            "pass",
            "COMPATIBLE",
            "compatible",
        ]
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    clash_override.validate_group_name(bad)

    def test_2026_12_verified_lists_and_forbidden_entries(self):
        group = "Claude 住宅-专线"
        rules = clash_override.build_rules(group)
        yaml_text = clash_override.render_yaml(group)
        js_text = clash_override.render_js(group)
        conf_text = clash_override.render_shadowrocket_conf(group)
        source_text = Path(clash_override.__file__).read_text(encoding="utf-8")

        # 严禁出现已淘汰/误杀项
        for forbidden in ("34.8.0.0/16", "fcmtoken.googleapis.com"):
            self.assertNotIn(forbidden, "\n".join(rules))
            self.assertNotIn(forbidden, yaml_text)
            self.assertNotIn(forbidden, js_text)
            self.assertNotIn(forbidden, conf_text)
            self.assertNotIn(forbidden, source_text)

        # 全部遥测域名均为 REJECT，且无误路由到代理组
        for domain in clash_override.TELEMETRY_REJECT_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},REJECT", rules)
            self.assertNotIn(f"DOMAIN-SUFFIX,{domain},{group}", rules)
        self.assertIn("datadoghq.com", clash_override.TELEMETRY_REJECT_DOMAINS)
        self.assertIn("usefathom.com", clash_override.TELEMETRY_REJECT_DOMAINS)

        # QUIC 阻断规则
        for domain in clash_override.QUIC_REJECT_DOMAINS:
            self.assertIn(
                f"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT",
                rules,
            )

        # 官方生态 / 精确域名 / 支付 KYC 客服 / 人机验证
        for domain in clash_override.OFFICIAL_SUFFIX_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},{group}", rules)
        for domain in clash_override.OFFICIAL_EXACT_DOMAINS:
            self.assertIn(f"DOMAIN,{domain},{group}", rules)
            self.assertNotIn(f"DOMAIN-SUFFIX,{domain},{group}", rules)
        for domain in clash_override.PAYMENT_KYC_SUPPORT_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},{group}", rules)
        for domain in clash_override.CAPTCHA_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},{group}", rules)

        # 3 个 Anthropic 官方 IP 段
        self.assertEqual(
            clash_override.ANTHROPIC_IP_CIDRS,
            ("160.79.104.0/21", "153.61.208.0/20", "153.61.224.0/22"),
        )
        for cidr in clash_override.ANTHROPIC_IP_CIDRS:
            self.assertIn(f"IP-CIDR,{cidr},{group},no-resolve", rules)

        # 验证严格分段顺序：遥测 < QUIC < 官方域名 < 精确域名 < 支付KYC < 验证码 < IP-CIDR
        idx_telemetry = rules.index("DOMAIN-SUFFIX,usefathom.com,REJECT")
        idx_quic = rules.index(
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT"
        )
        idx_official = rules.index(f"DOMAIN-SUFFIX,claude.ai,{group}")
        idx_exact = rules.index(f"DOMAIN,anthropic-com.ghost.io,{group}")
        idx_payment = rules.index(f"DOMAIN-SUFFIX,stripe.com,{group}")
        idx_captcha = rules.index(f"DOMAIN-SUFFIX,hcaptcha.com,{group}")
        idx_cidr = rules.index(f"IP-CIDR,160.79.104.0/21,{group},no-resolve")
        self.assertLess(idx_telemetry, idx_quic)
        self.assertLess(idx_quic, idx_official)
        self.assertLess(idx_official, idx_exact)
        self.assertLess(idx_exact, idx_payment)
        self.assertLess(idx_payment, idx_captcha)
        self.assertLess(idx_captcha, idx_cidr)

    def test_render_yaml_structure_and_exact_rules(self):
        group = "Claude 住宅-专线"
        expected_rules = clash_override.build_rules(group)
        yaml_text = clash_override.render_yaml(group)

        lines = yaml_text.splitlines()
        self.assertIn("prepend-rules:", lines)
        prepend_idx = lines.index("prepend-rules:")

        extracted = []
        comments = []
        for line in lines[prepend_idx + 1:]:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                comments.append(stripped)
                continue
            self.assertTrue(line.startswith("  - "), f"非法 YAML 列表缩进: {line!r}")
            extracted.append(json.loads(line[4:]))

        self.assertGreaterEqual(len(comments), 4)
        self.assertEqual(extracted, expected_rules)

    def test_render_js_structure_and_exact_rules(self):
        group = "Claude 住宅-专线"
        expected_rules = clash_override.build_rules(group)
        js_text = clash_override.render_js(group)

        self.assertIn("function main(config)", js_text)
        self.assertIn("config.rules = merged;", js_text)
        self.assertIn("return config;", js_text)

        match = re.search(r"const claudeRules = \[(.*?)\];", js_text, flags=re.S)
        self.assertIsNotNone(match)
        extracted = []
        for line in match.group(1).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue
            item = stripped.rstrip(",")
            extracted.append(json.loads(item))
        self.assertEqual(extracted, expected_rules)

    def test_generate_formats(self):
        group = "US-Home"
        expected_rules = clash_override.build_rules(group)

        for fmt in ("yaml", "js", "json"):
            with self.subTest(fmt=fmt):
                result = clash_override.generate(group, fmt=fmt)
                self.assertTrue(result["ok"])
                self.assertEqual(result["group"], group)
                self.assertEqual(result["format"], fmt)
                self.assertEqual(result["rule_count"], len(expected_rules))
                self.assertEqual(result["rules"], expected_rules)
                self.assertEqual(result["yaml"], clash_override.render_yaml(group))
                self.assertEqual(result["js"], clash_override.render_js(group))

                if fmt == "yaml":
                    self.assertEqual(result["content"], result["yaml"])
                elif fmt == "js":
                    self.assertEqual(result["content"], result["js"])
                else:
                    parsed = json.loads(result["content"])
                    self.assertEqual(parsed["group"], group)
                    self.assertEqual(parsed["rule_count"], len(expected_rules))
                    self.assertEqual(parsed["rules"], expected_rules)

        with self.assertRaises(ValueError):
            clash_override.generate(group, fmt="toml")

    def test_render_shadowrocket_conf_sections_and_order(self):
        conf = clash_override.render_shadowrocket_conf()
        lines = conf.splitlines()

        self.assertIn("[General]", lines)
        self.assertIn("ipv6 = false", lines)
        self.assertIn("block-quic = all-proxy", lines)
        self.assertIn("[Proxy Group]", lines)
        self.assertIn(
            "Claude住宅专线 = select, policy-regex-filter=(美国家宽|America.*家宽|COX|ATT|Frontier|T-Mobile)",
            lines,
        )
        self.assertIn("[Rule]", lines)

        # 全部遥测 REJECT（含 datadoghq.com 与 usefathom.com）
        for domain in clash_override.TELEMETRY_REJECT_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},REJECT", lines)

        # QUIC 阻断
        self.assertIn("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP", lines)

        # 全部官方生态、精确域名、支付/KYC/客服与验证码锁到专线组
        for domain in clash_override.OFFICIAL_SUFFIX_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},Claude住宅专线", lines)
        for domain in clash_override.OFFICIAL_EXACT_DOMAINS:
            self.assertIn(f"DOMAIN,{domain},Claude住宅专线", lines)
        for domain in clash_override.PAYMENT_KYC_SUPPORT_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},Claude住宅专线", lines)
        for domain in clash_override.CAPTCHA_DOMAINS:
            self.assertIn(f"DOMAIN-SUFFIX,{domain},Claude住宅专线", lines)

        # Anthropic 官方 IP 段必须全部位于内网与 GEOIP,CN 之前
        lan_and_cn_indices = [
            lines.index("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
            lines.index("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"),
            lines.index("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"),
            lines.index("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"),
            lines.index("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"),
            lines.index("GEOIP,CN,DIRECT"),
            lines.index("FINAL,PROXY,dns-failed"),
        ]
        first_lan_or_cn = min(lan_and_cn_indices)
        for cidr in clash_override.ANTHROPIC_IP_CIDRS:
            idx = lines.index(f"IP-CIDR,{cidr},Claude住宅专线,no-resolve")
            self.assertLess(idx, first_lan_or_cn)

        # 非法组名与含控制字符的正则必须被拒绝
        with self.assertRaises(ValueError):
            clash_override.render_shadowrocket_conf(group_name="DIRECT")
        with self.assertRaises(ValueError):
            clash_override.render_shadowrocket_conf(node_regex="US\nEVIL=direct")


if __name__ == "__main__":
    unittest.main()
