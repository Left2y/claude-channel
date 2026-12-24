import unittest
from unittest.mock import patch

import channel


def rule(kind, payload, target):
    return {"type": kind, "payload": payload, "proxy": target}


class RouteAuditTest(unittest.TestCase):
    def audit_claude(self, *rules):
        with patch.object(channel, "_rules_list", return_value=rules):
            rows = channel.audit_routes({"group": "Selected"}, with_hits=False)
        return next(row for row in rows if row["domain"] == "claude.ai")

    def test_geosite_does_not_hide_same_target_https_rule(self):
        row = self.audit_claude(
            rule("GeoSite", "anthropic", "Selected"),
            rule("DstPort", "3478", "REJECT"),
            rule("DomainSuffix", "claude.ai", "Selected"),
        )
        self.assertEqual((row["status"], row["target"]), ("pass", "Selected"))

    def test_unresolved_higher_priority_target_is_pending(self):
        row = self.audit_claude(
            rule("RuleSet", "another_group", "Daily"),
            rule("DomainSuffix", "claude.ai", "Selected"),
        )
        self.assertEqual((row["status"], row["target"]), ("pending", None))

    def test_proven_wrong_target_is_failed(self):
        row = self.audit_claude(
            rule("DstPort", "443", "Daily"),
            rule("DomainSuffix", "claude.ai", "Selected"),
        )
        self.assertEqual((row["status"], row["target"]), ("fail", "Daily"))

    def test_v34_domain_inventory_and_redlines(self):
        domains = dict(channel.CLAUDE_DOMAINS)
        self.assertEqual(len(channel.CLAUDE_DOMAINS), 35)
        for dom in ("clau.de", "claude.app", "claude.dev", "claude.site"):
            self.assertEqual(domains.get(dom), "Core")
        for dom in ("yoti.com", "siftscience.com", "intercomassets.com", "intercom-messenger.com"):
            self.assertEqual(domains.get(dom), "Verify")
        self.assertNotIn("fcmtoken.googleapis.com", domains)
        self.assertNotIn("34.8.0.0/16", domains)
        for tel in ("sentry.io", "statsigapi.net", "datadoghq.com", "cdn.usefathom.com"):
            self.assertEqual(domains.get(tel), "Telemetry")
