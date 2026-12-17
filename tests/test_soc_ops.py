from pathlib import Path
import unittest

from adapters.waf_log import parse_log, triage
from shiftlog.engine import analyze
from shiftlog.sample import generate
from shiftlog.soc_ops import (
    RULE_CATALOG,
    classify_ip_scope,
    defang_ip,
    defang_uri,
    extract_iocs,
    load_sigma_rules,
)

ROOT = Path(__file__).resolve().parents[1]


class SocOpsTests(unittest.TestCase):
    def test_sigma_rules_valid_and_mapped_to_mitre_and_siem(self):
        rules = load_sigma_rules(ROOT / "rules")
        self.assertEqual(len(rules), len(RULE_CATALOG))
        codes = [r["code"] for r in rules]
        self.assertEqual(codes, ["R01", "R02", "R03", "R04", "W01", "W03"])
        for rule in rules:
            self.assertTrue(rule["sigma_mitre"])
            for tech in rule["techniques"]:
                self.assertIn(tech, rule["sigma_mitre"])
            self.assertTrue(rule["splunk_spl"].strip())
            self.assertTrue(rule["elastic_kql"].strip())
            self.assertGreaterEqual(len(rule["sop_steps"]), 3)

    def test_defang_and_scope_classification(self):
        self.assertEqual(defang_ip("203.0.113.87"), "203[.]0[.]113[.]87")
        self.assertEqual(defang_uri("https://evil.example/uploads/a.jsp"), "hxxps://evil[.]example/uploads/a[.]jsp")
        self.assertIn("사설망", classify_ip_scope("10.40.7.85"))
        self.assertIn("RFC 5737", classify_ip_scope("203.0.113.87"))

    def test_ioc_extraction_combines_shiftlog_and_waf_without_fp(self):
        rows, changes, _ = generate()
        alerts = analyze(rows, changes, tuned=True)
        waf_report = triage(parse_log(ROOT / "adapters/sample_waf.log"))
        iocs = extract_iocs(alerts, waf_report)

        ips = {item["ip"]: item for item in iocs["indicators"]}
        # Shiftlog P1 핵심 IP + WAF 연쇄 공격 IP가 모두 P1으로 포함
        self.assertIn("203.0.113.87", ips)
        self.assertEqual(ips["203.0.113.87"]["priority"], "P1")
        self.assertEqual(ips["203.0.113.87"]["defanged_ip"], "203[.]0[.]113[.]87")
        self.assertIn("203.0.113.94", ips)
        self.assertEqual(ips["203.0.113.94"]["priority"], "P1")
        self.assertIn("T1505.003", ips["203.0.113.94"]["mitre"])
        # WAF 도움말 검색 오탐 IP(10.21.5.31)는 IoC 목록에서 제외
        self.assertNotIn("10.21.5.31", ips)
        self.assertIn("203[.]0[.]113[.]87", iocs["escalation_template"])
        self.assertIn("203[.]0[.]113[.]94", iocs["escalation_template"])

    def test_playbook_document_exists(self):
        doc = (ROOT / "playbooks/SOC_PLAYBOOK.md").read_text(encoding="utf-8")
        for marker in ("교대 시작 15분", "차단 전 필수 확인 3원칙", "R01", "R04", "W01"):
            self.assertIn(marker, doc)


if __name__ == "__main__":
    unittest.main()
