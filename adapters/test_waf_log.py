from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from adapters.waf_log import decode_uri, parse_log, triage

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "adapters/sample_waf.log"


class WafLogTests(unittest.TestCase):
    def test_double_decode_and_xff_extraction(self):
        self.assertEqual(decode_uri("/download?file=..%252f..%252fetc%252fpasswd"),
                         "/download?file=../../etc/passwd")
        events = parse_log(SAMPLE)
        self.assertEqual(len(events), 12)
        self.assertEqual(events[7]["client_ip"], "203.0.113.94")
        self.assertEqual(events[7]["proxy_ip"], "10.20.0.5")

    def test_triage_distinguishes_fp_blocked_and_p1_chain(self):
        report = triage(parse_log(SAMPLE))
        self.assertEqual(report["summary"], {
            "total_requests": 12,
            "total_findings": 7,
            "p1_suspected": 3,
            "blocked_or_failed": 3,
            "false_positive_candidates": 1,
            "chained_ips": 1,
        })
        by_id = {f["id"]: f for f in report["findings"]}
        # 도움말 검색 오탐 후보
        self.assertEqual(by_id["WAF-0004"]["verdict"], "오탐 가능")
        self.assertEqual(by_id["WAF-0004"]["severity"], "P3")
        # WAF 차단 스캔
        self.assertEqual(by_id["WAF-0005"]["verdict"], "차단·실패")
        self.assertEqual(by_id["WAF-0006"]["rule"], "W04")
        # 우회 SQLi (200 OK + 응답 바이트 20배 급증)
        self.assertEqual(by_id["WAF-0009"]["verdict"], "침해 의심")
        self.assertEqual(by_id["WAF-0009"]["severity"], "P1")
        self.assertGreater(by_id["WAF-0009"]["size_ratio"], 15.0)
        # 경로 탐색 및 웹쉘 연쇄
        self.assertEqual(by_id["WAF-0010"]["rule"], "W02")
        self.assertEqual(by_id["WAF-0011"]["rule"], "W03")
        self.assertEqual(by_id["WAF-0011"]["mitre"], "T1505.003")
        self.assertEqual(report["chains"][0]["client_ip"], "203.0.113.94")
        self.assertEqual(report["chains"][0]["p1_count"], 3)

    def test_reject_malformed_or_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.log"
            bad.write_text("not a valid access log\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_log(bad)

            big = Path(tmp) / "big.log"
            big.write_bytes(b"a" * (2 * 1024 * 1024 + 10))
            with self.assertRaises(ValueError):
                parse_log(big)

    def test_cli_outputs_utf8_json(self):
        res = subprocess.run([sys.executable, "-B", "adapters/waf_log.py", str(SAMPLE)],
                             cwd=ROOT, check=True, stdout=subprocess.PIPE)
        text = res.stdout.decode("utf-8")
        self.assertIn("203.0.113.94", text)
        self.assertIn("T1505.003", text)


if __name__ == "__main__":
    unittest.main()
