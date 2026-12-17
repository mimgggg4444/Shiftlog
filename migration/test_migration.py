"""정상·예외 경로와 공개 키만 남긴 결과물의 재검증을 확인한다."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

import demo
import report_signer as signer
from report_signer import RSA, ML

REPORT = "교대 기록\n판정 보류\n".encode()


class MigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = signer.fresh_demo_keys()
        cls.public = {alg: key.public_key() for alg, key in cls.private.items()}
        cls.envelopes = {p: signer.sign(REPORT, cls.private, policy=p) for p in signer.POLICIES}

    def test_all_policies_require_only_their_own_keys(self):
        for policy, required in signer.POLICIES.items():
            with self.subTest(policy=policy):
                keys = {k: self.private[k] for k in required}
                trust = {k: self.public[k] for k in required}
                envelope = signer.sign(REPORT, keys, policy=policy)
                signer.verify(REPORT, envelope, trust, policy=policy)

    def test_old_and_new_verify_legacy_bytes(self):
        raw = signer.legacy.sign(self.private[RSA], REPORT)
        signer.verify(REPORT, raw, self.public, policy="legacy", raw_legacy=True)
        wrapped = json.loads(self.envelopes["legacy"])["signatures"][RSA]
        signer.legacy.verify(self.public[RSA], REPORT, base64.b64decode(wrapped))
        with self.assertRaises(ValueError):
            signer.verify(REPORT, raw, self.public, policy="dual", raw_legacy=True)

    def test_report_bytes_change(self):
        for policy, env in self.envelopes.items():
            with self.subTest(policy=policy), self.assertRaises(InvalidSignature):
                signer.verify(REPORT.replace(b"\n", b"\r\n"), env, self.public, policy=policy)

    def test_every_cross_policy_combination_fails(self):
        for actual, env in self.envelopes.items():
            for expected in signer.POLICIES:
                if actual != expected:
                    with self.subTest(actual=actual, expected=expected), self.assertRaises(InvalidSignature):
                        signer.verify(REPORT, env, self.public, policy=expected)

    def test_one_damaged_signature_is_enough(self):
        for alg in (RSA, ML):
            doc = json.loads(self.envelopes["dual"])
            data = bytearray(base64.b64decode(doc["signatures"][alg]))
            data[0] ^= 1
            doc["signatures"][alg] = base64.b64encode(data).decode()
            with self.subTest(algorithm=alg), self.assertRaises(InvalidSignature):
                signer.verify(REPORT, json.dumps(doc).encode(), self.public, policy="dual")

    def test_missing_signature_rejected(self):
        for alg in (RSA, ML):
            doc = json.loads(self.envelopes["dual"])
            del doc["signatures"][alg]
            with self.subTest(algorithm=alg), self.assertRaises(InvalidSignature):
                signer.verify(REPORT, json.dumps(doc).encode(), self.public, policy="dual")

    def test_relabeling_and_reusing_a_component_fails(self):
        for alg, policy in [(ML, "pqc"), (RSA, "legacy")]:
            doc = json.loads(self.envelopes[policy])
            doc["signatures"][alg] = json.loads(self.envelopes["dual"])["signatures"][alg]
            with self.subTest(algorithm=alg), self.assertRaises(InvalidSignature):
                signer.verify(REPORT, json.dumps(doc).encode(), self.public, policy=policy)

    def test_wrong_and_missing_keys(self):
        wrong = {**self.public, ML: mldsa.MLDSA65PrivateKey.generate().public_key()}
        with self.assertRaises(InvalidSignature):
            signer.verify(REPORT, self.envelopes["dual"], wrong, policy="dual")
        with self.assertRaises(ValueError):
            signer.verify(REPORT, self.envelopes["dual"], {RSA: self.public[RSA]}, policy="dual")
        with self.assertRaises(ValueError):
            signer.sign(REPORT, {RSA: self.private[RSA]}, policy="dual")

    def test_unknown_policy_and_invalid_json_are_rejected(self):
        valid = self.envelopes["dual"]
        with self.assertRaises(ValueError):
            signer.verify(REPORT, valid, self.public, policy="auto")
        for data in [b'[]', b'{"header":null,' + valid[1:],
                     b'{"public_key":"extra",' + valid[1:],
                     b'0' * (signer.MAX_ENVELOPE + 1)]:
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                signer.verify(REPORT, data, self.public, policy="dual")

    def test_unknown_algorithm_and_bad_encoding(self):
        doc = json.loads(self.envelopes["dual"])
        doc["signatures"]["extra"] = "invalid"
        with self.assertRaises(InvalidSignature):
            signer.verify(REPORT, json.dumps(doc).encode(), self.public, policy="dual")
        doc["signatures"][ML] = doc["signatures"].pop("extra") + "!"
        with self.assertRaises(ValueError):
            signer.verify(REPORT, json.dumps(doc).encode(), self.public, policy="dual")

    def test_export_and_verify_in_separate_process(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path, out = root / "report.md", root / "signatures"
            path.write_bytes(REPORT)
            result = demo.run(path, out, rounds=3)
            self.assertEqual([r["signature_bytes"] for r in result["results"]], [384, 3693, 3309])
            self.assertTrue(all(result["checks"].values()))
            self.assertEqual({f.name for f in (out / "trust").iterdir()}, {"rsa.pem", "mldsa65.pem"})
            for f in out.rglob("*"):
                if f.is_file():
                    self.assertNotIn(b"PRIVATE KEY", f.read_bytes())
            cli = [sys.executable, Path(__file__).with_name("verify.py"), path, out / "dual.json",
                   out / "trust", "--policy", "dual"]
            ok = subprocess.run(cli, capture_output=True, timeout=15)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            path.write_bytes(REPORT + b"!")
            reject = subprocess.run(cli, capture_output=True, timeout=15)
            self.assertEqual(reject.returncode, 1)
            self.assertIn(b"REJECT dual", reject.stderr)


if __name__ == "__main__":
    unittest.main()
