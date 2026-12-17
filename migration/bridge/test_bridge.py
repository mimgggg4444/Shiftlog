"""Node.js 구형 서명과 Python 전환 도구 사이의 경계를 실제 실행해 확인한다."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from migrate import migrate


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.report = cls.root / "한글.md"
        cls.report.write_bytes("관제 인수인계\r\n".encode())
        cls.old = cls.root / "old"
        subprocess.run(["node", Path(__file__).with_name("legacy.cjs"), cls.report, cls.old],
                       check=True, capture_output=True, timeout=15)
        cls.source = cls.report, cls.old / "legacy.sig", cls.old / "rsa.pem"

    def test_roundtrip_preserves_inputs(self):
        before = [p.read_bytes() for p in self.source]
        out = self.root / "ok"
        migrate(*self.source, out)
        migrate(*self.source, out, audit=out / "trust")
        self.assertEqual([p.read_bytes() for p in self.source], before)
        self.assertTrue(all(b"PRIVATE KEY" not in p.read_bytes()
                            for p in self.root.rglob("*") if p.is_file()))
        with self.assertRaises(FileExistsError):
            migrate(*self.source, out)

    def test_invalid_source_creates_nothing(self):
        for idx in (0, 1, 2):
            inputs = list(self.source)
            altered = self.root / "altered"
            altered.write_bytes(inputs[idx].read_bytes().replace(b"PUBLIC KEY", b"INVALID") + b"!")
            inputs[idx] = altered
            target = self.root / "denied"
            with self.subTest(index=idx), self.assertRaises((InvalidSignature, ValueError)):
                migrate(*inputs, target)
            self.assertFalse(target.exists())

    def test_receipt_and_trust_bound_to_one_run(self):
        first, second = self.root / "first", self.root / "second"
        migrate(*self.source, first)
        migrate(*self.source, second)
        with self.assertRaises(InvalidSignature):
            migrate(*self.source, first, audit=second / "trust")
        (first / "receipt.json").write_bytes((second / "receipt.json").read_bytes())
        with self.assertRaises(InvalidSignature):
            migrate(*self.source, first, audit=first / "trust")
