import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from shiftlog.engine import analyze
from shiftlog.sample import generate
from shiftlog.pipeline import EVENT, run, score, validate, write_lines
from adapters.windows_xml import read_xml

ROOT = Path(__file__).resolve().parents[1]


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.changes, cls.labels = generate()
        cls.all = analyze(cls.rows, cls.changes, False)
        cls.filtered = analyze(cls.rows, cls.changes)

    def test_golden_scores(self):
        self.assertEqual(score(self.all, self.labels),
                         dict(tp=11, fp=7, fn=2, precision=61.1, recall=84.6))
        self.assertEqual(score(self.filtered, self.labels),
                         dict(tp=11, fp=2, fn=2, precision=84.6, recall=84.6))
        self.assertEqual(len(self.rows), 1200)
        self.assertEqual([a for a in self.all if not a["ticket"]], self.filtered)

    def test_strict_matching(self):
        ids = {a["id"] for a in self.filtered}
        self.assertTrue({"R03-E1176", "R04-E1170", "R03-E1011"} <= ids)
        self.assertFalse({"R04-E0977", "R01-E0857"} & ids)

    def test_reject_missing_or_duplicate_labels(self):
        for bad in (self.labels[1:], self.labels + self.labels[:1]):
            with self.assertRaises(ValueError):
                score(self.all, bad)

    def test_unknown_field_stripped_and_zone_normalized(self):
        row = {**self.rows[0], "positive": True, "ts": "2026-11-18T00:04:00Z"}
        normalized = validate([row], EVENT)[0]
        self.assertNotIn("positive", normalized)
        self.assertEqual(normalized["ts"], "2026-11-18T09:04:00+09:00")

    def test_reject_bad_input(self):
        for bad in (dict(ip="invalid"), dict(ts="2026-11-18T09:00:00"), dict(id="bad\nid"),
                    dict(user=""), dict(host=1)):
            with self.assertRaises(ValueError):
                validate([{**self.rows[0], **bad}], EVENT)

    def test_windows_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "windows.jsonl"
            write_lines(path, read_xml(ROOT / "adapters/sample.xml"))
            alerts = run(path, None, temp)[-1]
            self.assertEqual([a["id"] for a in alerts], ["R01-W-fs-01-4106"])
            self.assertEqual(len(alerts[0]["evidence"]), 6)

    def test_queries(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            write_lines(folder / "input", self.rows)
            write_lines(folder / "changes", self.changes)
            run(folder / "input", folder / "changes", folder)
            db = sqlite3.connect(folder / "shiftlog.sqlite")
            try:
                queries = (ROOT / "shiftlog/queries.sql").read_text(encoding="utf-8")
                results = [db.execute(q).fetchall() for q in queries.split(";") if q.strip()]
                self.assertEqual([len(rs) for rs in results], [5, 11, 3, 1])
                self.assertEqual(results[-1][0][-1], 1860)
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts WHERE ticket=''").fetchone(), (13,))
            finally:
                db.close()

    def test_signed_example_is_bound_to_report(self):
        meta = json.loads((ROOT / "output/signatures/benchmark.json").read_text(encoding="utf-8"))
        doc = (ROOT / "output/handover.md").read_bytes()
        self.assertEqual(meta["sha256"], hashlib.sha256(doc).hexdigest())
        self.assertTrue(all(meta["checks"].values()))
