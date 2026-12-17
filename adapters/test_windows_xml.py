import json
from pathlib import Path
import subprocess
import sys
import unittest

from adapters.windows_xml import MAX_BYTES, parse_xml, read_xml
from shiftlog.engine import analyze


FIXTURE = Path(__file__).with_name("sample.xml")
PAYLOAD = FIXTURE.read_bytes()


class WindowsXmlTests(unittest.TestCase):
    def test_fixture_through_engine(self):
        rows = read_xml(FIXTURE)
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[0]["ts"], "2026-11-18T10:00:32.178529+09:00")
        self.assertEqual(rows[0]["user"], r"lab\eun.song")
        self.assertEqual(rows[0]["actor"], "-")
        self.assertEqual(rows[-1]["ip"], "192.0.2.77")
        alert, = analyze(rows, [])
        self.assertEqual(alert["id"], "R01-W-fs-01-4106")
        self.assertEqual(alert["evidence"], [row["id"] for row in rows])

    def test_single_event_uses_data_names(self):
        single = PAYLOAD[PAYLOAD.index(b"<Event "):PAYLOAD.index(b"</Event>") + 8]
        single = single.replace(b"<EventData>", b'<EventData><Data Name="Extra">private</Data>')
        self.assertEqual(parse_xml(single), read_xml(FIXTURE)[:1])

    def test_reject_unsafe_or_oversize(self):
        for payload in (b"<!DOCTYPE Events>" + PAYLOAD[PAYLOAD.index(b"<Events>"):],
                        PAYLOAD.replace(b"eun.song", b"eun&amp;song"),
                        PAYLOAD.decode().encode("utf-16"),
                        PAYLOAD + b" " * MAX_BYTES):
            with self.assertRaises(ValueError):
                parse_xml(payload)

    def test_reject_invalid_or_mixed_batch(self):
        for current, invalid in [
            (b"4106", b"4105"), (b"4624", b"4634"),
            (b"Security</Channel>", b"Application</Channel>"),
            (b"Microsoft-Windows-Security-Auditing", b"Other"),
            (b'LogonType">3', b'LogonType">7'),
            (b'IpAddress"', b'NoAddress"'),
            (b"192.0.2.77", b"192.0.2.999"),
            (b"178529400Z", b"178529400"),
            (b"eun.song", b"-"),
            (b"</EventData>", b'<Data Name="TargetUserName">second</Data></EventData>'),
        ]:
            with self.subTest(field=current), self.assertRaises(ValueError):
                parse_xml(PAYLOAD.replace(current, invalid, 1))

    def test_cli_utf8_jsonl(self):
        result = subprocess.run(
            [sys.executable, str(FIXTURE.with_name("windows_xml.py")), str(FIXTURE)],
            capture_output=True, check=True,
        )
        lines = result.stdout.decode("utf-8").splitlines()
        self.assertEqual([json.loads(line) for line in lines], read_xml(FIXTURE))
