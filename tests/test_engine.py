"""python -B -m unittest discover -s tests -p test_engine.py -v"""

from copy import deepcopy
from datetime import datetime, timedelta
import unittest

from shiftlog import analyze


BASE = datetime.fromisoformat("2026-12-01T09:00:00+09:00")


def stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).isoformat()


def event(seconds, action="login_fail", **overrides):
    return {
        "id": f"E{seconds}", "ts": stamp(seconds), "action": action,
        "user": "lee", "ip": "192.0.2.7", "actor": "helpdesk", "host": "hq",
        "source": "Windows", "detail": "", **overrides,
    }


def change(action="priv_grant", **overrides):
    return {
        "ticket": "CHG-101", "start": stamp(0), "end": stamp(60),
        "user": "lee", "actor": "helpdesk", "host": "hq", "ip": "192.0.2.7",
        "action": action, **overrides,
    }


def spray(start, count=6, **overrides):
    return [event(start + n, user=f"user{n}", **overrides) for n in range(count)]


class EngineTests(unittest.TestCase):
    def test_r01_inclusive_window_and_output_schema(self):
        rows = [event(i) for i in range(5)] + [event(600, "login_ok")]
        result = analyze(rows[::-1], [change("login_ok", end=stamp(600))])
        self.assertEqual(result, [{
            "id": "R01-E600", "rule": "R01", "severity": "P1",
            "ts": stamp(600), "user": "lee", "ip": "192.0.2.7", "host": "hq",
            "evidence": [r["id"] for r in rows], "ticket": "",
        }])

    def test_r01_expiry_and_success_reset(self):
        fails = [event(i) for i in range(5)]
        self.assertFalse(analyze(fails + [event(601, "login_ok")], []))
        rows = fails + [event(5, "login_ok"), event(6, "login_ok")]
        self.assertEqual([a["id"] for a in analyze(rows, [])], ["R01-E5"])
        rows = fails[:4] + [event(5, "login_ok"), event(6), event(7, "login_ok")]
        self.assertFalse(analyze(rows, []))

    def test_r01_requires_same_user_host_ip(self):
        for key in ("user", "host", "ip"):
            with self.subTest(key=key):
                rows = [event(i) for i in range(5)] + [event(6, "login_ok", **{key: "other"})]
                self.assertFalse(analyze(rows, []))

    def test_r02_counts_distinct_users_and_retains_evidence(self):
        rows = spray(0, 5) + [event(5, user="user3")]
        self.assertFalse(analyze(rows, []))
        self.assertFalse(analyze(rows + [event(300, ip="192.0.2.8")], []))
        self.assertFalse(analyze(rows + [event(301)], []))
        rows += [event(300)]
        alert, = analyze(rows, [change("login_fail", end=stamp(300))])
        self.assertEqual((alert["rule"], alert["severity"], alert["ticket"]), ("R02", "P2", ""))
        self.assertEqual(alert["evidence"], [r["id"] for r in rows])

    def test_r02_cooldown_per_ip(self):
        rows = spray(0, 8) + spray(10, ip="192.0.2.8") + spray(899, 7)
        self.assertEqual([a["id"] for a in analyze(rows, [])],
                         ["R02-E905", "R02-E15", "R02-E5"])

    def test_r03_baseline_ticket_and_tuned_suppression(self):
        rows = [event(t, "priv_grant") for t in (-1, 0, 60, 61)]
        baseline = analyze(rows, [change()], tuned=False)
        self.assertEqual([a["ticket"] for a in baseline], ["", "CHG-101", "CHG-101", ""])
        self.assertEqual([a["evidence"] for a in analyze(rows, [change()])], [["E61"], ["E-1"]])

    def test_r03_partial_match_does_not_suppress(self):
        for field in ("host", "action", "user", "ip", "actor"):
            with self.subTest(field=field):
                alert, = analyze([event(60, "priv_grant")], [change(**{field: "other"})])
                self.assertEqual((alert["rule"], alert["severity"], alert["ticket"]), ("R03", "P2", ""))

    def test_r04_uses_reset_for_change_match(self):
        reset = event(60, "mfa_reset", source="IAM")
        success = event(1860, "login_ok", source="VPN", host="gw", actor="lee")
        rows = [reset, success]
        changes = [change("mfa_reset")]
        alert, = analyze(rows, changes, tuned=False)
        self.assertEqual((alert["id"], alert["severity"], alert["evidence"], alert["ticket"]),
                         ("R04-E1860", "P1", ["E60", "E1860"], "CHG-101"))
        self.assertFalse(analyze(rows, changes))
        self.assertTrue(analyze(rows, [change("mfa_reset", start=stamp(61), end=stamp(1860))]))

    def test_r04_latest_reset_and_multiple_successes(self):
        rows = [event(i, "mfa_reset", source="IAM") for i in (0, 70)]
        rows.extend(event(i, "login_ok", source="VPN") for i in (71, 72))
        alerts = analyze(rows, [change("mfa_reset")])
        self.assertEqual([a["evidence"] for a in alerts], [["E70", "E72"], ["E70", "E71"]])

    def test_r04_negative_controls(self):
        reset = event(0, "mfa_reset", source="IAM")
        for success in [event(1, "login_ok"), event(2, "login_ok", source="VPN", user="kim"),
                        event(3, "login_ok", source="VPN", ip="192.0.2.8"),
                        event(1801, "login_ok", source="VPN"), event(-1, "login_ok", source="VPN")]:
            with self.subTest(success=success["id"]):
                self.assertFalse(analyze([reset, success], []))

    def test_offsets_and_input_order_for_equal_instants(self):
        reset = event(0, "mfa_reset", source="IAM")
        success = event(1, "login_ok", source="VPN", ts="2026-12-01T00:00:00Z")
        self.assertFalse(analyze([success, reset], []))
        self.assertTrue(analyze([reset, success], []))
        grant = event(2, "priv_grant", ts="2026-12-01T01:00:00+02:00")
        self.assertEqual([a["id"] for a in analyze([reset, success, grant], [])],
                         ["R04-E1", "R03-E2"])

    def test_invalid_event_rejected(self):
        for rows in [[event(0), event(0)], [event(1, id="")], [event(2, ts="invalid")],
                     [event(3, ts="2026-12-01T12:00:00")]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                analyze(rows, [])

    def test_invalid_change_rejected(self):
        for ticket in [change(start=stamp(61)), change(end="invalid"), change(actor=""), change(ticket=" ")]:
            with self.subTest(ticket=ticket), self.assertRaises(ValueError):
                analyze([], [ticket])

    def test_pure_repeatable_analysis(self):
        rows = spray(0)[::-1] + [event(20, "priv_grant")]
        changes = [change()]
        before = deepcopy((rows, changes))
        self.assertEqual(analyze(rows, changes), analyze(rows, changes))
        self.assertEqual((rows, changes), before)
        self.assertEqual(analyze([], []), [])


if __name__ == "__main__":
    unittest.main()
