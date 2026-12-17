"""정규화 입력 검사, 점수 산출, 근거를 보존하는 SQLite 내보내기."""
import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path

from .engine import analyze

EVENT = "id ts source action user ip host actor detail".split()
CHANGE = "ticket start end user actor host action ip".split()
ALERT = "id rule severity ts user ip host ticket".split()
KST = timezone(timedelta(hours=9))


def load_lines(path):
    with Path(path).open(encoding="utf-8-sig") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def write_lines(path, rows):
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                          encoding="utf-8", newline="\n")


def validate(rows, fields):
    """시간대가 명시된 입력만 사용하고, IP와 시간을 표준 형태로 맞춘다."""
    normalized = []
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict) or any(not isinstance(row.get(k), str) for k in fields):
            raise ValueError(f"{i}번째 레코드의 문자열 필드가 누락됐습니다.")
        r = {k: row[k] for k in fields}
        if any(not v.strip() for k, v in r.items() if k not in ("actor", "detail")):
            raise ValueError(f"{i}번째 레코드의 필수 값이 비었습니다.")
        if "id" in r and not re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", r["id"]):
            raise ValueError("이벤트 ID 형식 오류")
        r["ip"] = str(ipaddress.ip_address(r["ip"]))
        for key in ("ts", "start", "end"):
            if key in r:
                t = datetime.fromisoformat(r[key].replace("Z", "+00:00"))
                if t.utcoffset() is None:
                    raise ValueError("시간대 없는 입력")
                r[key] = t.astimezone(KST).isoformat()
        normalized.append(r)
    return normalized


def score(alerts, labels):
    """규칙과 발생 이벤트 쌍이 모두 같아야 같은 건으로 본다."""
    expected = {(r["rule"], r["trigger"]): r["positive"] for r in labels}
    detected = {(a["rule"], a["evidence"][-1]) for a in alerts}
    if (len(expected) != len(labels) or len(detected) != len(alerts)
            or not detected <= expected.keys()
            or any(type(x) is not bool for x in expected.values())):
        raise ValueError("정답지에 없는 경보, 중복 또는 잘못된 라벨")
    truth = {k for k, v in expected.items() if v}
    tp, fp, fn = len(truth & detected), len(detected - truth), len(truth - detected)
    return dict(tp=tp, fp=fp, fn=fn,
                precision=round(tp / len(detected) * 100, 1) if detected else None,
                recall=round(tp / len(truth) * 100, 1) if truth else None)


def save_database(path, rows, changes, baseline):
    """재생성 가능한 실습 DB. 정답지는 탐색용 DB에서 제외한다."""
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("BEGIN")
        for name in ("evidence", "alerts", "events", "changes"):
            conn.execute(f"DROP TABLE IF EXISTS {name}")
        for name, fields, data in [("events", EVENT, rows), ("changes", CHANGE, changes),
                                   ("alerts", ALERT, baseline)]:
            definition = ", ".join(f'"{k}" TEXT NOT NULL' for k in fields)
            conn.execute(f"CREATE TABLE {name} ({definition}, PRIMARY KEY({fields[0]}))")
            conn.executemany(f"INSERT INTO {name} VALUES ({','.join('?' for _ in fields)})",
                             [tuple(row[k] for k in fields) for row in data])
        conn.execute("CREATE TABLE evidence (alert_id TEXT REFERENCES alerts(id), "
                     "event_id TEXT REFERENCES events(id), PRIMARY KEY(alert_id,event_id))")
        conn.executemany("INSERT INTO evidence VALUES (?,?)",
                         [(a["id"], eid) for a in baseline for eid in a["evidence"]])
        conn.execute("CREATE INDEX event_account ON events(user,ts)")
        conn.execute("CREATE INDEX event_address ON events(ip,ts)")
    conn.close()


def run(events_file, changes_file, out):
    rows = validate(load_lines(events_file), EVENT)
    changes = validate(load_lines(changes_file), CHANGE) if changes_file else []
    baseline = analyze(rows, changes, tuned=False)
    alerts = analyze(rows, changes, tuned=True)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    write_lines(out / "baseline.jsonl", baseline)
    write_lines(out / "alerts.jsonl", alerts)
    save_database(out / "shiftlog.sqlite", rows, changes, baseline)
    return rows, changes, baseline, alerts
