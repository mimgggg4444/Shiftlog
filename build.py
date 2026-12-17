"""합성 교대 데이터와 오프라인 데모를 재구성한다."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from adapters.waf_log import parse_log as parse_waf_log, triage as triage_waf
from shiftlog.sample import generate
from shiftlog.pipeline import run, score, write_lines
from shiftlog.soc_ops import SHIFT_ROUTINE, extract_iocs, load_sigma_rules

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "output"
DATA = ROOT / "data"
UI = ROOT / "ui"
NAMES = dict(R01="반복 실패 후 로그인", R02="다계정 인증 실패", R03="관리자 권한 부여", R04="MFA 초기화 후 VPN 접속")


def write(path, value):
    path.write_text(value, encoding="utf-8", newline="\n")


def report(alerts, rows, changes):
    event = {r["id"]: r for r in rows}
    reset, vpn, grant = [event[x] for x in ("E1159", "E1170", "E1176")]
    approval = next(x for x in changes if x["ticket"] == "CHG-1817")
    assert reset["user"] == vpn["user"] == grant["user"] == "min.choi"
    assert grant["actor"] != approval["actor"]
    p1 = sum(a["severity"] == "P1" for a in alerts)
    return f"""# 주간 관제 인수인계 | 2026-11-18 18:00 KST

교육용 합성 로그 · 교대 종료 시점의 1차 판단 예시 · 외부 전송 및 실제 조치 없음

## 즉시 인계 | 계정 min.choi 관련 경보 2건을 한 사건으로 검토

- 17:34:06 IAM 인증 수단 초기화 (E1159) 후 8분 12초 만에 같은 계정과 IP 203.0.113.87에서 VPN 접속 성공 (E1170).
- 17:46:52 같은 IP에서 svc.sync가 min.choi에 클라우드 관리자 역할 부여 (E1176). 승인 CHG-1817의 시간대 안이지만 지정 작업자는 admin.02.
- 기존 Windows 접속은 10.21.4.28 (E0027, E0815). VPN과 내부망의 주소 차이만으로 침해를 판단할 수 없음.

**판단** 계정 오용과 비인가 권한 변경 의심. 우선순위 P1로 묶어 2차 분석 요청. 동일 IP는 동일인이나 동일 세션을 증명하지 않음. 정상 자동화 대행 가능성도 남아 있음.

**아직 모르는 점** 본인 접속 여부, 위임 근거, 역할 사용 범위, 데이터 열람·반출 여부. 현재 로그만으로 피해를 확정할 수 없음.

## 다음 교대 요청 사항

1. 관제 담당자는 위 이벤트 원문, IAM 감사 로그, 승인 대장 버전과 VPN 세션 식별자를 보존하고 2차 분석자에게 즉시 전달.
2. IAM 담당자는 별도 연락망으로 계정 소유자에게 본인 여부를 확인하고 운영팀에 svc.sync의 위임 경로 및 배치 이력 요청.
3. 비인가로 확인되거나 위험이 지속되면 책임자 승인과 업무 영향 검토 후 세션 종료 및 추가 권한 회수 요청. 클라우드 감사 기록으로 후속 접근 범위 확인.
4. 담당자와 결과를 갱신하고 18:15 KST에 재보고 예정. 담당 미지정 시 당직 책임자에게 재전파.

## 교대 목록

로그 {len(rows):,}건 · 검토 경보 {len(alerts)}건 (P1 {p1}건, P2 {len(alerts) - p1}건). 위 2건 이외의 경보는 미판정. 건수는 고유 사고 수와 다름.

| 시각 | 등급 | 경보 | 대상 또는 기준 IP | 근거 ID | 상태 |
|---|---|---|---|---|---|
""" + "".join(
        f"| {a['ts'][11:19]} | {a['severity']} | {a['id']} {NAMES[a['rule']]} | "
        f"{a['ip'] if a['rule']=='R02' else a['user']} | {', '.join(a['evidence'])} | "
        f"{'2차 분석 요청 예정' if a['user']=='min.choi' else '미판정'} |\n" for a in alerts)


def queries():
    sql = (ROOT / "shiftlog/queries.sql").read_text(encoding="utf-8")
    results = []
    with sqlite3.connect((OUT / "shiftlog.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        for q in sql.split(";"):
            if q.strip():
                results.append(dict(sql=q.strip() + ";", rows=[dict(r) for r in db.execute(q)]))
    db.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sign", action="store_true", help="새 시험 키로 서명 예시와 계측 결과 교체")
    args = parser.parse_args()
    os.chdir(ROOT)
    DATA.mkdir(exist_ok=True)
    events, approvals, labels = generate()
    for name, rows in [("events", events), ("changes", approvals), ("labels", labels)]:
        write_lines(DATA / f"{name}.jsonl", rows)
    rows, changes, baseline, alerts = run(DATA / "events.jsonl", DATA / "changes.jsonl", OUT)
    metrics = dict(before=score(baseline, labels), after=score(alerts, labels),
                   sources=dict(Counter(e["source"] for e in rows)))
    write(OUT / "metrics.json", json.dumps(metrics, indent=2))
    handover = report(alerts, rows, changes)
    write(OUT / "handover.md", handover)
    if args.sign:
        subprocess.run([sys.executable, "migration/demo.py", "output/handover.md",
                        "output/signatures", "--replace"], check=True)
    benchfile = OUT / "signatures/benchmark.json"
    bench = json.loads(benchfile.read_text(encoding="utf-8")) if benchfile.exists() else None
    if bench and bench["sha256"] != hashlib.sha256((OUT/"handover.md").read_bytes()).hexdigest():
        raise ValueError("보고서가 변경됐습니다. --sign 옵션으로 다시 서명하세요.")
    results = queries()
    write(OUT / "query-results.json", json.dumps(results, ensure_ascii=False, indent=2))
    waf_report = triage_waf(parse_waf_log(ROOT / "adapters/sample_waf.log"))
    write(OUT / "waf-triage.json", json.dumps(waf_report, ensure_ascii=False, indent=2))
    sigma_rules = load_sigma_rules(ROOT / "rules")
    ioc_report = extract_iocs(alerts, waf_report)
    write(OUT / "ioc-report.json", json.dumps(ioc_report, ensure_ascii=False, indent=2))
    soc_ops = dict(rules=sigma_rules, shift_routine=SHIFT_ROUTINE, waf=waf_report, iocs=ioc_report)
    payload = dict(rows=rows, changes=changes, alerts=alerts, baseline=baseline, labels=labels,
                   names=NAMES, metrics=metrics, report=handover, bench=bench, queries=results,
                   soc_ops=soc_ops)
    html = (UI / "index.html").read_text(encoding="utf-8")
    for key in ("style.css", "app.js"):
        html = html.replace("@@" + key + "@@", (UI / key).read_text(encoding="utf-8"))
    html = html.replace("@@DATA@@", json.dumps(payload, ensure_ascii=False,
                                               separators=(",", ":")).replace("<", "\\u003c"))
    write(ROOT / "Shiftlog.html", html)
    print(f"Shiftlog.html | {len(rows)} events | {len(alerts)} alerts | {metrics['after']}")


if __name__ == "__main__":
    main()
