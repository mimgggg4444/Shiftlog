"""WAF/웹 액세스 로그(Nginx Combined + XFF) 파서 및 1차 정·오탐 트리아지 분석기.

외부 패키지 없이 표준 라이브러리만 사용한다.
실무 관제 기준(HTTP 상태 코드, 응답 바이트 이상치, 이중 URL 인코딩 해제,
X-Forwarded-For 실 IP 추출, 차단 스캔 vs 침해 의심 연쇄 구분)을 구현한다.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
from statistics import median
import sys
from urllib.parse import unquote, unquote_plus

MAX_BYTES = 2 * 1024 * 1024
KST = timezone(timedelta(hours=9))

LOG_RE = re.compile(
    r'^(?P<remote>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+HTTP/[0-9.]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
    r'(?:\s+xff="(?P<xff>[^"]*)"\s+waf="(?P<waf>[^"]*)")?$'
)

TRUSTED_PROXIES = {"10.20.0.5", "10.20.0.6", "127.0.0.1"}

SQLI_RE = re.compile(
    r"(?i)(\bunion\b(?:/\*.*?\*/|\s)+\bselect\b|"
    r"'\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r"\binformation_schema\b|\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d+\s*\)|"
    r"--\s*$)"
)
TRAVERSAL_RE = re.compile(r"(?i)(\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini|/proc/self/environ)")
WEBSHELL_RE = re.compile(
    r"(?i)(/uploads/[^\s?]*\.(?:jsp|php|asp|aspx)|[?&](?:cmd|exec|shell)=|"
    r"\b(?:whoami|cat\s+/etc/passwd|powershell|bash\s+-c)\b)"
)
SCANNER_UA_RE = re.compile(r"(?i)(sqlmap|nikto|nuclei|wpscan|acunetix|dirbuster|masscan)")
BENIGN_DOC_PATHS = ("/help/search", "/docs/search", "/kb/search")


def decode_uri(uri: str, rounds: int = 2) -> str:
    """이중 URL 인코딩 우회를 복원한다. 쿼리 문자열의 + 공백 표기도 함께 정규화한다."""
    if "?" in uri:
        path, query = uri.split("?", 1)
    else:
        path, query = uri, None
    for _ in range(rounds):
        nxt_path = unquote(path)
        nxt_query = unquote_plus(query) if query is not None else None
        if nxt_path == path and nxt_query == query:
            break
        path, query = nxt_path, nxt_query
    return f"{path}?{query}" if query is not None else path


def resolve_client_ip(remote: str, xff: str | None) -> tuple[str, bool]:
    """신뢰 프록시 경유 시 X-Forwarded-For 첫 유효 IP를 추출한다."""
    remote_ip = str(ipaddress.ip_address(remote))
    if remote_ip in TRUSTED_PROXIES and xff and xff != "-":
        first = xff.split(",")[0].strip()
        return str(ipaddress.ip_address(first)), True
    return remote_ip, False


def _parse_ts(raw: str) -> str:
    dt = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    return dt.astimezone(KST).isoformat()


def parse_log(path: Path | str) -> list[dict]:
    """저장된 UTF-8 WAF/Nginx 액세스 로그를 검증·정규화한다."""
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError("WAF 로그 크기가 2 MiB 제한을 초과합니다.")
    lines = [ln.strip() for ln in raw.decode("utf-8-sig").splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        raise ValueError("분석할 WAF 로그 줄이 없습니다.")

    events = []
    for idx, line in enumerate(lines, 1):
        m = LOG_RE.match(line)
        if not m:
            raise ValueError(f"{idx}번째 줄의 WAF 로그 형식이 올바르지 않습니다.")
        client_ip, via_proxy = resolve_client_ip(m.group("remote"), m.group("xff"))
        uri = m.group("uri")
        decoded = decode_uri(uri)
        path_only = decoded.split("?", 1)[0]
        events.append({
            "id": f"WAF-{idx:04d}",
            "ts": _parse_ts(m.group("ts")),
            "client_ip": client_ip,
            "proxy_ip": m.group("remote") if via_proxy else "",
            "method": m.group("method"),
            "uri": uri,
            "decoded_uri": decoded,
            "path": path_only,
            "status": int(m.group("status")),
            "bytes": int(m.group("bytes")),
            "ua": m.group("ua"),
            "waf_action": m.group("waf") or "ALLOW",
        })
    return events


def _classify(ev: dict) -> tuple[str, str, str] | None:
    """공격 유형과 MITRE ATT&CK 기법을 분류한다."""
    decoded = ev["decoded_uri"]
    if WEBSHELL_RE.search(decoded):
        return ("W03", "웹쉘·원격명령 실행 의심", "T1505.003")
    if TRAVERSAL_RE.search(decoded):
        return ("W02", "경로 탐색(LFI) 시도", "T1190")
    if SQLI_RE.search(decoded):
        return ("W01", "SQL 인젝션 시도", "T1190")
    if SCANNER_UA_RE.search(ev["ua"]):
        return ("W04", "자동화 취약점 스캔", "T1595.002")
    return None


def triage(events: list[dict]) -> dict:
    """정상 응답 기준선과 상태 코드·연쇄 행위를 결합해 정·오탐 1차 판정을 산출한다."""
    normal_sizes: dict[str, list[int]] = defaultdict(list)
    for ev in events:
        if ev["status"] == 200 and _classify(ev) is None:
            normal_sizes[ev["path"]].append(ev["bytes"])
    global_normal = [b for sizes in normal_sizes.values() for b in sizes]
    global_med = median(global_normal) if global_normal else 1500

    findings = []
    ip_attack_rules: dict[str, set[str]] = defaultdict(set)

    for ev in events:
        hit = _classify(ev)
        if not hit:
            continue
        rule, title, mitre = hit
        path = ev["path"]
        base_bytes = median(normal_sizes[path]) if normal_sizes[path] else global_med
        ratio = round(ev["bytes"] / max(base_bytes, 1), 1)
        is_benign_doc = path in BENIGN_DOC_PATHS and not SCANNER_UA_RE.search(ev["ua"])

        if is_benign_doc and ev["status"] == 200 and ratio < 2.5 and rule == "W01":
            verdict = "오탐 가능"
            severity = "P3"
            reason = (
                f"도움말 검색 경로({path})의 일반 텍스트 검색어로 응답 크기({ev['bytes']:,} B)가 "
                f"정상 기준({int(base_bytes):,} B) 범위입니다. 문자열 일치만으로 차단하지 않고 예외 조건을 검토합니다."
            )
            next_step = "검색 파라미터 화이트리스트 또는 컨텍스트 기반 WAF 예외 검토"
        elif ev["status"] in (400, 403, 404, 406) or ev["waf_action"].upper() == "BLOCK":
            verdict = "차단·실패"
            severity = "P2" if rule in ("W01", "W02", "W03") else "P3"
            reason = (
                f"HTTP {ev['status']} ({ev['waf_action']}) 응답으로 즉시 실행 증거는 없습니다. "
                "단, 같은 IP의 후속 우회(HTTP 200) 여부를 반드시 상관분석합니다."
            )
            next_step = "동일 IP의 200 OK 응답 및 타 URI 접근 이력 조회 후 반복 시 차단 검토"
        elif ev["status"] == 200:
            verdict = "침해 의심"
            severity = "P1"
            if rule == "W01" and ratio >= 3.0:
                reason = (
                    f"WAF 미차단 상태에서 SQLi 페이로드가 HTTP 200으로 응답했고 응답 크기({ev['bytes']:,} B)가 "
                    f"정상 중앙값({int(base_bytes):,} B) 대비 {ratio}배 급증했습니다. DB 데이터 노출 가능성을 즉시 확인합니다."
                )
            elif rule == "W03":
                reason = (
                    f"업로드 경로/명령 파라미터({ev['decoded_uri']})에 HTTP 200 응답이 발생했습니다. "
                    "웹쉘 업로드 및 원격 명령 실행(RCE) 의심으로 즉시 2차 분석에 에스컬레이션합니다."
                )
            else:
                reason = (
                    f"공격 페이로드({title})에 HTTP 200({ev['bytes']:,} B) 응답이 반환됐습니다. "
                    "실제 파일/데이터 반환 여부를 웹 서버 원문 응답과 애플리케이션 로그로 확인합니다."
                )
            next_step = "웹·DB 감사 로그 및 패킷 원문 보존, 해당 URI/계정 접근 범위 확인 후 승인 거쳐 차단·격리"
        else:
            verdict = "추가 확인"
            severity = "P2"
            reason = f"비정상 상태 코드 HTTP {ev['status']} 응답이 관측됐습니다. 서버 오류 및 후속 요청을 확인합니다."
            next_step = "애플리케이션 에러 로그와 동일 IP 후속 요청 확인"

        ip_attack_rules[ev["client_ip"]].add(rule)
        findings.append({
            "id": ev["id"],
            "ts": ev["ts"],
            "rule": rule,
            "title": title,
            "mitre": mitre,
            "severity": severity,
            "verdict": verdict,
            "client_ip": ev["client_ip"],
            "proxy_ip": ev["proxy_ip"],
            "method": ev["method"],
            "path": path,
            "decoded_uri": ev["decoded_uri"],
            "status": ev["status"],
            "bytes": ev["bytes"],
            "baseline_bytes": int(base_bytes),
            "size_ratio": ratio,
            "waf_action": ev["waf_action"],
            "ua": ev["ua"],
            "reason": reason,
            "next_step": next_step,
        })

    chains = []
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_ip[f["client_ip"]].append(f)
    for ip, items in by_ip.items():
        p1_items = [x for x in items if x["severity"] == "P1"]
        if len(p1_items) >= 2:
            chains.append({
                "client_ip": ip,
                "rules": sorted({x["rule"] for x in items}),
                "mitre": sorted({x["mitre"] for x in items}),
                "event_ids": [x["id"] for x in items],
                "p1_count": len(p1_items),
                "summary": (
                    f"{ip}에서 초기 WAF 차단 후 우회 SQLi(200 OK)·경로 탐색·웹쉘 호출까지 "
                    f"총 {len(items)}건(P1 {len(p1_items)}건)의 연속 공격이 관측됐습니다."
                ),
            })

    summary = {
        "total_requests": len(events),
        "total_findings": len(findings),
        "p1_suspected": sum(1 for f in findings if f["verdict"] == "침해 의심"),
        "blocked_or_failed": sum(1 for f in findings if f["verdict"] == "차단·실패"),
        "false_positive_candidates": sum(1 for f in findings if f["verdict"] == "오탐 가능"),
        "chained_ips": len(chains),
    }
    return {"summary": summary, "chains": chains, "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path, help="Nginx/WAF 액세스 로그 경로")
    args = parser.parse_args()
    report = triage(parse_log(args.logfile))
    sys.stdout.buffer.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
