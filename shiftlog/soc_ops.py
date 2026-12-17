"""실무 보안관제(SOC) 운영 카탈로그: Sigma 룰 검증, MITRE ATT&CK, SIEM 쿼리(SPL/KQL), SOP, IoC 디팽."""

from __future__ import annotations

from collections import defaultdict
import ipaddress
from pathlib import Path
import re

REQUIRED_SIGMA_KEYS = ("title", "id", "status", "description", "tags", "logsource", "detection", "level")
MITRE_TAG_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")

RULE_CATALOG = [
    {
        "code": "R01",
        "name": "반복 실패 후 로그인",
        "severity": "P1",
        "sla": "15분 내 1차 판정 및 전파",
        "sigma_file": "r01_brute_force_success.yml",
        "tactic": "Credential Access / Initial Access",
        "techniques": ["T1110.001", "T1078"],
        "splunk_spl": (
            'index=auth action IN ("login_fail","login_ok")\n'
            '| sort 0 _time\n'
            '| streamstats count(eval(action="login_fail")) AS fails reset_after="("action=\\"login_ok\\"")" '
            'time_window=10m by user, src_ip, host\n'
            '| where action="login_ok" AND fails>=5'
        ),
        "elastic_kql": (
            'event.category: "authentication" AND event.action: ("login_fail" OR "login_ok")\n'
            '/* EQL sequence by user.name, source.ip, host.name with maxspan=10m: 5x fail -> 1x ok */'
        ),
        "sop_steps": [
            "원문 이벤트(Windows 4625/4624 또는 VPN 세션 ID)와 실패 시각·출발지 IP를 보존한다.",
            "비밀번호 변경 이력 및 등록 단말(EDR/MDM) 일치 여부를 조회해 정상 재시도(오탐)를 분리한다.",
            "성공 직후 파일 서버·IAM·민감 DB 접근 여부를 30분 창으로 피벗 조회한다.",
            "본인 확인 실패 시 책임자 승인 후 세션 강제 종료 및 비밀번호 재설정을 요청한다.",
        ],
    },
    {
        "code": "R02",
        "name": "다계정 인증 실패",
        "severity": "P2",
        "sla": "30분 내 공용 NAT 여부 및 후속 성공 확인",
        "sigma_file": "r02_password_spray.yml",
        "tactic": "Credential Access",
        "techniques": ["T1110.003"],
        "splunk_spl": (
            'index=auth action="login_fail"\n'
            '| bin _time span=5m\n'
            '| stats count AS failures dc(user) AS accounts values(user) AS users by _time, src_ip\n'
            '| where accounts>=6'
        ),
        "elastic_kql": (
            'event.action: "login_fail" | Threshold alert: cardinality(user.name) >= 6 group by source.ip over 5m'
        ),
        "sop_steps": [
            "출발지 IP가 지사 공용 NAT, 사내 프록시, 협력사 고정 IP인지 자산 대장에서 먼저 확인한다.",
            "동일 IP에서 단 1건이라도 성공(login_ok)한 계정이 있는지 교차 조회한다.",
            "공용 NAT 설정 오류라면 오차단을 피하고 운영팀에 공지·설정 이력을 확인한다.",
            "외부 미등록 IP의 스캔·스프레이로 확인되면 임계치 초과 근거를 첨부해 방화벽 차단을 요청한다.",
        ],
    },
    {
        "code": "R03",
        "name": "관리자 권한 부여",
        "severity": "P2",
        "sla": "30분 내 변경 승인서 전 항목 대조",
        "sigma_file": "r03_unapproved_priv_grant.yml",
        "tactic": "Persistence / Privilege Escalation",
        "techniques": ["T1098.003"],
        "splunk_spl": (
            'index=iam action="priv_grant"\n'
            '| lookup change_approvals.csv user actor host action src_ip OUTPUT ticket start end\n'
            '| where isnull(ticket) OR _time < strptime(start,"%Y-%m-%dT%H:%M:%S%z") '
            'OR _time > strptime(end,"%Y-%m-%dT%H:%M:%S%z")'
        ),
        "elastic_kql": (
            'event.dataset: "iam.audit" AND event.action: "priv_grant" AND NOT change.approved: true'
        ),
        "sop_steps": [
            "승인 번호 유무만 보지 말고 대상·작업자·호스트·IP·유효 기간 5개 항목을 모두 대조한다.",
            "작업자 불일치(예: admin.02 승인 vs svc.sync 실행)나 시간 만료 시 자동 종결하지 않는다.",
            "IAM 담당자에게 위임 근거·배치 실행 이력을 요청하고 부여된 역할의 실제 사용 로그를 확인한다.",
            "비인가 변경 확인 시 업무 영향 검토와 책임자 승인 후 즉시 권한 회수를 요청한다.",
        ],
    },
    {
        "code": "R04",
        "name": "MFA 초기화 후 VPN 접속",
        "severity": "P1",
        "sla": "15분 내 본인 확인 및 2차 분석 전파",
        "sigma_file": "r04_mfa_reset_vpn_login.yml",
        "tactic": "Credential Access / Defense Evasion / Initial Access",
        "techniques": ["T1556", "T1133"],
        "splunk_spl": (
            'index=iam OR index=vpn (action="mfa_reset" OR (source="VPN" action="login_ok"))\n'
            '| transaction user, src_ip startswith=(action="mfa_reset") endswith=(action="login_ok") maxspan=30m\n'
            '| where eventcount>=2'
        ),
        "elastic_kql": (
            '/* EQL sequence by user.name, source.ip with maxspan=30m: '
            '[iam where action=="mfa_reset"] [vpn where action=="login_ok"] */'
        ),
        "sop_steps": [
            "초기화 이벤트와 VPN 접속 원문, 승인 대장 버전, VPN 세션 식별자를 즉시 보존한다.",
            "계정 소유자에게 기존 이메일·메신저가 아닌 별도 연락망(유선/문자)으로 본인 여부를 확인한다.",
            "같은 계정·IP의 후속 권한 변경(R03)이나 내부망 수평 이동 이력을 한 사건으로 묶어 분석한다.",
            "본인 부인 또는 연락 두절 지속 시 당직 책임자 승인 후 VPN 세션 종료 및 계정 잠금을 요청한다.",
        ],
    },
    {
        "code": "W01",
        "name": "WAF 우회 SQL 인젝션 (HTTP 200 응답 이상)",
        "severity": "P1",
        "sla": "15분 내 응답 바이트·DB 로그 대조 및 전파",
        "sigma_file": "w01_sqli_response_anomaly.yml",
        "tactic": "Initial Access",
        "techniques": ["T1190"],
        "splunk_spl": (
            'index=waf http_status=200\n'
            '| eval decoded=urldecode(urldecode(uri))\n'
            '| where match(decoded,"(?i)(union.+select|information_schema|sleep\\()") AND NOT match(uri_path,"^/(help|docs)/search")\n'
            '| eventstats median(bytes_out) AS base_bytes by uri_path\n'
            '| where bytes_out > base_bytes * 3'
        ),
        "elastic_kql": (
            'event.dataset: "nginx.access" AND http.response.status_code: 200 AND '
            'url.original: (*UNION*SELECT* OR *information_schema*) AND NOT url.path: "/help/search"'
        ),
        "sop_steps": [
            "프록시 IP가 아닌 X-Forwarded-For 기반 실 출발지 IP와 이중 URL 디코딩 원문을 확인한다.",
            "HTTP 상태 코드(403 차단 vs 200 성공)와 정상 기준 대비 응답 바이트 급증 여부를 비교한다.",
            "같은 IP의 후속 경로 탐색(W02)이나 업로드 경로 실행(W03) 연쇄 여부를 즉시 조회한다.",
            "실제 DB 조회·노출 정황 확인 시 웹·DB 감사 로그를 보존하고 WAF 정책 보강 및 IP 차단을 요청한다.",
        ],
    },
    {
        "code": "W03",
        "name": "웹쉘·원격명령 실행 의심 (HTTP 200)",
        "severity": "P1",
        "sla": "즉시 2차 분석·침해대응(CERT) 에스컬레이션",
        "sigma_file": "w02_webshell_rce_chain.yml",
        "tactic": "Persistence / Execution",
        "techniques": ["T1505.003", "T1059"],
        "splunk_spl": (
            'index=waf http_status=200\n'
            '| eval decoded=urldecode(urldecode(uri))\n'
            '| where match(decoded,"(?i)(/uploads/[^?]+\\.(jsp|php|aspx)|[?&](cmd|exec|shell)=)")'
        ),
        "elastic_kql": (
            'event.dataset: "nginx.access" AND http.response.status_code: 200 AND '
            '(url.path: /uploads/*.jsp OR url.path: /uploads/*.php OR url.query: *cmd=*)'
        ),
        "sop_steps": [
            "해당 URI의 POST 본문, 업로드 파일 생성 시각·해시, 웹 서버 프로세스(EDR) 자식 프로세스를 보존한다.",
            "서버를 임의로 재부팅하거나 파일을 즉시 삭제하지 말고 포렌식 보존 후 격리 여부를 결정한다.",
            "동일 공격 IP의 선행 침투 경로(SQLi·파일 업로드 취약점)를 역추적해 재침입 경로를 차단한다.",
            "침해대응(CERT) 및 서비스 담당자에게 즉시 유선 전파하고 15분 단위로 중간 보고한다.",
        ],
    },
]

SHIFT_ROUTINE = [
    {
        "phase": "교대 시작 · 15분",
        "items": [
            "이전 교대 인수인계 문서(handover.md)와 미종결 P1/P2 티켓, 서명 무결성 확인",
            "로그 수집 지연(Windows/IAM/VPN/WAF) 및 금일 승인된 변경 작업 대장(CHG) 확인",
            "공용 NAT·정기 취약점 점검·배포 일정 등 예정된 오탐 유발 작업 사전 파악",
        ],
    },
    {
        "phase": "근무 중 · 상시 트리아지",
        "items": [
            "P1 경보 15분 내 1차 판정: 원문 보존 → 승인 대조 → 계정·IP 피벗 → 사실/가설 분리",
            "WAF 경보는 403/404 차단 스캔과 200 OK 응답 이상치·연쇄 공격을 구분해 우선순위 산정",
            "차단·계정 잠금 전 3원칙 확인: ① 공용 IP 여부 ② 업무 영향·승인권자 ③ 원문 증적 선(先)보존",
        ],
    },
    {
        "phase": "교대 종료 · 15분",
        "items": [
            "미판정·진행 중 사건에 확인된 사실, 미확인 범위, 담당자, 다음 재보고 시각을 명시",
            "추출한 IoC는 반드시 디팽(203[.]0[.]113[.]87) 처리해 티켓·보고서에 첨부",
            "교대 인수인계 보고서를 확정하고 승인된 정책(Dual/ML-DSA)으로 무결성 서명·검증",
        ],
    },
]


def defang_ip(ip: str) -> str:
    """보고서·티켓 공유 시 오클릭을 막기 위해 IP를 디팽(Defang)한다."""
    return ip.replace(".", "[.]") if "." in ip else ip.replace(":", "[:]")


def defang_uri(uri: str) -> str:
    """URI·URL 문자열을 안전한 공유 형식으로 디팽한다."""
    return uri.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def classify_ip_scope(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if any(addr in ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")):
        return "문서·실습용 외부 대역 (RFC 5737)"
    if any(addr in ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        return "사내 사설망 (RFC 1918)"
    if addr.is_private:
        return "비공인·예약 대역"
    return "외부 공인 IP"


def load_sigma_rules(rules_dir: Path | str) -> list[dict]:
    """rules/ 디렉터리의 Sigma YAML 파일을 표준 라이브러리만으로 읽고 필수 키와 MITRE 태그를 검증한다."""
    base = Path(rules_dir)
    loaded = []
    for meta in RULE_CATALOG:
        path = base / meta["sigma_file"]
        if not path.exists():
            raise FileNotFoundError(f"Sigma 룰 파일이 없습니다: {path}")
        text = path.read_text(encoding="utf-8")
        present_keys = set(re.findall(r"^([a-z_]+):", text, flags=re.MULTILINE))
        missing = [k for k in REQUIRED_SIGMA_KEYS if k not in present_keys]
        if missing:
            raise ValueError(f"{path.name}에 필수 Sigma 필드가 누락됐습니다: {missing}")
        tags = re.findall(r"^\s*-\s*(attack\.\S+)\s*$", text, flags=re.MULTILINE)
        mitre_ids = sorted({t.split(".", 1)[1].upper() for t in tags if MITRE_TAG_RE.match(t)})
        if not mitre_ids:
            raise ValueError(f"{path.name}에 유효한 MITRE ATT&CK 기법 태그가 없습니다.")
        loaded.append({
            **meta,
            "sigma_yaml": text.strip(),
            "sigma_mitre": mitre_ids,
        })
    return loaded


def extract_iocs(alerts: list[dict], waf_report: dict | None = None) -> dict:
    """Shiftlog 경보와 WAF 트리아지 결과에서 디팽된 IoC 목록과 긴급 전파 초안을 생성한다."""
    by_ip: dict[str, dict] = defaultdict(lambda: {
        "rules": set(), "mitre": set(), "accounts": set(), "hosts": set(),
        "severities": set(), "sources": set(), "events": [],
    })
    mitre_by_rule = {m["code"]: m["techniques"] for m in RULE_CATALOG}

    for a in alerts:
        bucket = by_ip[a["ip"]]
        bucket["rules"].add(a["rule"])
        bucket["mitre"].update(mitre_by_rule.get(a["rule"], ()))
        if a["rule"] != "R02":
            bucket["accounts"].add(a["user"])
        bucket["hosts"].add(a["host"])
        bucket["severities"].add(a["severity"])
        bucket["sources"].add("Shiftlog")
        bucket["events"].append(a["id"])

    if waf_report:
        for f in waf_report.get("findings", []):
            if f["verdict"] == "오탐 가능":
                continue
            bucket = by_ip[f["client_ip"]]
            bucket["rules"].add(f["rule"])
            bucket["mitre"].add(f["mitre"])
            bucket["hosts"].add("web-gw-01")
            bucket["severities"].add(f["severity"])
            bucket["sources"].add("WAF")
            bucket["events"].append(f["id"])

    indicators = []
    for ip, info in by_ip.items():
        top_sev = "P1" if "P1" in info["severities"] else ("P2" if "P2" in info["severities"] else "P3")
        indicators.append({
            "ip": ip,
            "defanged_ip": defang_ip(ip),
            "scope": classify_ip_scope(ip),
            "priority": top_sev,
            "sources": sorted(info["sources"]),
            "rules": sorted(info["rules"]),
            "mitre": sorted(info["mitre"]),
            "accounts": sorted(info["accounts"]),
            "hosts": sorted(info["hosts"]),
            "event_count": len(info["events"]),
            "sample_events": info["events"][:5],
        })
    indicators.sort(key=lambda x: ({"P1": 0, "P2": 1, "P3": 2}[x["priority"]], -x["event_count"], x["ip"]))

    escalation_template = (
        "[긴급 · P1 2차 분석 요청] 2026-11-18 18:00 KST | 주간 관제\n"
        "- 사건 1 (IAM/VPN): min.choi · 출발지 203[.]0[.]113[.]87 · E1159(MFA 초기화) → E1170(VPN 성공) → E1176(관리자 부여, CHG-1817 작업자 불일치 admin.02≠svc.sync)\n"
        "- 사건 2 (WAF/Web): 출발지 203[.]0[.]113[.]94 · WAF-0008(403 차단) → WAF-0009(SQLi 200 OK, 28,450 B) → WAF-0010(LFI 200 OK) → WAF-0011(웹쉘 cmd=id 200 OK)\n"
        "- 선조치: 원문 로그·승인서 버전 보존 완료 / 본인 확인 및 서비스 영향 검토 후 승인 거쳐 세션 종료·차단 요청 예정\n"
        "- 미확인: 데이터 열람·반출 여부 및 내부 추가 확산 범위 (18:15 KST 중간 재보고 예정)"
    )

    return {
        "indicators": indicators,
        "p1_count": sum(1 for i in indicators if i["priority"] == "P1"),
        "escalation_template": escalation_template,
        "pre_block_checks": [
            "공용 NAT·지사 출구·협력사 고정 IP·헬스체크/정상 스케줄러 여부 자산 대장 대조",
            "원본 로그, 세션 식별자, 변경 승인서 버전, 웹 응답 바이트 등 포렌식 증적 선(先)보존",
            "서비스 중단 영향도 검토 및 당직 책임자·시스템 소유자 승인 기록 확보 후 차단·격리 요청",
        ],
    }
