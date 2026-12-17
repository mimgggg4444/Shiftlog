"""가상 기업의 한 교대분 로그, 변경 승인 대장, 사후 평가용 정답을 만든다.

정답은 시나리오에 설정한 사후 확인 결과다. 이벤트 필드나 승인 대장에
정답을 넣지 않으며 탐지 코드도 호출하지 않는다. 모든 시각은 한국 시각이다.
"""

from datetime import datetime, timedelta
from random import Random


def _time(clock, offset=0):
    start = datetime.fromisoformat(f"2026-11-18T{clock}+09:00")
    return (start + timedelta(seconds=offset)).isoformat()


def generate():
    rows, changes, truth = [], [], []

    def event(at, source, action, user, ip, host, *, actor=None, detail="", offset=0):
        if not detail:
            detail = {
                ("Windows", "login_ok"): "4624 · 네트워크 로그온 성공 (유형 3)",
                ("Windows", "login_fail"): "4625 · 네트워크 로그온 실패 (유형 3)",
                ("VPN", "login_ok"): "사용자 인증 완료 · VPN 세션 시작",
                ("VPN", "login_fail"): "사용자 인증 실패 · 자격 증명 불일치",
                ("IAM", "login_ok"): "업무 포털 SSO 인증 성공",
                ("IAM", "mfa_reset"): "다중 인증 수단 초기화",
            }[source, action]
        row = dict(ts=_time(at, offset), source=source, action=action, user=user,
                   ip=ip, host=host, actor=actor or user, detail=detail)
        rows.append(row)
        return row

    def label(rule, trigger, positive, reason):
        # 정렬 후 부여하는 원본 ID를 참조하기 위해 이벤트 객체를 잠시 보관한다.
        truth.append((rule, trigger, positive, reason))

    def change(ticket, start, end, user, actor, ip, action):
        changes.append(dict(ticket=ticket, start=_time(start), end=_time(end),
                            user=user, actor=actor, host="iam-01", ip=ip, action=action))

    # 280명의 출근, 업무 시스템 재인증, 오후 파일 서버 이용 기록.
    # 시나리오와 출발지 대역 또는 계정명을 분리해 우연한 상관관계를 피한다.
    rng = Random(20261118)
    for n in range(280):
        user = f"staff{n + 1:03d}"
        ip = f"10.24.{1 + n // 200}.{1 + n % 200}"
        arrival = rng.randrange(60, 5400)
        if n % 5 == 0:
            event("09:00", "VPN", "login_ok", user, f"192.0.2.{100 + n // 5}",
                  "vpn-gw-01", offset=arrival - 45)
        elif n % 7 == 0:
            event("09:00", "Windows", "login_fail", user, ip, "fs-01", offset=arrival - 18)
        else:
            event("09:00", "IAM", "login_ok", user, ip, "iam-01", offset=arrival - 30)
        event("09:00", "Windows", "login_ok", user, ip, "fs-01", offset=arrival)
        event("10:30", "IAM", "login_ok", user, ip, "iam-01", offset=rng.randrange(12600))
        event("14:00", "Windows", "login_ok", user, ip, rng.choice(("erp-01", "fs-02")),
              offset=rng.randrange(14400))

    # 일부 계정의 이전 활동. 분석자는 같은 계정으로 다른 시각의 접속을 조회할 수 있다.
    for at, user, ip in [
        ("09:04:12", "min.choi", "10.21.4.28"),
        ("09:14:23", "seo.han", "10.21.3.15"),
        ("09:24:51", "yuna.kim", "10.21.4.11"),
        ("09:47:58", "su.lim", "10.21.8.13"),
        ("10:36:24", "jun.lee", "10.21.5.31"),
        ("13:05:18", "min.choi", "10.21.4.28"),
        ("14:41:54", "jun.lee", "10.21.5.31"),
        ("15:06:11", "seo.han", "10.21.3.15"),
    ]:
        event(at, "Windows", "login_ok", user, ip, "fs-01")

    # R01 · 실패 횟수가 기준보다 하나 적은 사례도 별도 정답으로 남긴다.
    def retries(at, user, ip, source, host, count, positive, reason):
        for n in range(count):
            event(at, source, "login_fail", user, ip, host, offset=n * 36)
        success = event(at, source, "login_ok", user, ip, host, offset=count * 36 + 12)
        label("R01", success, positive, reason)

    retries("09:15:13", "hj.park", "192.0.2.15", "VPN", "vpn-gw-01", 5, False,
            "비밀번호 변경 후 이전 암호로 재시도했다. 본인과 등록 기기를 확인했다.")
    retries("10:04:38", "ops.batch", "10.40.6.21", "Windows", "erp-01", 6, True,
            "운영팀이 배치 실행을 부인했고 해당 단말의 무단 접속을 확인했다.")
    retries("11:10:08", "seo.han", "203.0.113.44", "VPN", "vpn-gw-01", 5, True,
            "계정 소유자가 접속을 부인했고 VPN 세션 조사에서 무단 사용을 확인했다.")
    retries("13:28:31", "ji.cha", "203.0.113.22", "VPN", "vpn-gw-01", 4, True,
            "소유자가 신고한 무단 접속이다. 성공 전 실패가 네 건이라 횟수 기준에 못 미친다.")
    retries("14:32:13", "ar.kang", "10.40.8.13", "Windows", "fs-02", 7, True,
            "단말 조사에서 해당 계정의 비인가 파일 서버 접속을 확인했다.")
    retries("16:16:01", "jun.lee", "198.51.100.42", "VPN", "vpn-gw-01", 5, True,
            "퇴근한 사용자가 접속을 부인했고 등록되지 않은 기기의 세션을 확인했다.")

    # R02 · 공용 출구를 이용한 정상 사용자들의 동시 실패도 포함한다.
    def shared_ip(at, ip, first, positive, reason):
        for n, offset in enumerate((0, 31, 74, 116, 172, 223)):
            failure = event(at, "VPN", "login_fail", f"staff{first + n:03d}",
                            ip, "vpn-gw-01", offset=offset)
        label("R02", failure, positive, reason)

    shared_ip("09:38:15", "198.51.100.63", 82, True,
              "계정 소유자 여섯 명 모두 시도하지 않은 비인가 인증 요청으로 확인됐다.")
    shared_ip("12:51:47", "192.0.2.72", 163, False,
              "지사 공용 NAT 주소다. VPN 설정 변경 직후 여섯 사용자의 인증이 실패했다.")
    shared_ip("16:54:19", "203.0.113.59", 211, True,
              "미등록 외부 단말의 다계정 인증 시도를 확인했다. 성공 여부는 별도 조사 대상이다.")

    # R03 · 승인 3건, 미승인 3건. 만료된 승인과 행위자가 다른 승인도 대조한다.
    def grant(at, user, actor, ip, role, positive, reason):
        row = event(at, "IAM", "priv_grant", user, ip, "iam-01", actor=actor,
                    detail=f"관리 역할 부여 · {role}")
        label("R03", row, positive, reason)

    grant("09:29:15", "dev.oh", "admin.01", "10.21.9.11", "배포 관리자", False,
          "배포 작업에 필요한 역할로 변경 대장 CHG-1811과 일치한다.")
    grant("10:59:27", "yuna.kim", "ops.temp", "10.40.7.85", "재무 관리자", True,
          "재무팀에서 요청하지 않은 권한 부여로 확인됐다.")
    grant("11:58:10", "jae.bae", "admin.02", "10.21.9.12", "백업 관리자", False,
          "백업 담당자 교대 작업이다. CHG-1813에서 작업 범위를 확인했다.")
    grant("14:16:52", "ha.ryu", "admin.01", "10.21.9.11", "배포 관리자", False,
          "변경 대장 CHG-1815에 따라 배포 담당자의 역할을 추가했다.")
    grant("15:31:08", "si.na", "ops.temp", "10.40.7.85", "백업 관리자", True,
          "CHG-1816의 승인 시각이 지났다. 담당자가 연장 요청이나 승인이 없었음을 확인했다.")
    grant("17:46:52", "min.choi", "svc.sync", "203.0.113.87", "클라우드 관리자", True,
          "CHG-1817의 승인 행위자는 admin.02다. 서비스 계정의 별도 권한 부여는 승인되지 않았다.")

    # R04 · 변경 대조 기준은 VPN 접속이 아닌 인증 수단 초기화 이벤트다.
    def reset(at, login, user, actor, ip, positive, reason):
        event(at, "IAM", "mfa_reset", user, ip, "iam-01", actor=actor)
        success = event(login, "VPN", "login_ok", user, ip, "vpn-gw-01")
        label("R04", success, positive, reason)

    reset("10:21:17", "10:31:04", "da.ko", "da.ko", "192.0.2.54", False,
          "CHG-1812로 사전 승인한 휴대전화 교체 후 본인이 접속했다.")
    reset("11:18:35", "11:27:43", "su.lim", "su.lim", "198.51.100.91", True,
          "본인이 요청하지 않은 인증 수단 초기화와 VPN 접속을 사후 확인했다.")
    reset("13:38:09", "13:48:11", "ye.jo", "ye.jo", "192.0.2.55", False,
          "CHG-1814에 따라 인증 앱을 재등록했다. 사용자 본인이 접속을 확인했다.")
    reset("14:31:06", "15:02:06", "yu.hong", "yu.hong", "203.0.113.29", True,
          "무단 접속으로 확인됐다. 초기화와 VPN 접속 간격이 31분으로 상관분석 범위를 벗어난다.")
    reset("17:34:06", "17:42:18", "min.choi", "min.choi", "203.0.113.87", True,
          "본인이 초기화와 접속을 모두 부인했다. 같은 IP에서 이어진 관리자 역할 변경도 조사했다.")

    change("CHG-1811", "09:20", "09:45", "dev.oh", "admin.01", "10.21.9.11", "priv_grant")
    change("CHG-1812", "10:15", "10:25", "da.ko", "da.ko", "192.0.2.54", "mfa_reset")
    change("CHG-1813", "11:50", "12:10", "jae.bae", "admin.02", "10.21.9.12", "priv_grant")
    change("CHG-1814", "13:30", "14:00", "ye.jo", "ye.jo", "192.0.2.55", "mfa_reset")
    change("CHG-1815", "14:00", "14:30", "ha.ryu", "admin.01", "10.21.9.11", "priv_grant")
    change("CHG-1816", "15:00", "15:30", "si.na", "ops.temp", "10.40.7.85", "priv_grant")
    change("CHG-1817", "17:40", "17:55", "min.choi", "admin.02", "203.0.113.87", "priv_grant")

    rows.sort(key=lambda row: row["ts"])
    for n, row in enumerate(rows, start=1):
        row["id"] = f"E{n:04d}"
    labels = [dict(rule=rule, trigger=row["id"], positive=positive, reason=reason)
              for rule, row, positive, reason in truth]
    labels.sort(key=lambda item: item["trigger"])
    return rows, changes, labels
