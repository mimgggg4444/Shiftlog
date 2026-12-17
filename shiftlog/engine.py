"""정규화된 인증·권한 이벤트에 적용하는 오프라인 상관분석 규칙."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone


ACCOUNT_WINDOW = timedelta(minutes=10)
SPRAY_WINDOW = timedelta(minutes=5)
SPRAY_COOLDOWN = timedelta(minutes=15)
RESET_WINDOW = timedelta(minutes=30)
MATCH_FIELDS = ("user", "actor", "host", "action", "ip")


def _instant(value: str) -> datetime:
    """시간대 없는 시각은 추정하지 않는다. Python 3.10에서도 Z 표기를 지원한다."""
    if not isinstance(value, str):
        raise ValueError("시각은 ISO 8601 문자열이어야 합니다.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        if parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"시간대가 포함된 ISO 8601 시각이 필요합니다. 입력값 {value!r}") from exc


def _match_key(row):
    return tuple(row.get(field) for field in MATCH_FIELDS)


def _change_index(changes):
    """예외를 좁게 적용하기 위해 모든 키와 유효 기간을 요구한다."""
    index = defaultdict(list)
    for change in changes:
        key = _match_key(change)
        ticket = change.get("ticket")
        if not all(isinstance(v, str) and v.strip() for v in (*key, ticket)):
            raise ValueError("변경 승인 번호와 매칭 필드는 비워 둘 수 없습니다.")
        start = _instant(change.get("start"))
        end = _instant(change.get("end"))
        if start > end:
            raise ValueError(f"{ticket} 변경 종료 시각이 시작 시각보다 이릅니다.")
        index[key].append((start, end, ticket))
    return index


def analyze(rows: list[dict], changes: list[dict], tuned: bool = True) -> list[dict]:
    """경보를 최신순으로 반환한다. 동일 시각의 이벤트는 입력 순서대로 처리한다.

    시간 범위 양 끝은 포함한다. tuned=False이면 승인과 일치한 경보도
    ticket 필드와 함께 반환한다. 분석에 시나리오 정답을 사용하지 않는다.
    """
    approvals = _change_index(changes)
    events = []
    seen = set()
    for row in rows:
        event_id = row.get("id")
        if not isinstance(event_id, str) or not event_id.strip() or event_id in seen:
            raise ValueError(f"이벤트 ID가 비었거나 중복되었습니다. 입력값 {event_id!r}")
        seen.add(event_id)
        events.append((_instant(row.get("ts")), row))
    events.sort(key=lambda pair: pair[0])

    failures = defaultdict(deque)
    by_ip = defaultdict(deque)
    user_counts = defaultdict(Counter)
    last_spray = {}
    last_reset = {}
    alerts = []

    def approval(event, at):
        for start, end, ticket in approvals.get(_match_key(event), ()):
            if start <= at <= end:
                return ticket
        return ""

    def emit(rule, trigger, prior_ids, ticket=""):
        if tuned and ticket:
            return
        alerts.append({
            "id": f"{rule}-{trigger['id']}",
            "rule": rule,
            "severity": "P1" if rule in ("R01", "R04") else "P2",
            "ts": trigger["ts"],
            "user": trigger["user"],
            "ip": trigger["ip"],
            "host": trigger["host"],
            "evidence": [*prior_ids, trigger["id"]],
            "ticket": ticket,
        })

    for now, row in events:
        action = row["action"]
        user, ip, host = row["user"], row["ip"], row["host"]
        account = (user, ip, host)

        if action == "login_fail":
            recent = failures[account]
            while recent and now - recent[0][0] > ACCOUNT_WINDOW:
                recent.popleft()
            recent.append((now, row["id"]))

            # R02. 동일 계정의 여러 실패를 한 계정으로 세되 원본 증거는 모두 남긴다.
            window, counts = by_ip[ip], user_counts[ip]
            while window and now - window[0][0] > SPRAY_WINDOW:
                _, old_user, _ = window.popleft()
                counts[old_user] -= 1
                if not counts[old_user]:
                    del counts[old_user]
            window.append((now, user, row["id"]))
            counts[user] += 1
            if len(counts) >= 6 and (ip not in last_spray or now - last_spray[ip] >= SPRAY_COOLDOWN):
                emit("R02", row, [eid for _, _, eid in window][:-1])
                last_spray[ip] = now

        elif action == "login_ok":
            # R01. 성공 시 실패 묶음을 소비해 같은 증거의 중복 사용을 막는다.
            prior = [eid for at, eid in failures.pop(account, ()) if now - at <= ACCOUNT_WINDOW]
            if len(prior) >= 5:
                emit("R01", row, prior)

            # R04. VPN 성공 시각이 아닌 가장 최근의 인증 수단 초기화 시각으로 승인 대조.
            reset = last_reset.get((user, ip))
            if row["source"] == "VPN" and reset and now - reset[0] <= RESET_WINDOW:
                at, event = reset
                emit("R04", row, [event["id"]], approval(event, at))

        elif action == "priv_grant":
            emit("R03", row, [], approval(row, now))

        elif action == "mfa_reset":
            last_reset[user, ip] = (now, row)

    alerts.reverse()
    return alerts
