-- Shiftlog 실습 DB용 읽기 전용 조사 질의. 각 문장을 독립적으로 실행할 수 있다.
-- 예시 데이터는 KST 초 단위이며 같은 시각에는 원본 ID가 작을수록 먼저 수집됐다.

-- 1. min.choi 계정 또는 같은 IP의 활동을 평소 접속부터 재구성한다.
-- 17:34 초기화, 17:42 VPN 성공, 17:46 권한 변경의 대상과 행위자를 구분한다.
SELECT e.ts, e.id, e.source, e.action, e.user, e.actor, e.ip, e.host, e.detail,
       a.id AS alert_id, a.severity, a.ticket
FROM events AS e
LEFT JOIN evidence AS v ON v.event_id = e.id
LEFT JOIN alerts AS a ON a.id = v.alert_id
WHERE e.user = 'min.choi' OR e.ip = '203.0.113.87'
ORDER BY e.ts, e.id, a.id;

-- 2. 대상 계정과 작업이 같은 승인 후보마다 첫 불일치 항목을 표시한다.
-- 승인이 여러 건이면 모든 후보를 비교한다. CHG-1817의 실제 행위자는 누구인가?
SELECT e.id, e.ts, e.user, e.action, e.actor AS actual_actor,
       c.ticket, c.actor AS approved_actor, c.start, c.end,
       CASE
         WHEN c.ticket IS NULL THEN '승인 없음'
         WHEN e.actor <> c.actor THEN '행위자 불일치'
         WHEN e.host <> c.host THEN '호스트 불일치'
         WHEN e.ip <> c.ip THEN 'IP 불일치'
         WHEN e.ts < c.start THEN '승인 시작 전'
         WHEN e.ts > c.end THEN '승인 만료'
         ELSE '승인 일치'
       END AS comparison
FROM events AS e
LEFT JOIN changes AS c ON c.user = e.user AND c.action = e.action
WHERE e.action IN ('priv_grant', 'mfa_reset')
ORDER BY e.ts, e.id, c.ticket;

-- 3. 실패 시점별 직전 5분을 조사한다. 경보 중복 억제 전의 모든 후보를 표시한다.
-- 같은 IP에서 실패한 계정이 6개 이상인 경우 공용 출구 IP 여부도 확인한다.
WITH failures AS (
    SELECT id, ts, ip, user, CAST(strftime('%s', ts) AS INTEGER) AS sec
    FROM events
    WHERE action = 'login_fail'
)
SELECT f.ip, MIN(p.ts) AS first_failure, f.ts AS window_end, f.id AS trigger_id,
       COUNT(*) AS failures, COUNT(DISTINCT p.user) AS accounts,
       GROUP_CONCAT(DISTINCT p.user) AS users
FROM failures AS f
JOIN failures AS p ON p.ip = f.ip
                  AND p.sec BETWEEN f.sec - 300 AND f.sec
                  AND (p.sec < f.sec OR p.id <= f.id)
GROUP BY f.ip, f.ts, f.id
HAVING COUNT(DISTINCT p.user) >= 6
ORDER BY f.ts, f.id;

-- 4. R04의 관찰 시간을 30분에서 40분으로 늘렸을 때 추가될 후보만 찾는다.
-- 같은 계정·IP의 가장 최근 초기화와 연결한다. 추가 후보는 별도 검토 대상이다.
WITH pairs AS (
    SELECT v.id AS vpn_id, v.user, v.ip, r.id AS reset_id,
           r.ts AS reset_ts, v.ts AS vpn_ts,
           strftime('%s', v.ts) - strftime('%s', r.ts) AS gap_seconds,
           ROW_NUMBER() OVER (PARTITION BY v.id ORDER BY r.ts DESC, r.id DESC) AS recency
    FROM events AS v
    JOIN events AS r ON r.user = v.user AND r.ip = v.ip AND r.action = 'mfa_reset'
                    AND (r.ts < v.ts OR (r.ts = v.ts AND r.id < v.id))
    WHERE v.source = 'VPN' AND v.action = 'login_ok'
)
SELECT user, ip, reset_id, reset_ts, vpn_id, vpn_ts, gap_seconds
FROM pairs
WHERE recency = 1 AND gap_seconds > 1800 AND gap_seconds <= 2400
ORDER BY vpn_ts, vpn_id;
