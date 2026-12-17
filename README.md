# Shiftlog

**실무 보안관제(SOC) 1차 트리아지 · WAF 웹 공격 분석 · MITRE ATT&CK / Sigma · SOP · 양자내성 전자서명 전환 포트폴리오**

가상 기업의 주간 근무 1교대(2026-11-18 09:00–18:00 KST) 합성 로그 1,200건과 WAF/Nginx 액세스 로그를 기반으로 **계정 오용·비인가 권한 변경·웹 침투 연쇄**를 탐지하고, 변경 승인 대조·정·오탐 분석·디팽(Defang) IoC 추출·표준 대응 SOP·교대 인수인계 서명 전환까지 한 번에 재현하는 오프라인 포트폴리오 프로젝트다.

- 관제·WAF 로그와 변경 승인 내역은 교육·실습용 합성 데이터다.
- 암호 연산(RSA-PSS 3072, ML-DSA-65), 로그 파싱·상관분석, 브라우저 및 자동 테스트는 실제 코드와 라이브러리로 로컬에서 실행·검증했다.
- 외부 전송, 실시간 수집, 상용 SIEM 연동 및 실제 차단 조치는 범위에서 제외했다.

---

## 1. 설치 없이 바로 확인하기 (90초 데모)

| 파일 | 용도 |
|---|---|
| `Shiftlog.html` | 단일 파일 오프라인 관제 대시보드 (8개 화면: 대시보드 · 이벤트 탐색기 · 인수인계 · 탐지 규칙 평가 · SQL 조사 노트 · **실무 운영·SOP** · 서명 전환 · 면접 실습 6문항) |
| `Shiftlog_Portfolio.pdf` | 제출용 6페이지 A4 포트폴리오 요약서 |
| `docs/Case_Example.pdf` | `R03-E1011` 승인 종료 후 권한 변경 사건 분석서 인쇄 예시 |
| `docs/portfolio.html` | 브라우저에서 열어 표지 이름을 입력한 뒤 A4 PDF로 다시 인쇄 가능 |
| `playbooks/SOC_PLAYBOOK.md` | 신입 투입 기준 교대 표준 루틴, SLA, 차단 전 필수 확인 3원칙, 규칙별 대응 SOP 및 긴급 전파 템플릿 |
| `output/handover.md` | 18:00 KST 주간 관제 인수인계 원문 (전자서명 검증 대상 원본) |

### 추천 확인 순서
1. `Shiftlog.html`을 브라우저에서 열고 기본 선택된 `R04-E1170`에서 `min.choi`를 눌러 이벤트 탐색기 기록 5건을 확인한다.
2. 대시보드로 돌아와 연관 경보 `R03-E1176`의 승인 `CHG-1817` 지정 작업자(`admin.02`)와 실제 작업자(`svc.sync`)의 불일치를 대조하고 판정·인수인계 보고서를 저장해 본다.
3. **탐지 규칙 평가**, **SQL 조사 노트**, **실무 운영 · SOP** (WAF 200 OK 우회 연쇄 · Sigma/SPL/KQL · 디팽 IoC · 교대 루틴), **서명 전환**, **면접 실습(6문항)** 탭을 차례로 확인한다.

---

## 2. 핵심 구현과 실무 연계 포인트

### 2.1 상관분석 및 승인 대조 (`shiftlog/`)
- **수집 범위**: 합성 로그 1,200건 (Windows 615건, IAM 483건, VPN 102건)
- **탐지 규칙 4종 (`R01~R04`)**:
  - `R01` (P1 · `T1110.001`/`T1078`): 10분 내 동일 계정·IP·호스트 5회 이상 실패 후 로그인 성공
  - `R02` (P2 · `T1110.003`): 5분 내 동일 IP에서 6개 이상 고유 계정 로그인 실패 (IP별 15분 중복 억제)
  - `R03` (P2 · `T1098.003`): 관리자 역할 부여(`priv_grant`) — 실제 부여 시점의 변경 승인 6조건 대조
  - `R04` (P1 · `T1556`/`T1133`): MFA 초기화 후 30분 내 동일 계정·IP VPN 로그인 성공 — 초기화 시점 승인 대조
- **동일 표본 사후 라벨 20건 비교 (`output/metrics.json`)**:
  - 기본 규칙: 경보 18건 (TP 11 / FP 7 / FN 2) → 정밀도 `61.1%`, 재현율 `84.6%`
  - 승인 대조: 경보 13건 (TP 11 / FP 2 / FN 2) → 정밀도 `84.6%`, 재현율 `84.6%`

### 2.2 WAF · 웹 공격 로그 1차 정·오탐 트리아지 (`adapters/waf_log.py`)
- Nginx/WAF Combined + `X-Forwarded-For` 로그(`adapters/sample_waf.log`)에서 신뢰 프록시(`10.20.0.5`) 뒤의 **실 출발지 IP**를 추출하고 **이중 URL 인코딩**(`%2527`, `%252f`)을 복원한다.
- **차단 스캔 vs 오탐 vs 실제 침해 의심 연쇄 구분**:
  - 오탐 후보(`P3`): `/help/search?q=sql+union+select+guide` (정상 200 응답 크기 1.0x)
  - 차단·실패(`P2`/`P3`): `sqlmap`·`Nikto` 자동화 스캔 (HTTP 403/404, 후속 200 없음)
  - 침해 의심 연쇄(`P1`, `203[.]0[.]113[.]94`): 초기 403 차단 후 `UNION/**/SELECT` 우회(**HTTP 200 · 28,450 B, 기준 대비 19.6배**) → LFI(`/etc/passwd`, HTTP 200) → 웹쉘(`POST /uploads/img_thumb.jsp?cmd=id`, HTTP 200 · `T1505.003`)

### 2.3 Detection-as-Code · SOP 플레이북 · IoC 디팽 (`rules/`, `playbooks/`, `shiftlog/soc_ops.py`)
- **Sigma YAML 6종 (`rules/*.yml`)**: `R01~R04`, `W01`, `W03`를 표준 Sigma 형식과 MITRE ATT&CK 태그로 작성하고, 상용 SIEM 이식용 **Splunk SPL** 및 **Elastic KQL/EQL** 쿼리를 함께 매핑했다.
- **IoC 자동 추출·디팽 (`output/ioc-report.json`)**: Shiftlog와 WAF P1/P2 경보에서 IoC를 집계해 `203[.]0[.]113[.]87` 형식으로 자동 디팽하고, 오탐 후보를 제외한 긴급 전파 초안(Slack/티켓용)을 생성한다.
- **신입 교대 SOP (`playbooks/SOC_PLAYBOOK.md`)**: 교대 시작·근무 중·교대 종료 15분 루틴, SLA(P1 15분/P2 30분/P3 2시간), **오차단 방지를 위한 차단 전 필수 확인 3원칙**을 수록했다.

### 2.4 Windows 감사 로그 어댑터 (`adapters/windows_xml.py`)
- 저장된 Windows Security Event UTF-8 XML(4624/4625, LogonType 3)을 정규화하고 IPv4 매핑 IPv6 변환, 2 MiB 상한, 안전하지 않은 XML(DTD/엔터티/주석/CDATA) 거부를 검증한다. 자세한 내용은 [`adapters/README.md`](adapters/README.md) 참고.

### 2.5 인수인계 보고서 양자내성 전자서명 전환 (`migration/`, `migration/bridge/`)
- `legacy`(RSA-PSS 3072) → `dual`(RSA-PSS + ML-DSA-65 모두 필수) → `pqc`(ML-DSA-65 전용) 정책 전환과 Node.js→Python 이종 언어 서명 이관·감사 브리지를 구현했다.
- 자세한 내용은 [`migration/README.md`](migration/README.md)와 [`migration/bridge/README.md`](migration/bridge/README.md) 참고.

---

## 3. 폴더 구성

```text
Shiftlog/
├─ Shiftlog.html            # 오프라인 단일 HTML 관제 대시보드 (8개 화면)
├─ Shiftlog_Portfolio.pdf   # 제출용 6페이지 A4 포트폴리오 PDF
├─ README.md                # 프로젝트 안내 및 재현 문서
├─ build.py                 # 합성 데이터·SQLite·WAF·IoC·Shiftlog.html 재생성
├─ analyze.py               # 별도 정규화 JSONL 로그 로컬 분석 CLI
├─ check.py                 # 단위 테스트(49건)·서명·이관·선택 검증 통합 실행기
├─ shiftlog/                # 상관분석 엔진, 파이프라인, SQL 질의, SOC 운영/IoC 카탈로그
├─ rules/                   # MITRE ATT&CK 매핑 Sigma 탐지 규칙 6종 (YAML)
├─ playbooks/               # 실무 보안관제 교대 루틴 및 규칙별 대응 SOP (Markdown)
├─ adapters/                # Windows Event XML(4624/4625) 및 WAF 액세스 로그 분석기
├─ migration/               # RSA-PSS → Dual → ML-DSA-65 서명 모듈 및 Node.js→Python 브리지
├─ data/                    # 합성 이벤트, 변경 승인, 사후 평가 라벨(JSONL)
├─ output/                  # 경보, SQLite DB, 인수인계 보고서, WAF·IoC·서명·검증 산출물
├─ ui/                      # Shiftlog.html 원본 소스(HTML/CSS/JS)
├─ docs/                    # 포트폴리오 HTML, 대표 화면 캡처, 사건 분석서 PDF 예시
├─ tests/                   # 엔진, 파이프라인, Sigma/IoC/SOP 통합 테스트
└─ tools/                   # Playwright 기반 브라우저 검사 및 포트폴리오 PDF 출력 도구
```

---

## 4. 재현 및 검증 방법

기준 확인 환경: Python 3.10.11, `cryptography==50.0.2` (내장 OpenSSL 4.0.3), Node.js 26.12.1.

### 4.1 기본 검증 (단위 테스트 49건 + 서명 4건 + 이관 감사 1건)
Shiftlog 최상위 폴더에서 실행한다.

```powershell
python -m pip install -r migration/requirements.txt
python check.py
```

### 4.2 선택 검증 (OpenSSL 교차 확인 · 브라우저 점검 · 기록 저장)
- **OpenSSL 3.5+ CLI 교차 검증**:
  ```powershell
  python check.py --openssl "C:\path\to\openssl.exe"
  ```
- **브라우저 동작 및 반응형 점검** (Playwright + 로컬 Google Chrome 필요 — 8개 화면, 4개 너비, 외부 요청 0건 검사 및 `docs/console.png`, `docs/Case_Example.pdf` 갱신):
  ```powershell
  python check.py --browser
  ```
- **검증 로그 기록**: `--record` 옵션을 추가하면 실행 결과를 [`output/checks.txt`](output/checks.txt)에 저장한다.

### 4.3 데이터·대시보드·포트폴리오 PDF 재생성
- **전체 대시보드 및 산출물 재빌드**: `python build.py` (보고서 수정 후 재서명 시 `python build.py --sign`)
- **WAF 로그 단독 분석 CLI**: `python adapters/waf_log.py adapters/sample_waf.log`
- **별도 정규화 로그 로컬 분석**: `python analyze.py data/events.jsonl --changes data/changes.jsonl --out output/practice-run`
- **포트폴리오 PDF 재생성 (`tools/portfolio.py`)**: Playwright와 로컬 Google Chrome이 설치된 환경에서 실행한다. `output/signatures/benchmark.json`으로 `docs/measurements.js`를 갱신하고 A4 6페이지의 푸터 여백 오버플로를 검사한 뒤 `Shiftlog_Portfolio.pdf`를 출력한다.
  ```powershell
  python tools/portfolio.py
  ```

---

## 5. 적용 범위와 한계

- 본 프로젝트는 AI 개발 지원을 활용해 구성한 오프라인 모의 교대 실습이다.
- 표본 크기(관제 1,200건, 사후 라벨 20건, WAF 12건)와 시나리오가 제한적이므로 정밀도·재현율 수치를 운영 환경 성능으로 일반화할 수 없다.
- 동봉된 서명 키는 일회용 실습 키이며 보고서 본문은 평문으로 저장된다. 실제 운영 적용 전에는 별도 검증 기간 평가, 승인 대장 무결성, 독립된 공개 키 배포 및 키 교체·폐기 절차 검토가 필요하다.
