# 관제 인수인계 보고서의 전자서명 전환

야간 근무자가 주간 근무자의 보고서를 열었을 때 **검토한 파일이 서명 이후 바뀌었는지**, **승인된 공개 키와 배포 정책에 맞는지** 확인한다. 이 실습은 기존 RSA 서명 모듈을 재현한 뒤 동일한 Python `cryptography` 라이브러리에서 ML-DSA-65를 추가해 응용 프로그램의 서명 방식을 전환한다. 별도 양자컴퓨터 없이 일반 CPU에서 실행한다.

보고서 내용은 평문으로 남는다. 서명만으로 로그가 사실인지, 작성자가 누구인지, 최신 교대 보고서인지 보장할 수 없다. 동봉된 실습 키와 서명을 함께 교체할 수 있는 사람도 검증을 통과시킬 수 있으므로 실제 운영에서는 서명 경로와 독립적으로 공개 키를 배포해야 한다.

## 1. 재현하기

아래 명령은 **Shiftlog 최상위 폴더** 기준이다. Python 3.10 이상과 ML-DSA를 지원하는 `cryptography` 환경이 필요하다. 확인한 조합은 Python 3.10.11, cryptography 50.0.2, 내장 OpenSSL 4.0.3이다. 동일 라이브러리가 설치돼 있다면 설치 단계는 건너뛰어도 된다.

```powershell
python -m pip install -r migration/requirements.txt
python -m unittest discover -s migration -v
python migration/verify.py output/handover.md output/signatures/dual.json output/signatures/trust --policy dual
python migration/verify.py output/handover.md output/signatures/legacy.sig output/signatures/trust --policy legacy --raw-legacy
```

검증 성공 시 `PASS`와 원문 SHA-256이 표시되며 종료 코드는 0이다. 실패 시 `REJECT`와 함께 1을 반환한다. 잘못된 명령 인수에는 2를 반환한다. 서명한 보고서의 줄바꿈, BOM, 마지막 공백까지 모두 검증 대상이다.

### 새로 서명하고 정책을 바꿔 보기

```powershell
python migration/demo.py output/handover.md output/practice
python migration/verify.py output/handover.md output/practice/pqc.json output/practice/trust --policy pqc
python migration/verify.py output/handover.md output/practice/legacy.json output/practice/trust --policy dual
```

두 번째 명령의 결과는 `PASS pqc`다. 마지막 명령은 유효한 RSA 서명이라도 이중 서명이 필수인 수신처가 거부하는지 보여주며 `REJECT dual`이 정상이다. 브라우저가 저장한 보고서를 실습하려면 세 명령의 첫 번째 파일 경로를 동일하게 교체한다.

`demo.py`는 매번 일회용 키 쌍을 새로 만든다. 개인 키를 파일로 내보내지 않는다. 기존 결과가 있으면 새 경로를 지정한다. 실습용 공개 키와 서명을 모두 교체하려는 경우에만 `--replace`를 사용한다. 기존 서명을 다시 확인하려면 해당 실행의 공개 키를 함께 보존해야 한다.

### 선택 실습 · OpenSSL 버전 간 호환성

별도 OpenSSL 3.5 이상 CLI가 있으면 각각의 서명값을 `pkeyutl`로 다시 확인한다. CLI가 PATH에 없으면 `--openssl`에 신뢰할 수 있는 실행 파일의 절대 경로를 준다.

```powershell
python migration/interop.py output/handover.md output/signatures output/signatures/trust
```

정상이라면 legacy 1개, dual 2개, pqc 1개로 네 줄의 `PASS`가 출력된다. Python 어댑터가 검증한 입력을 같은 규칙으로 구성해 외부 구현에서 서명값을 확인한다. JSON 프로토콜 자체의 독립 표준 호환성은 평가하지 않는다. ML-DSA 검증에 파일 크기가 필요해 이 과정에서만 임시 폴더에 원문이 포함된 메시지와 서명을 기록하고 종료 시 정리한다. 합성 자료로 실행한다.

## 2. 무엇을 바꿨나

| 자산과 담당 | 전환 전 | 코드에서 검증한 변경 | 운영 전 남은 일 |
|---|---|---|---|
| 보고서 발행기 · 관제팀 | `report_signer/legacy.py`의 원문 RSA-PSS 서명 | `report_signer.sign`에 정책과 개인 키를 주입 | 승인된 서명 서비스, 접근 통제, 키 분리 |
| 수신 검증기 · 보안운영팀 | RSA 공개 키로 바이너리 서명 확인 | `verify.py`에서 보관본과 신규 경로의 허용 정책 구분 | 정책을 관리 시스템에서 고정, 변경 감사 |
| 신뢰 저장소 · 키 관리팀 | RSA 공개 키 1개 | 공개 키의 종류·크기·지문 및 정책 확인 | 별도 배포, 키 교체·폐기 이력, 신뢰 시각 검증 |
| 장기 보관소 · 감사팀 | 원문과 384 B 분리 서명 | 원시 서명, 새 JSON, 버전별 검증 경로 확인 | 보존 기간, 시점 증명, 이전 키로 검증할 문서 목록 확정 |

기존 호출 `legacy.sign(rsa_key, report)`은 바이너리 서명 하나를 반환한다. 전환 후 발행·검증 모듈은 다음 인터페이스를 사용한다.

```python
from report_signer import sign, verify

envelope = sign(report, private_keys, policy="dual")
verify(report, envelope, trusted_public_keys, policy="dual")
```

| 수신 정책 | 필수 검증 | 서명값 합계 | 실습 JSON 크기 |
|---|---|---:|---:|
| `legacy` | RSA-PSS-3072, SHA-256, MGF1-SHA256, salt 32 B | 384 B | 706 B |
| `dual` | RSA-PSS와 ML-DSA-65 둘 다 | 3,693 B | 5,210 B |
| `pqc` | ML-DSA-65 | 3,309 B | 4,583 B |

기존 저장 열이 4,096 B라면 이중 서명 JSON은 1,114 B 초과하며 ML-DSA 전용 JSON도 487 B 초과한다. API 본문, 데이터베이스 열, 메시지 큐, 보관소의 제한을 모두 시험해야 한다. 실습은 원문 4 MiB와 서명 파일 16 KiB를 상한으로 둔다.

### 검증 순서

1. 수신처가 허용 정책을 지정한다. 검증기는 파일에서 키 경로를 가져오지 않으며 지정된 신뢰 저장소에서 필요한 키만 읽는다.
2. 공개 키를 DER SubjectPublicKeyInfo로 인코딩한 뒤 SHA-256 지문을 계산한다. `header`는 형식 식별자 `shiftlog/v1`, 정책 및 알고리즘별 지문으로 구성한다. 수신자가 생성한 헤더와 파일의 헤더가 일치해야 한다.
3. `dual`과 `pqc`는 고정 접두어 `Shiftlog/Report`, NUL, 키 정렬 및 공백 제거를 적용한 ASCII JSON 헤더, NUL, 보고서 원본을 연결해 서명한다. 정책과 지문까지 서명 대상이므로 이중 서명의 한 부분만 떼어 전용 서명으로 재사용하면 검증에 실패한다.
4. `legacy`는 과거 파일 호환을 위해 원문 바이트만 서명한다. JSON은 원시 서명을 포장한 형식이다. 실제 `.sig` 파일은 `--policy legacy --raw-legacy`로 명시해야 수용한다.
5. 필수 알고리즘 목록과 서명 목록이 정확히 일치해야 한다. 중복 JSON 키, 추가 필드, 잘못된 인코딩, 누락 또는 변조된 서명은 거부한다. 검증 실패 시 다른 정책으로 재시도하지 않는다.

## 3. 시험 기록과 배포 판단

`benchmark.json`은 보고서 해시와 길이, 라이브러리 버전, 정책별 서명·검증 지연의 중앙값과 크기를 담는다. 각 정책을 1회 준비 실행하고 동일 파일로 31회 측정한다. 키 생성과 파일 입출력은 제외하고 헤더·지문 처리, JSON과 Base64 변환은 포함한다. 키와 서명값이 매번 달라지고 시스템 부하에 따라 시간도 변한다. 이 수치를 운영 환경의 처리량으로 환산하면 안 된다.

| 실패 가정 | 확인 지점 | 기대 결과 |
|---|---|---|
| 한 비트 또는 줄바꿈 변경 | `tamper_rejected`, 원문 변경 테스트 | 검증 실패 |
| 한쪽 서명 제거 또는 손상 | `strip_rejected`, 개별 서명 손상 테스트 | dual 거부 |
| 다른 공개 키로 교체 | `wrong_key_rejected` | 지문 불일치로 거부 |
| 구형·신형 검증기를 병행 | `legacy_compatible`, 구형 바이너리 호환 테스트 | legacy 전용 경로에서만 성공 |
| 헤더 변경 후 일부 서명 재사용 | 정책 간 교차 테스트, 부분 서명 재사용 테스트 | 다른 정책으로 전용 불가 |

### 모의 변경 절차

1. **사전 조사** — 발행처와 수신처, 구형 키 지문, 기존 보고서 보존 기간, 저장 용량을 기록한다. 실제 규제와 고객 계약에 따라 암호 모듈의 인증·허용 범위를 검토한다.
2. **수신기 우선 배포** — 검증 환경에 공개 키를 별도 배포한다. 복제된 합성 보고서에서 과거 자료 검증, 변조 거부, 저장 시 잘림, 지연을 시험한다. 정상 문서 오거부 또는 음성 테스트 통과가 한 건이라도 있으면 배포를 중지한다.
3. **이중 서명 적용** — 일부 수신처부터 신규 문서에 `dual`을 고정한다. 구버전 수신처의 원시 서명은 별도 경로에서만 유지한다. 수신처별 검증 성공률과 지연, 실패 사유 및 키 지문을 기록하고 원문은 운영 로그에서 제외한다.
4. **최종 전환** — 승인된 수신처가 모두 새 키와 저장 형식을 처리하면 신규 발행 정책을 `pqc`로 변경한다. 보관본은 문서 발행 시점과 승인된 정책 이력에 따라 원래 키와 정책으로 검증한다.
5. **중단·복구** — 변조 의심 시 파일을 격리하고 발행처에 별도 확인한다. 배포 오류라면 신규 발행을 정지하고 담당자 승인 아래 직전 검증 버전과 신뢰 설정을 함께 복구한다. 정책을 약화해 거부된 문서를 수락하지 않는다. 원인·승인·범위를 기록하고 정·오류 시험을 다시 통과한 뒤 재개한다.

이 도구의 이중 서명 형식은 실습용 응용 규약이다. NIST는 [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)에서 ML-DSA를 규정한다. 이 데모 전체의 인증이나 운영 적합성을 의미하지 않는다. 암호 자산 조사와 상호운용성 시험은 [NIST NCCoE 전환 프로젝트](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)를 참고했다. 구현 세부사항은 [PyCA RSA](https://cryptography.io/en/50.0.2/hazmat/primitives/asymmetric/rsa/), [PyCA ML-DSA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/), [OpenSSL pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 문서와 대조했다.
