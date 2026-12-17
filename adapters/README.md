# Windows 감사 로그 실습

프로젝트 루트에서 다음 명령을 실행한다. 첫 명령은 합성 XML을 읽고 표준 출력에 UTF-8 JSONL 여섯 줄을 쓴다. 두 번째 명령은 같은 자료를 탐지 엔진에 넣는다.

```console
python adapters/windows_xml.py adapters/sample.xml
python -c "from adapters.windows_xml import read_xml; from shiftlog.engine import analyze; print(analyze(read_xml('adapters/sample.xml'), []))"
python -m unittest discover -s adapters
```

예제에서 `lab\eun.song`이 같은 IP와 호스트에서 5분간 다섯 차례 인증에 실패한 뒤 한 차례 성공한다. 경보 `R01-W-fs-01-4106`의 증거는 레코드 4101~4106이다. 마지막 IP는 IPv4 매핑 IPv6 표기라서 앞선 IPv4 주소와 같은 값으로 변환한다. 계정 소유자와 세션을 확인해야 무단 사용 여부를 판단할 수 있다.

## 필드 해석

Microsoft의 [4624 로그온 성공](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)과 [4625 로그온 실패](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) 예제를 기준으로 네트워크 로그온 유형 3만 다룬다.

| XML | 정규화 결과 |
|---|---|
| Computer, EventRecordID | 소문자 호스트와 레코드 번호로 `W-호스트-번호`를 구성한다. |
| TimeCreated의 SystemTime | UTC 시각을 KST로 변환하고 소수점 이하 6자리까지 보존한다. |
| TargetDomainName, TargetUserName | 도메인이 있으면 계정 앞에 붙이고 대소문자를 통일한다. |
| SubjectUserName | 이벤트를 보고한 계정을 actor에 기록한다. 미상은 `-`로 표기한다. 이 필드로 접속한 사람을 특정할 수 없다. |
| IpAddress, EventID | 출발지 IP를 정규화하고 성공과 실패를 구분한다. |

## 범위와 한계

- 저장된 UTF-8 XML 전용이다. Windows Event 네임스페이스의 단일 `Event` 또는 `Events` 아래의 여러 `Event`를 받는다. 실시간 수집, EVTX, 외부 전송은 지원하지 않는다.
- 파일 크기는 최대 2 MiB다. DTD, 엔터티 참조, 주석, CDATA를 거부한다. 필요한 필드만 읽고 나머지는 출력에서 제외한다. 다른 채널·공급자·로그온 유형, 잘못된 IP, 필수 필드 누락, 중복 ID가 섞이면 전체 변환을 중단한다.
- 도메인 누락이나 별칭 차이로 같은 계정이 다르게 집계될 수 있다. 로그 초기화 전후에 레코드 번호가 재사용될 수도 있다. 제출용 예제에는 합성 데이터만 사용했다.
