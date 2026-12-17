# Node.js에서 발행한 RSA 보고서를 Python에서 재검증하기

이 실습은 구형 발행 서비스와 신규 전환 서비스가 서로 다른 언어와 라이브러리를 쓰는 상황을 재현한다. **새 서명자는 전환 서비스**다. 원 작성자가 ML-DSA로 직접 서명했다는 뜻은 없다.

1. `legacy.cjs`가 [Node.js 내장 crypto](https://nodejs.org/api/crypto.html#cryptosignalgorithm-data-key-callback)로 원문에 RSA-PSS 서명을 만든다. RSA 3072비트, SHA-256, MGF1-SHA256, salt 32바이트를 명시한다.
2. `migrate.py`가 명령행에서 받은 구형 공개 키로 원문과 기존 서명을 확인한다. 오류가 나면 결과 폴더를 만들기 전에 중단한다.
3. 검증된 원문 바이트를 그대로 유지하고 Python [cryptography의 ML-DSA-65](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/)로 새 분리 서명 `pqc.json`을 만든다. 전환 증빙 `receipt.json`에는 전환 주체와 범위, 원문·구형 서명·신형 서명 파일의 SHA-256, 두 공개 키의 SPKI 지문을 담고 `receipt.pqc.json`으로 별도 서명한다.

## 동봉한 결과 대조

Shiftlog 최상위 폴더에서 실행한다. Python 의존성은 [상위 실습](../README.md)과 같다. 감사 명령은 기존 서명과 새 서명, 증빙의 서명과 입력별 해시를 모두 확인한다. 정상 결과는 `PASS audit`이며 파일을 수정하지 않는다.

```powershell
python migration/bridge/migrate.py output/handover.md output/bridge/old/legacy.sig output/bridge/old/rsa.pem output/bridge/new --audit output/bridge/new/trust
python migration/verify.py output/handover.md output/bridge/new/pqc.json output/bridge/new/trust --policy pqc
```

## 새 실습 자료 발행

첫 번째 명령과 테스트에는 Node.js가 필요하다. 별도 npm 패키지는 사용하지 않는다. 이번 실습에서는 Node.js 26.12.1을 사용했다. 폴더 이름이 이미 있으면 새 경로를 선택한다.

```powershell
node migration/bridge/legacy.cjs output/handover.md output/practice-bridge/old
python migration/bridge/migrate.py output/handover.md output/practice-bridge/old/legacy.sig output/practice-bridge/old/rsa.pem output/practice-bridge/new
python migration/bridge/migrate.py output/handover.md output/practice-bridge/old/legacy.sig output/practice-bridge/old/rsa.pem output/practice-bridge/new --audit output/practice-bridge/new/trust
python -m unittest discover -s migration/bridge -v
```

실습 키는 실행마다 새로 만들고 개인 키는 디스크에 저장하지 않는다. 예시는 로컬에서 만든 공개 키를 사용한다. 운영에서는 두 공개 키를 서명 파일과 독립된 승인 경로로 받아야 한다. 공개 키를 포함한 자료 일체가 교체되면 동봉된 파일만으로는 진위를 판단할 수 없다. 이 증빙은 신뢰 시각, 원 작성자 신원, 구형 키의 과거 유효성까지 증명하지 않는다.
