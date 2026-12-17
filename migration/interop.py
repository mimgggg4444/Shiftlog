"""선택 실습. Python에서 서명한 세 정책의 서명을 OpenSSL 3.5+ CLI로 교차 검증한다."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

import report_signer as signer


def cross_check(report_path: Path, directory: Path, trust: Path, openssl: str):
    report = signer.read_limited(report_path, signer.MAX_REPORT)
    print(subprocess.check_output([openssl, "version"], timeout=15).decode().strip(), flush=True)
    with tempfile.TemporaryDirectory() as folder:
        sig_path = Path(folder) / "signature.bin"
        data_path = Path(folder) / "message.bin"
        for policy, required in signer.POLICIES.items():
            raw = signer.read_limited(directory / f"{policy}.json", signer.MAX_ENVELOPE)
            signer.verify(report, raw, signer.load_trust(trust, policy), policy=policy)
            doc = json.loads(raw)
            # ML-DSA 단일 호출에서 길이를 확인할 수 있도록 일시적으로 파일을 사용한다.
            data_path.write_bytes(signer._message(doc["header"], report))
            for alg in required:
                sig_path.write_bytes(base64.b64decode(doc["signatures"][alg]))
                cmd = [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", trust / signer.FILES[alg],
                       "-sigfile", sig_path, "-in", data_path]
                if alg == signer.RSA:
                    cmd += ["-digest", "sha256", "-pkeyopt", "rsa_padding_mode:pss",
                            "-pkeyopt", "rsa_pss_saltlen:32", "-pkeyopt", "rsa_mgf1_md:sha256"]
                subprocess.run(cmd, timeout=15, check=True, stdout=subprocess.DEVNULL)
                print(f"PASS {policy} {alg}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("trust", type=Path)
    parser.add_argument("--openssl", default="openssl", help="신뢰하는 OpenSSL 실행 파일의 경로")
    args = parser.parse_args()
    cross_check(args.report, args.directory, args.trust, args.openssl)
