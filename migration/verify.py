"""별도 신뢰 저장소와 수신 정책을 지정해 관제 보고서의 서명을 검증한다."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

import report_signer as signer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("trust", type=Path, help="별도로 확보한 공개 키 폴더")
    parser.add_argument("--policy", choices=signer.POLICIES, required=True)
    parser.add_argument("--raw-legacy", action="store_true", help="구형 RSA 바이너리 서명 검증")
    args = parser.parse_args()
    try:
        report = signer.read_limited(args.report, signer.MAX_REPORT)
        signature = signer.read_limited(args.signature, signer.MAX_ENVELOPE)
        trust = signer.load_trust(args.trust, args.policy)
        signer.verify(report, signature, trust, policy=args.policy, raw_legacy=args.raw_legacy)
    except (OSError, ValueError, InvalidSignature, UnsupportedAlgorithm, RecursionError) as exc:
        print(f"REJECT {args.policy} {type(exc).__name__} {exc}", file=sys.stderr)
        return 1
    print(f"PASS {args.policy} sha256={sha256(report).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
