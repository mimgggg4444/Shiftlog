"""테스트 키로 관제 보고서를 세 정책에 따라 서명하고 실측 결과를 내보낸다."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import statistics
import sys
from time import perf_counter_ns

import cryptography
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding

import report_signer as signer


def benchmark(report, private, public, policy, rounds):
    signing, verifying = [], []
    for index in range(rounds + 1):
        start = perf_counter_ns()
        envelope = signer.sign(report, private, policy=policy)
        split = perf_counter_ns()
        signer.verify(report, envelope, public, policy=policy)
        end = perf_counter_ns()
        if index:  # 정책별 준비 실행 1회 제외
            signing.append(split - start)
            verifying.append(end - split)
    signatures = json.loads(envelope)["signatures"]
    return envelope, {
        "policy": policy,
        "signature_bytes": sum(len(base64.b64decode(s)) for s in signatures.values()),
        "envelope_bytes": len(envelope),
        "sign_ms": round(statistics.median(signing) / 1e6, 5),
        "verify_ms": round(statistics.median(verifying) / 1e6, 5),
        "verified": True,
    }


def check_cases(report, raw, dual, public):
    signer.legacy.verify(public[signer.RSA], report, raw)
    signer.verify(report, raw, public, policy="legacy", raw_legacy=True)

    def rejected(data, envelope, trust):
        try:
            signer.verify(data, envelope, trust, policy="dual")
        except InvalidSignature:
            return True
        raise RuntimeError("잘못된 서명이 승인되었습니다")

    stripped = json.loads(dual)
    del stripped["signatures"][signer.ML]
    other = {**public, signer.ML: mldsa.MLDSA65PrivateKey.generate().public_key()}
    return {
        "tamper_rejected": rejected(bytes([report[0] ^ 1]) + report[1:], dual, public),
        "strip_rejected": rejected(report, json.dumps(stripped).encode(), public),
        "wrong_key_rejected": rejected(report, dual, other),
        "legacy_compatible": True,
    }


def run(path: Path, out: Path, *, replace=False, rounds=31):
    report = signer.read_limited(path, signer.MAX_REPORT)
    private = signer.fresh_demo_keys()
    public = {alg: key.public_key() for alg, key in private.items()}
    files = {}
    for alg, key in public.items():
        files[Path("trust") / signer.FILES[alg]] = key.public_bytes(Encoding.PEM, signer.SPKI)
    results = []
    for policy in signer.POLICIES:
        envelope, result = benchmark(report, private, public, policy, rounds)
        files[Path(policy + ".json")] = envelope
        results.append(result)

    rsa_b64 = json.loads(files[Path("legacy.json")])["signatures"][signer.RSA]
    raw = base64.b64decode(rsa_b64)
    files[Path("legacy.sig")] = raw
    summary = {
        "report": path.name,
        "sha256": hashlib.sha256(report).hexdigest(),
        "report_bytes": len(report),
        "rounds": rounds,
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "results": results,
        "checks": check_cases(report, raw, files[Path("dual.json")], public),
    }
    files[Path("benchmark.json")] = json.dumps(summary, indent=2, ensure_ascii=False).encode()
    for filename in files:
        target = out / filename
        if target.resolve() == path.resolve() or not target.resolve().is_relative_to(out.resolve()):
            raise ValueError("입력 파일 또는 출력 폴더 밖의 경로는 덮어쓸 수 없습니다")
        if target.exists() and not replace:
            raise FileExistsError("기존 결과가 있습니다. 새 경로나 --replace를 사용하세요")
    (out / "trust").mkdir(parents=True, exist_ok=True)
    for filename, contents in files.items():
        (out / filename).write_bytes(contents)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--replace", action="store_true", help="이전 실습용 키와 서명을 교체합니다")
    args = parser.parse_args()
    try:
        result = run(args.report, args.output, replace=args.replace)
    except (OSError, ValueError, InvalidSignature, UnsupportedAlgorithm, RuntimeError) as exc:
        print(f"FAIL {type(exc).__name__} {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
