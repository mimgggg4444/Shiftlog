"""검증한 구형 원문을 전환 서비스가 재서명하고, 구형·신형 파일을 연결하는 증빙을 남긴다."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import report_signer as signer


def fingerprint(key):
    return sha256(key.public_bytes(ser.Encoding.DER, signer.SPKI)).hexdigest()


def receipt(data, old, rsa, envelope, key):
    return json.dumps({
        "format": "shiftlog/migration/v1",
        "attested_by": "migration-service",
        "scope": "verified-legacy-signature-and-reattested-report",
        "report_sha256": sha256(data).hexdigest(),
        "legacy": {"algorithm": signer.RSA, "spki_sha256": fingerprint(rsa),
                   "signature_sha256": sha256(old).hexdigest()},
        "new": {"algorithm": signer.ML, "spki_sha256": fingerprint(key),
                "envelope_sha256": sha256(envelope).hexdigest()},
    }, indent=2, sort_keys=True).encode()


def migrate(report, signature, trusted_rsa, out, audit=None):
    data = signer.read_limited(report, signer.MAX_REPORT)
    old = signer.read_limited(signature, signer.MAX_ENVELOPE)
    rsa = ser.load_pem_public_key(signer.read_limited(trusted_rsa, signer.MAX_ENVELOPE))
    signer.verify(data, old, {signer.RSA: rsa}, policy="legacy", raw_legacy=True)

    if audit is not None:
        public = signer.load_trust(audit, "pqc")
        envelope, record, stamp = [signer.read_limited(out / f, signer.MAX_ENVELOPE)
                                   for f in ("pqc.json", "receipt.json", "receipt.pqc.json")]
        signer.verify(data, envelope, public, policy="pqc")
        signer.verify(record, stamp, public, policy="pqc")
        if record != receipt(data, old, rsa, envelope, public[signer.ML]):
            raise InvalidSignature("receipt mismatch")
        return

    key = mldsa.MLDSA65PrivateKey.generate()
    public = key.public_key()

    def attest(content):
        result = signer.sign(content, {signer.ML: key}, policy="pqc")
        signer.verify(content, result, {signer.ML: public}, policy="pqc")
        return result

    envelope = attest(data)
    record = receipt(data, old, rsa, envelope, public)
    stamp = attest(record)
    out.mkdir(parents=True, exist_ok=False)
    (out / "trust").mkdir()
    (out / "trust/mldsa65.pem").write_bytes(public.public_bytes(ser.Encoding.PEM, signer.SPKI))
    (out / "pqc.json").write_bytes(envelope)
    (out / "receipt.json").write_bytes(record)
    (out / "receipt.pqc.json").write_bytes(stamp)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("report", "legacy_sig", "trusted_rsa", "directory"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--audit", type=Path, metavar="TRUST", help="별도 신뢰 저장소를 사용해 대조만 수행")
    args = parser.parse_args()
    try:
        migrate(args.report, args.legacy_sig, args.trusted_rsa, args.directory, args.audit)
    except (OSError, InvalidSignature, ValueError, UnsupportedAlgorithm, RecursionError) as exc:
        sys.exit(f"REJECT {type(exc).__name__} {exc}")
    print("PASS audit" if args.audit else "PASS migration")
