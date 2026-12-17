"""관제 보고서용 서명 어댑터. 각 정책은 수신 측에서 독립적으로 지정한다."""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, rsa

from . import legacy

RSA = "RSA-PSS-3072-SHA256"
ML = "ML-DSA-65"
POLICIES = {"legacy": (RSA,), "dual": (RSA, ML), "pqc": (ML,)}
FILES = {RSA: "rsa.pem", ML: "mldsa65.pem"}
MAX_ENVELOPE = 16 * 1024
MAX_REPORT = 4 * 1024 * 1024
SPKI = serialization.PublicFormat.SubjectPublicKeyInfo


def algorithms(policy: str) -> tuple[str, ...]:
    if policy not in POLICIES:
        raise ValueError("지원하지 않는 정책")
    return POLICIES[policy]


def fresh_demo_keys() -> dict:
    """서명자는 비밀 키를 메모리에만 유지한다."""
    return {
        RSA: rsa.generate_private_key(public_exponent=65537, key_size=3072),
        ML: mldsa.MLDSA65PrivateKey.generate(),
    }


def read_limited(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if not value or len(value) > limit:
        raise ValueError(f"빈 파일 또는 크기 제한 초과 ({limit} B)")
    return value


def load_trust(directory: Path, policy: str) -> dict:
    """검증기가 지정한 저장소만 참조한다. 서명 파일에서 키 경로를 받지 않는다."""
    keys = {}
    for alg in algorithms(policy):
        pem = read_limited(directory / FILES[alg], MAX_ENVELOPE)
        keys[alg] = serialization.load_pem_public_key(pem)
    return keys


def _header(public: dict, policy: str) -> dict:
    key_ids = {}
    for alg in algorithms(policy):
        key = public.get(alg)
        if alg == RSA:
            if (not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072
                    or key.public_numbers().e != 65537):
                raise ValueError("올바른 RSA-3072 공개 키가 필요합니다")
        elif not isinstance(key, mldsa.MLDSA65PublicKey):
            raise ValueError("ML-DSA-65 공개 키가 필요합니다")
        der = key.public_bytes(serialization.Encoding.DER, SPKI)
        key_ids[alg] = hashlib.sha256(der).hexdigest()
    return {"format": "shiftlog/v1", "policy": policy, "key_ids": key_ids}


def _encode(value: dict) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


def _message(header: dict, report: bytes) -> bytes:
    if not 0 < len(report) <= MAX_REPORT:
        raise ValueError("보고서 크기가 허용 범위를 벗어났습니다")
    if header["policy"] == "legacy":
        return report  # 구형 검증기의 원문 서명 규약을 유지
    return b"Shiftlog/Report\x00" + _encode(header) + b"\x00" + report


def sign(report: bytes, private: dict, *, policy: str) -> bytes:
    """개인 키 공급자와 정책을 주입받아 JSON 분리 서명을 만든다."""
    required = algorithms(policy)
    if not all(alg in private for alg in required):
        raise ValueError("필수 개인 키가 없습니다")
    public = {alg: private[alg].public_key() for alg in required}
    header = _header(public, policy)
    data = _message(header, report)
    signatures = {}
    for alg in required:
        sig = (legacy.sign(private[RSA], data) if alg == RSA
               else private[ML].sign(data))
        signatures[alg] = base64.b64encode(sig).decode("ascii")
    return _encode({"header": header, "signatures": signatures})


def _unique(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("중복 JSON 키")
    return result


def verify(report: bytes, envelope: bytes, public: dict, *, policy: str,
           raw_legacy: bool = False) -> None:
    """성공 시 None을 반환한다. 필수 서명 하나라도 실패하면 예외로 중단한다."""
    expected = _header(public, policy)
    data = _message(expected, report)
    if len(envelope) > MAX_ENVELOPE:
        raise ValueError("서명 파일 크기 제한 초과")
    if raw_legacy:
        if policy != "legacy":
            raise ValueError("구버전 원시 서명은 legacy 정책에서만 허용합니다")
        return legacy.verify(public[RSA], data, envelope)

    doc = json.loads(envelope.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(doc, dict) or set(doc) != {"header", "signatures"}:
        raise ValueError("알 수 없는 서명 형식")
    if doc["header"] != expected:
        raise InvalidSignature("버전, 정책 또는 신뢰 키 지문 불일치")
    sigs = doc["signatures"]
    required = algorithms(policy)
    if not isinstance(sigs, dict) or set(sigs) != set(required):
        raise InvalidSignature("필수 서명 누락 또는 추가 서명 발견")
    for alg in required:
        if not isinstance(sigs[alg], str):
            raise ValueError("문자열 형식의 Base64 서명이 필요합니다")
        sig = base64.b64decode(sigs[alg], validate=True)
        if base64.b64encode(sig).decode("ascii") != sigs[alg]:
            raise ValueError("비표준 Base64 서명")
        if alg == RSA:
            legacy.verify(public[RSA], data, sig)
        else:
            public[ML].verify(sig, data)
