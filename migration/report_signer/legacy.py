"""전환 전 시스템의 계약을 재현한다. 입력은 원문 바이트, 출력은 분리 서명이다."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sign(key: rsa.RSAPrivateKey, report: bytes) -> bytes:
    return key.sign(report, PSS, hashes.SHA256())


def verify(key: rsa.RSAPublicKey, report: bytes, signature: bytes) -> None:
    key.verify(signature, report, PSS, hashes.SHA256())
