# -*- coding: utf-8 -*-
"""PBA Core · 双密钥签名：ECDSA(secp256k1) + ML-DSA-87，双签双验，无单签路径。

地址体系固定为 `PBA1-` + Base58Check(SHA-256(域分隔 || ECDSA公钥DER || ML-DSA公钥))。
地址只由两把公钥决定，不把算法套件写进前缀；换套件时地址公式不变。
"""
from __future__ import annotations

import base64
import hmac
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dilithium_py.ml_dsa import ML_DSA_87

from .primitives import b58check_decode, b58check_encode, canonical, sha256_bytes, sha256_hex

SUITE = "S1"
ADDRESS_PREFIX = "PBA1-"
ADDRESS_DOMAIN = b"PBA-ADDR-V1\x00"
SIGN_DOMAIN = b"PBA-DUAL-SIGN-V1\x00"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def address_of(ec_pub_der: bytes, ml_pk: bytes) -> str:
    digest = sha256_bytes(ADDRESS_DOMAIN + bytes(ec_pub_der) + bytes(ml_pk))
    return ADDRESS_PREFIX + b58check_encode(digest)


def is_valid_address(address: str) -> bool:
    if not isinstance(address, str) or not address.startswith(ADDRESS_PREFIX):
        return False
    try:
        raw = b58check_decode(address[len(ADDRESS_PREFIX):])
        return len(raw) == 32
    except Exception:
        return False


@dataclass(repr=False, eq=False)
class DualKey:
    """一把身份 = 两把私钥。私钥对象只在内存里；落盘必须走 keystore.seal_keypair。"""

    _ec_private: ec.EllipticCurvePrivateKey
    _ml_sk: bytes
    _ml_pk: bytes

    def __repr__(self) -> str:
        return f"DualKey(address={self.address})"

    @classmethod
    def generate(cls) -> "DualKey":
        ec_private = ec.generate_private_key(ec.SECP256K1())
        ml_pk, ml_sk = ML_DSA_87.keygen()
        return cls(ec_private, bytes(ml_sk), bytes(ml_pk))

    @classmethod
    def from_secret_bundle(cls, data: dict) -> "DualKey":
        if data.get("type") != "PBA-DUAL-SECRET" or data.get("v") != 1:
            raise ValueError("not a PBA dual-key secret bundle")
        if data.get("suite") != SUITE:
            raise ValueError("unsupported suite: " + str(data.get("suite")))
        ec_der = b64d(data["ec_private_der_b64"])
        ml_sk = b64d(data["mldsa_sk_b64"])
        ec_private = serialization.load_der_private_key(ec_der, password=None)
        if not isinstance(ec_private, ec.EllipticCurvePrivateKey):
            raise ValueError("ec private key is not an EC key")
        if not isinstance(ec_private.curve, ec.SECP256K1):
            raise ValueError("ec private key is not secp256k1")
        try:
            ml_pk = bytes(ML_DSA_87.pk_from_sk(ml_sk))
        except Exception as exc:
            raise ValueError("cannot derive ML-DSA public key from secret") from exc
        return cls(ec_private, ml_sk, ml_pk)

    @property
    def ec_pub_der(self) -> bytes:
        return self._ec_private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @property
    def ml_pk(self) -> bytes:
        return self._ml_pk

    @property
    def ml_sk(self) -> bytes:
        return self._ml_sk

    @property
    def address(self) -> str:
        return address_of(self.ec_pub_der, self._ml_pk)

    def public_bundle(self) -> dict:
        return {
            "v": 1,
            "suite": SUITE,
            "address": self.address,
            "ecdsa_der_b64": b64e(self.ec_pub_der),
            "mldsa_b64": b64e(self._ml_pk),
        }

    def export_secret(self) -> dict:
        ec_der = self._ec_private.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return {
            "v": 1,
            "type": "PBA-DUAL-SECRET",
            "suite": SUITE,
            "address": self.address,
            "ec_private_der_b64": b64e(ec_der),
            "mldsa_sk_b64": b64e(self._ml_sk),
            "public": self.public_bundle(),
        }

    def sign(self, message: bytes) -> dict:
        """双签。返回的 mode 固定 DUAL_ONLY，调用方不能挑一条腿。"""
        message = bytes(message)
        signed = SIGN_DOMAIN + message
        ec_sig = self._ec_private.sign(signed, ec.ECDSA(hashes.SHA256()))
        ml_sig = bytes(ML_DSA_87.sign(self._ml_sk, signed))
        return {
            "v": 1,
            "suite": SUITE,
            "mode": "DUAL_ONLY",
            "ecdsa_b64": b64e(ec_sig),
            "mldsa87_b64": b64e(ml_sig),
        }


def verify_dual(public: dict, message: bytes, signature: dict) -> bool:
    """双验：两条腿都跑，两条都过才为 True。缺字段、改 mode、任一失败均为 False。"""
    ok, _ = verify_dual_detailed(public, message, signature)
    return ok


def verify_dual_detailed(public: dict, message: bytes, signature: dict) -> tuple[bool, str]:
    if not isinstance(public, dict) or not isinstance(signature, dict):
        return False, "public/signature must be objects"
    if public.get("v") != 1 or public.get("suite") != SUITE:
        return False, "unsupported public key bundle"
    if signature.get("v") != 1 or signature.get("suite") != SUITE:
        return False, "unsupported signature suite"
    if signature.get("mode") != "DUAL_ONLY":
        return False, "single-signature or downgraded mode rejected"

    for field in ("ecdsa_der_b64", "mldsa_b64"):
        if not public.get(field):
            return False, "public bundle missing " + field
    for field in ("ecdsa_b64", "mldsa87_b64"):
        if not signature.get(field):
            return False, "signature missing " + field

    try:
        ec_pub_der = b64d(public["ecdsa_der_b64"])
        ml_pk = b64d(public["mldsa_b64"])
        expected = address_of(ec_pub_der, ml_pk)
        if not hmac.compare_digest(str(public.get("address", "")), expected):
            return False, "public keys do not match address"
    except Exception:
        return False, "malformed public key bundle"

    signed = SIGN_DOMAIN + bytes(message)
    ec_ok = False
    ml_ok = False

    try:
        ec_pub = serialization.load_der_public_key(ec_pub_der)
        if not isinstance(ec_pub, ec.EllipticCurvePublicKey):
            return False, "ECDSA public key is not an EC key"
        if not isinstance(ec_pub.curve, ec.SECP256K1):
            return False, "ECDSA public key is not secp256k1"
        ec_pub.verify(b64d(signature["ecdsa_b64"]), signed, ec.ECDSA(hashes.SHA256()))
        ec_ok = True
    except (InvalidSignature, ValueError, TypeError):
        ec_ok = False
    except Exception:
        ec_ok = False

    try:
        ml_ok = bool(ML_DSA_87.verify(ml_pk, signed, b64d(signature["mldsa87_b64"])))
    except Exception:
        ml_ok = False

    if not ec_ok:
        return False, "ECDSA leg failed"
    if not ml_ok:
        return False, "ML-DSA-87 leg failed"
    return True, "dual signature ok"


def make_migration(old_key: DualKey, new_key: DualKey, reason: str,
                  chain_id: str, timestamp: int | None = None) -> dict:
    """迁移证明：旧地址与新地址各自双签同一份声明，证明同一控制者。"""
    statement = {
        "v": 1,
        "type": "PBA-MIGRATION",
        "chain": str(chain_id),
        "old": old_key.public_bundle(),
        "new": new_key.public_bundle(),
        "reason": str(reason)[:256],
        "timestamp": int(timestamp if timestamp is not None else time.time()),
    }
    message = canonical(statement).encode("utf-8")
    return {
        "statement": statement,
        "old_sig": old_key.sign(message),
        "new_sig": new_key.sign(message),
    }


def verify_migration(proof: dict, expected_old_address: str,
                     chain_id: str | None = None) -> tuple[bool, str]:
    """验证迁移证明。必须提供外部信任锚 expected_old_address，否则拒绝。"""
    if not expected_old_address:
        return False, "trust anchor required: expected_old_address"
    if not isinstance(proof, dict):
        return False, "proof must be an object"
    statement = proof.get("statement")
    if not isinstance(statement, dict):
        return False, "missing statement"
    if statement.get("v") != 1 or statement.get("type") != "PBA-MIGRATION":
        return False, "unsupported migration statement"
    if chain_id is not None and statement.get("chain") != chain_id:
        return False, "chain id mismatch"
    old = statement.get("old")
    new = statement.get("new")
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False, "missing old/new public bundle"
    if not hmac.compare_digest(str(old.get("address", "")), str(expected_old_address)):
        return False, "old address does not match trust anchor"

    message = canonical(statement).encode("utf-8")
    ok_old, why_old = verify_dual_detailed(old, message, proof.get("old_sig", {}))
    if not ok_old:
        return False, "old signature failed: " + why_old
    ok_new, why_new = verify_dual_detailed(new, message, proof.get("new_sig", {}))
    if not ok_new:
        return False, "new signature failed: " + why_new
    return True, "migration proof ok"


def pubkey_fingerprint(public: dict) -> str:
    """公钥包指纹，用于地址之外的展示/比对。"""
    return sha256_hex(canonical(public).encode("utf-8"))[:16].upper()
