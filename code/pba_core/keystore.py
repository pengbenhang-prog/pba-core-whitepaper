# -*- coding: utf-8 -*-
"""PBA Core · 私钥封存：Argon2id + AES-256-GCM。

设计：
  - Argon2id 从口令派生 256-bit 密钥（默认 64 MiB / t=3 / p=4，参数可调）
  - AES-256-GCM 认证加密，头部整体作为 AAD；改任意字段都会解密失败
  - 私钥只在解密后的内存里出现，落盘文件始终是密文
  - 文件格式是 JSON，方便离线检查和长期保存，但内容只有密文与公开参数
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .dualsig import DualKey
from .primitives import canonical

MAGIC = "PBA-KEYSTORE-V1"
DEFAULT_MEM_KIB = 65536      # 64 MiB
DEFAULT_TIME = 3
DEFAULT_PARALLEL = 4
MIN_PASSPHRASE = 8
MAX_MEM_KIB = 262144         # 256 MiB，防止恶意头部造成内存 DoS
MAX_TIME = 20
MAX_PARALLEL = 16


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _check_params(mem_kib: int, time_cost: int, parallelism: int) -> None:
    if not (8 <= mem_kib <= MAX_MEM_KIB):
        raise ValueError("Argon2 memory must be 8..262144 KiB")
    if not (1 <= time_cost <= MAX_TIME):
        raise ValueError("Argon2 time_cost must be 1..20")
    if not (1 <= parallelism <= MAX_PARALLEL):
        raise ValueError("Argon2 parallelism must be 1..16")


def _derive(passphrase: str, salt: bytes, mem_kib: int, time_cost: int, parallelism: int) -> bytearray:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
    _check_params(mem_kib, time_cost, parallelism)
    raw = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=mem_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )
    return bytearray(raw)


def _wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def seal_bytes(data: bytes, passphrase: str, *, label: str = "",
               mem_kib: int = DEFAULT_MEM_KIB, time_cost: int = DEFAULT_TIME,
               parallelism: int = DEFAULT_PARALLEL, meta: dict | None = None) -> bytes:
    """把任意字节封装成 JSON 密文文件内容。"""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = {
        "v": 1,
        "kdf": "argon2id",
        "mem_kib": int(mem_kib),
        "time_cost": int(time_cost),
        "parallelism": int(parallelism),
        "salt_b64": _b64e(salt),
        "cipher": "AES-256-GCM",
        "nonce_b64": _b64e(nonce),
        "label": str(label)[:64],
        "created": int(time.time()),
        "meta": meta or {},
    }
    aad = canonical(header).encode("utf-8")
    key = _derive(passphrase, salt, mem_kib, time_cost, parallelism)
    try:
        ct = AESGCM(bytes(key)).encrypt(nonce, bytes(data), aad)
    finally:
        _wipe(key)
    doc = {"magic": MAGIC, "header": header, "ciphertext_b64": _b64e(ct)}
    return canonical(doc).encode("utf-8")


def unseal_bytes(blob: bytes, passphrase: str) -> bytes:
    """解开 seal_bytes 的输出；口令错、头部被改、正文被改都会失败。"""
    try:
        doc = json.loads(bytes(blob).decode("utf-8"))
    except Exception as exc:
        raise ValueError("not a PBA keystore JSON file") from exc
    if doc.get("magic") != MAGIC or not isinstance(doc.get("header"), dict):
        raise ValueError("not a PBA keystore file")
    header = doc["header"]
    if header.get("v") != 1 or header.get("kdf") != "argon2id" or header.get("cipher") != "AES-256-GCM":
        raise ValueError("unsupported keystore parameters")
    _check_params(int(header["mem_kib"]), int(header["time_cost"]), int(header["parallelism"]))
    salt = _b64d(header["salt_b64"])
    nonce = _b64d(header["nonce_b64"])
    if len(salt) != 16 or len(nonce) != 12:
        raise ValueError("invalid salt/nonce length")
    aad = canonical(header).encode("utf-8")
    key = _derive(passphrase, salt, int(header["mem_kib"]),
                  int(header["time_cost"]), int(header["parallelism"]))
    try:
        return AESGCM(bytes(key)).decrypt(nonce, _b64d(doc["ciphertext_b64"]), aad)
    except InvalidTag as exc:
        raise ValueError("wrong passphrase, or keystore has been tampered with") from exc
    finally:
        _wipe(key)


def _atomic_write(path: str | Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def seal_keypair(key: DualKey, passphrase: str, path: str | Path, *,
                 mem_kib: int = DEFAULT_MEM_KIB, time_cost: int = DEFAULT_TIME,
                 parallelism: int = DEFAULT_PARALLEL, label: str = "") -> Path:
    """把双密钥对加密封存到 path。返回实际路径。"""
    secret = canonical(key.export_secret()).encode("utf-8")
    blob = seal_bytes(
        secret, passphrase, label=label, mem_kib=mem_kib,
        time_cost=time_cost, parallelism=parallelism,
        meta={"type": "PBA-DUAL-KEY", "address": key.address, "suite": "S1"},
    )
    _atomic_write(path, blob)
    return Path(path)


def unseal_keypair(path: str | Path, passphrase: str) -> DualKey:
    """从加密封存文件恢复双密钥对。"""
    blob = Path(path).read_bytes()
    secret = unseal_bytes(blob, passphrase)
    try:
        doc = json.loads(secret.decode("utf-8"))
    except Exception as exc:
        raise ValueError("decrypted key bundle is not valid JSON") from exc
    return DualKey.from_secret_bundle(doc)


def seal_file(in_path: str | Path, out_path: str | Path, passphrase: str, *,
              mem_kib: int = DEFAULT_MEM_KIB, time_cost: int = DEFAULT_TIME,
              parallelism: int = DEFAULT_PARALLEL, label: str = "") -> Path:
    data = Path(in_path).read_bytes()
    blob = seal_bytes(data, passphrase, label=label, mem_kib=mem_kib,
                      time_cost=time_cost, parallelism=parallelism,
                      meta={"type": "PBA-FILE", "name": Path(in_path).name})
    _atomic_write(out_path, blob)
    return Path(out_path)


def unseal_file(in_path: str | Path, out_path: str | Path, passphrase: str) -> Path:
    data = unseal_bytes(Path(in_path).read_bytes(), passphrase)
    _atomic_write(out_path, data)
    return Path(out_path)


def read_header(path: str | Path) -> dict:
    """只读看头部参数，不需要口令；不会解密正文。"""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("magic") != MAGIC:
        raise ValueError("not a PBA keystore file")
    return doc.get("header", {})
