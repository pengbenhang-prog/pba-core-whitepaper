# -*- coding: utf-8 -*-
"""PBA Core · 基础原语：规范化 JSON、SHA-256、Base58Check、Merkle、PoW。"""
from __future__ import annotations

import hashlib
import hmac
import json

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
HEX64_ZERO = "0" * 64


def canonical(obj) -> str:
    """确定性 JSON：键排序、无多余空格、保留 Unicode。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        if ch not in B58_ALPHABET:
            raise ValueError("invalid base58 character")
        n = n * 58 + B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def b58check_encode(payload: bytes) -> str:
    checksum = sha256_bytes(payload)[:4]
    return b58encode(payload + checksum)


def b58check_decode(text: str) -> bytes:
    raw = b58decode(text)
    if len(raw) < 5:
        raise ValueError("base58check payload too short")
    payload, checksum = raw[:-4], raw[-4:]
    if not hmac.compare_digest(sha256_bytes(payload)[:4], checksum):
        raise ValueError("base58check checksum mismatch")
    return payload


def merkle_root(txids: list[str]) -> str:
    """SHA-256 Merkle 根。奇数节点复制最后一个；叶子/节点做域分离。"""
    if not txids:
        return sha256_hex(b"PBA-MERKLE-EMPTY")
    level = [bytes.fromhex(t) for t in txids]
    for t in level:
        if len(t) != 32:
            raise ValueError("txid must be 32 bytes")
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            sha256_bytes(b"PBA-MERKLE-NODE" + level[i] + level[i + 1])
            for i in range(0, len(level), 2)
        ]
    return level[0].hex()


def has_leading_zero_hex(digest_hex: str, difficulty: int) -> bool:
    if difficulty < 0 or difficulty > 64:
        raise ValueError("difficulty must be 0..64 hexadecimal zeros")
    return digest_hex.startswith("0" * difficulty)
