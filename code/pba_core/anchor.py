# -*- coding: utf-8 -*-
"""PBA Core · 公链锚定：把本链最新块哈希写进 BTC OP_RETURN / EVM calldata。

本模块只生成“可广播的载荷”，不持有私钥、不连网、不代签、不代付 gas。
真正广播必须由你在钱包里确认；任何人拿到载荷都能验证它与本链的对应关系。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .chain import Chain
from .primitives import canonical, sha256_hex

ANCHOR_MAGIC = b"PBA1"


def _check_hash(block_hash: str) -> bytes:
    if not isinstance(block_hash, str) or len(block_hash) != 64:
        raise ValueError("block hash must be 64 hex chars")
    return bytes.fromhex(block_hash)


def build_anchor_payload(block_hash: str, height: int, chain_id: str,
                         timestamp: int | None = None) -> bytes:
    if not (0 <= int(height) < 2 ** 64):
        raise ValueError("height out of uint64 range")
    ts = int(timestamp if timestamp is not None else time.time())
    if not (0 <= ts < 2 ** 64):
        raise ValueError("timestamp out of uint64 range")
    chain_bytes = str(chain_id).encode("utf-8")[:8]
    payload = ANCHOR_MAGIC + _check_hash(block_hash) + int(height).to_bytes(8, "big") \
        + ts.to_bytes(8, "big") + chain_bytes
    if len(payload) > 80:
        raise ValueError("anchor payload exceeds Bitcoin OP_RETURN 80-byte limit")
    return payload


def bitcoin_op_return_script(payload: bytes) -> str:
    if not (1 <= len(payload) <= 80):
        raise ValueError("OP_RETURN payload must be 1..80 bytes")
    if len(payload) <= 75:
        push = bytes([len(payload)])
    else:
        push = b"\x4c" + bytes([len(payload)])
    return "6a" + (push + payload).hex()


def evm_calldata(payload: bytes) -> str:
    # 不做 ABI 编码：这是原始 calldata，合约按 PBA1 魔数解析。
    return "0x" + payload.hex()


def build_anchor_doc(chain: Chain, timestamp: int | None = None) -> dict:
    if not chain.blocks:
        raise ValueError("chain has no blocks")
    block = chain.blocks[-1]
    payload = build_anchor_payload(block.hash, block.height, chain.chain_id, timestamp)
    return {
        "v": 1,
        "type": "PBA-PUBLIC-ANCHOR",
        "chain_id": chain.chain_id,
        "block_hash": block.hash,
        "height": block.height,
        "block_merkle_root": block.merkle_root(),
        "timestamp": int(timestamp if timestamp is not None else time.time()),
        "payload_hex": payload.hex(),
        "bitcoin_op_return_script_hex": bitcoin_op_return_script(payload),
        "evm_calldata_hex": evm_calldata(payload),
        "instructions": [
            "Bitcoin: 把 bitcoin_op_return_script_hex 作为一笔交易的 OP_RETURN 输出；需要你自己的 UTXO 和矿工费。",
            "EVM: 把 evm_calldata_hex 作为 to=合约地址 的 data 字段；需要你自己的钱包和 gas。",
            "本工具不持有私钥、不连网、不广播；签名与付费必须由你在钱包里确认。",
        ],
    }


def verify_anchor_doc(doc: dict, chain: Chain) -> tuple[bool, str]:
    """验证锚定文档确实指向本链的某个块。"""
    if doc.get("type") != "PBA-PUBLIC-ANCHOR" or doc.get("v") != 1:
        return False, "not a PBA anchor document"
    if doc.get("chain_id") != chain.chain_id:
        return False, "chain id mismatch"
    height = int(doc.get("height", -1))
    if not (0 <= height < len(chain.blocks)):
        return False, "height out of range"
    block = chain.blocks[height]
    if doc.get("block_hash") != block.hash:
        return False, "block hash mismatch"
    if doc.get("block_merkle_root") != block.merkle_root():
        return False, "merkle root mismatch"
    try:
        payload = build_anchor_payload(block.hash, height, chain.chain_id, int(doc["timestamp"]))
    except Exception as exc:
        return False, "payload rebuild failed: " + str(exc)
    if payload.hex() != doc.get("payload_hex"):
        return False, "payload mismatch"
    if bitcoin_op_return_script(payload) != doc.get("bitcoin_op_return_script_hex"):
        return False, "bitcoin script mismatch"
    if evm_calldata(payload) != doc.get("evm_calldata_hex"):
        return False, "evm calldata mismatch"
    return True, "anchor ok"


SOLIDITY_CONTRACT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PBAAnchor
/// @notice 只写事件、不存状态，最省 gas；事件日志就是永久锚定记录。
contract PBAAnchor {
    event Anchored(
        bytes32 indexed blockHash,
        uint64 height,
        uint64 timestamp,
        string chainId
    );

    function anchor(
        bytes32 blockHash,
        uint64 height,
        uint64 timestamp,
        string calldata chainId
    ) external {
        emit Anchored(blockHash, height, timestamp, chainId);
    }
}
"""


def write_anchor_bundle(chain: Chain, out_dir: str | Path, timestamp: int | None = None) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    doc = build_anchor_doc(chain, timestamp)
    (out / "anchor.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "bitcoin_op_return.txt").write_text(
        "PBA public anchor / Bitcoin OP_RETURN\n"
        "script_hex:\n" + doc["bitcoin_op_return_script_hex"] + "\n",
        encoding="utf-8",
    )
    (out / "evm_calldata.txt").write_text(
        "PBA public anchor / EVM raw calldata\n"
        "data:\n" + doc["evm_calldata_hex"] + "\n",
        encoding="utf-8",
    )
    (out / "PBAAnchor.sol").write_text(SOLIDITY_CONTRACT, encoding="utf-8")
    return doc


def anchor_fingerprint(doc: dict) -> str:
    return sha256_hex(canonical(doc).encode("utf-8"))
