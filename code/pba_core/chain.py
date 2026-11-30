# -*- coding: utf-8 -*-
"""PBA Core · 单机链：SHA-256 哈希链 + Merkle 根 + 前导零 PoW + 账户/nonce 防重放。

这不是一条有 P2P 共识的公链，而是一条可验证、可持久化、可锚定到公链的
“个人链/应用链”内核。多节点共识、P2P 广播、难度调整不在本文件范围内。
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .dualsig import DualKey, is_valid_address, verify_dual_detailed
from .primitives import HEX64_ZERO, canonical, has_leading_zero_hex, merkle_root, sha256_hex

DEFAULT_CHAIN_ID = "PBA-CHAIN-1"
DEFAULT_DIFFICULTY = 4
BLOCK_REWARD = 50
MAX_MEMO = 256
MAX_AMOUNT = 10 ** 18
MAX_NONCE = 2 ** 63 - 1


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _tx_body_for_id(body: dict) -> dict:
    return {k: v for k, v in body.items() if k != "txid"}


def make_genesis_tx(chain_id: str, founder: str, supply: int, timestamp: int | None = None) -> dict:
    body = {
        "v": 1,
        "type": "genesis",
        "chain": str(chain_id),
        "to": founder,
        "amount": int(supply),
        "timestamp": int(timestamp if timestamp is not None else time.time()),
    }
    txid = sha256_hex(canonical(body).encode("utf-8"))
    return {**body, "txid": txid}


def verify_genesis_tx(tx: dict, chain_id: str, founder: str, supply: int) -> tuple[bool, str]:
    if not isinstance(tx, dict):
        return False, "genesis tx must be an object"
    if tx.get("v") != 1 or tx.get("type") != "genesis":
        return False, "not a genesis tx"
    if tx.get("chain") != chain_id:
        return False, "genesis chain id mismatch"
    if tx.get("to") != founder:
        return False, "genesis founder mismatch"
    if tx.get("amount") != int(supply):
        return False, "genesis supply mismatch"
    if not _is_int(tx.get("timestamp")) or tx["timestamp"] < 0:
        return False, "genesis timestamp invalid"
    expected = sha256_hex(canonical(_tx_body_for_id(tx)).encode("utf-8"))
    if tx.get("txid") != expected:
        return False, "genesis txid mismatch"
    return True, "genesis ok"


def build_tx(key: DualKey, to: str, amount: int, fee: int, nonce: int,
             chain_id: str, timestamp: int | None = None, memo: str = "") -> dict:
    """构造并双签一笔转账。nonce 从 1 开始，每账户严格递增。"""
    if not is_valid_address(to):
        raise ValueError("recipient is not a valid PBA address")
    if not _is_int(amount) or amount <= 0 or amount > MAX_AMOUNT:
        raise ValueError("amount must be a positive integer within range")
    if not _is_int(fee) or fee < 0 or fee > MAX_AMOUNT:
        raise ValueError("fee must be a non-negative integer within range")
    if not _is_int(nonce) or not (1 <= nonce <= MAX_NONCE):
        raise ValueError("nonce must be 1..2^63-1")
    if not isinstance(memo, str) or len(memo.encode("utf-8")) > MAX_MEMO:
        raise ValueError("memo is too long")
    body = {
        "v": 1,
        "type": "transfer",
        "chain": str(chain_id),
        "suite": "S1",
        "from": key.address,
        "to": to,
        "amount": int(amount),
        "fee": int(fee),
        "nonce": int(nonce),
        "timestamp": int(timestamp if timestamp is not None else time.time()),
        "memo": memo,
        "pub": key.public_bundle(),
    }
    message = canonical(body).encode("utf-8")
    return {"body": body, "sig": key.sign(message), "txid": sha256_hex(message)}


def verify_tx(tx: dict, chain_id: str, *, expected_nonce: int | None = None,
              spendable: int | None = None) -> tuple[bool, str]:
    """静态 + 双签 + 可选账户状态校验。任何一项失败都拒绝。"""
    if not isinstance(tx, dict) or not isinstance(tx.get("body"), dict):
        return False, "tx must contain a body object"
    body = tx["body"]
    sig = tx.get("sig")
    if body.get("v") != 1 or body.get("type") != "transfer" or body.get("suite") != "S1":
        return False, "unsupported transaction type/suite"
    if body.get("chain") != chain_id:
        return False, "chain id mismatch (replay from another chain)"
    sender, receiver = body.get("from"), body.get("to")
    if not is_valid_address(sender) or not is_valid_address(receiver):
        return False, "invalid sender/receiver address"
    if sender == receiver:
        return False, "self transfer is not allowed"
    for field_name in ("amount", "fee", "nonce", "timestamp"):
        if not _is_int(body.get(field_name)):
            return False, f"{field_name} must be an integer"
    if not (0 < body["amount"] <= MAX_AMOUNT):
        return False, "amount out of range"
    if not (0 <= body["fee"] <= MAX_AMOUNT):
        return False, "fee out of range"
    if not (1 <= body["nonce"] <= MAX_NONCE):
        return False, "nonce out of range"
    if body["timestamp"] < 0:
        return False, "timestamp out of range"
    memo = body.get("memo", "")
    if not isinstance(memo, str) or len(memo.encode("utf-8")) > MAX_MEMO:
        return False, "memo invalid"
    pub = body.get("pub")
    if not isinstance(pub, dict):
        return False, "missing public key bundle"
    if not isinstance(sig, dict):
        return False, "missing signature"
    if sig.get("mode") != "DUAL_ONLY":
        return False, "single-signature or downgraded mode rejected"

    expected_id = sha256_hex(canonical(body).encode("utf-8"))
    if tx.get("txid") != expected_id:
        return False, "txid does not match body"
    if not is_valid_address(pub.get("address")) or pub.get("address") != sender:
        return False, "public keys do not match sender"
    ok, why = verify_dual_detailed(pub, canonical(body).encode("utf-8"), sig)
    if not ok:
        return False, "dual signature failed: " + why
    if expected_nonce is not None and body["nonce"] != expected_nonce:
        return False, f"nonce mismatch: expected {expected_nonce}, got {body['nonce']}"
    if spendable is not None and body["amount"] + body["fee"] > spendable:
        return False, "insufficient spendable balance"
    return True, "tx ok"


def tx_sender(tx: dict) -> str:
    return tx["body"]["from"]


def tx_spend(tx: dict) -> int:
    return int(tx["body"]["amount"]) + int(tx["body"]["fee"])


@dataclass
class Block:
    height: int
    prev_hash: str
    timestamp: int
    difficulty: int
    miner: str
    transactions: list = field(default_factory=list)
    nonce: int = 0
    hash: str = ""

    def merkle_root(self) -> str:
        ids = []
        for tx in self.transactions:
            txid = tx.get("txid")
            if not isinstance(txid, str) or len(txid) != 64:
                raise ValueError("transaction missing a 32-byte txid")
            ids.append(txid)
        return merkle_root(ids)

    def header(self) -> dict:
        return {
            "v": 1,
            "height": self.height,
            "prev_hash": self.prev_hash,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "miner": self.miner,
            "merkle_root": self.merkle_root(),
            "nonce": self.nonce,
        }

    def compute_hash(self) -> str:
        return sha256_hex(canonical(self.header()).encode("utf-8"))

    def mine(self) -> tuple[int, str, float]:
        """前导零 PoW；返回 (nonce, hash, 耗时秒)。"""
        if not (0 <= self.difficulty <= 16):
            raise ValueError("difficulty must be 0..16")
        start = time.time()
        target = "0" * self.difficulty
        header = self.header()
        header["nonce"] = "__PBA_NONCE__"
        tpl = canonical(header).replace('"__PBA_NONCE__"', "__PBA_NONCE__")
        pre, post = tpl.split("__PBA_NONCE__")
        pre_b, post_b = pre.encode("utf-8"), post.encode("utf-8")
        n = 0
        while True:
            digest = sha256_hex(pre_b + str(n).encode("ascii") + post_b)
            if digest.startswith(target):
                self.nonce = n
                self.hash = digest
                return n, digest, time.time() - start
            n += 1

    def to_dict(self) -> dict:
        return {
            "height": self.height,
            "prev_hash": self.prev_hash,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "miner": self.miner,
            "transactions": self.transactions,
            "nonce": self.nonce,
            "hash": self.hash,
            "merkle_root": self.merkle_root(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        return cls(
            height=int(data["height"]), prev_hash=str(data["prev_hash"]),
            timestamp=int(data["timestamp"]), difficulty=int(data["difficulty"]),
            miner=str(data["miner"]), transactions=list(data.get("transactions", [])),
            nonce=int(data.get("nonce", 0)), hash=str(data.get("hash", "")),
        )


class Chain:
    def __init__(self, chain_id: str = DEFAULT_CHAIN_ID, difficulty: int = DEFAULT_DIFFICULTY):
        self.chain_id = str(chain_id)
        self.difficulty = int(difficulty)
        self.blocks: list[Block] = []
        self.balances: dict[str, int] = {}
        self.nonces: dict[str, int] = {}
        self.mempool: list[dict] = []
        self.genesis_address = ""
        self.genesis_supply = 0

    @property
    def height(self) -> int:
        return len(self.blocks) - 1 if self.blocks else -1

    @property
    def last_hash(self) -> str:
        return self.blocks[-1].hash if self.blocks else HEX64_ZERO

    def genesis(self, founder: str, supply: int, timestamp: int | None = None,
                difficulty: int | None = None) -> Block:
        if self.blocks:
            raise ValueError("genesis already exists")
        if not is_valid_address(founder):
            raise ValueError("founder address invalid")
        if not _is_int(supply) or supply <= 0 or supply > MAX_AMOUNT:
            raise ValueError("supply out of range")
        if difficulty is None:
            difficulty = self.difficulty
        self.difficulty = int(difficulty)
        self.genesis_address = founder
        self.genesis_supply = int(supply)
        genesis_tx = make_genesis_tx(self.chain_id, founder, supply, timestamp)
        block = Block(0, HEX64_ZERO, int(genesis_tx["timestamp"]), self.difficulty,
                      founder, [genesis_tx])
        block.mine()
        self.blocks.append(block)
        self.balances[founder] = int(supply)
        self.nonces[founder] = 0
        return block

    def balance(self, address: str) -> int:
        return int(self.balances.get(address, 0))

    def nonce(self, address: str) -> int:
        return int(self.nonces.get(address, 0))

    def submit(self, tx: dict) -> tuple[bool, str]:
        ok, why = verify_tx(tx, self.chain_id)
        if not ok:
            return False, why
        txid = tx["txid"]
        if any(t.get("txid") == txid for t in self.mempool):
            return False, "duplicate tx in mempool"
        if any(t.get("txid") == txid for b in self.blocks for t in b.transactions):
            return False, "tx already on chain"
        sender = tx_sender(tx)
        pending = [t for t in self.mempool if tx_sender(t) == sender]
        expected = self.nonce(sender) + len(pending) + 1
        pending_spend = sum(tx_spend(t) for t in pending)
        spendable = self.balance(sender) - pending_spend
        ok, why = verify_tx(tx, self.chain_id, expected_nonce=expected, spendable=spendable)
        if not ok:
            return False, why
        self.mempool.append(tx)
        return True, txid

    def mine_block(self, miner_address: str | None = None) -> Block:
        if not self.blocks:
            raise ValueError("call genesis() first")
        miner = miner_address or self.genesis_address
        if not is_valid_address(miner):
            raise ValueError("miner address invalid")

        selected: list[dict] = []
        sim_balances = dict(self.balances)
        sim_nonces = dict(self.nonces)
        for tx in list(self.mempool):
            sender = tx_sender(tx)
            ok, _ = verify_tx(
                tx, self.chain_id,
                expected_nonce=sim_nonces.get(sender, 0) + 1,
                spendable=sim_balances.get(sender, 0),
            )
            if not ok:
                continue
            selected.append(tx)
            sim_balances[sender] = sim_balances.get(sender, 0) - tx_spend(tx)
            sim_nonces[sender] = tx["body"]["nonce"]

        block = Block(
            height=self.height + 1,
            prev_hash=self.last_hash,
            timestamp=max(int(time.time()), self.blocks[-1].timestamp),
            difficulty=self.difficulty,
            miner=miner,
            transactions=selected,
        )
        block.mine()
        self.blocks.append(block)
        self._apply_block(block)
        selected_ids = {t["txid"] for t in selected}
        self.mempool = [t for t in self.mempool if t.get("txid") not in selected_ids]
        return block

    def _apply_block(self, block: Block) -> None:
        if block.height == 0:
            if len(block.transactions) != 1:
                raise ValueError("genesis block must contain exactly one genesis tx")
            ok, why = verify_genesis_tx(block.transactions[0], self.chain_id,
                                        self.genesis_address, self.genesis_supply)
            if not ok:
                raise ValueError("invalid genesis tx: " + why)
            self.balances[self.genesis_address] = self.genesis_supply
            self.nonces.setdefault(self.genesis_address, 0)
            return
        for tx in block.transactions:
            sender = tx_sender(tx)
            ok, why = verify_tx(tx, self.chain_id,
                                expected_nonce=self.nonce(sender) + 1,
                                spendable=self.balance(sender))
            if not ok:
                raise ValueError("invalid tx in block: " + why)
            self.balances[sender] = self.balance(sender) - tx_spend(tx)
            self.balances[tx["body"]["to"]] = self.balance(tx["body"]["to"]) + tx["body"]["amount"]
            self.nonces[sender] = tx["body"]["nonce"]
        self.balances[block.miner] = self.balance(block.miner) + BLOCK_REWARD

    def validate(self) -> tuple[bool, str]:
        if not self.blocks:
            return False, "empty chain"
        if not self.genesis_address or self.genesis_supply <= 0:
            return False, "missing genesis config"
        first = self.blocks[0]
        if first.height != 0 or first.prev_hash != HEX64_ZERO:
            return False, "bad genesis header"
        if len(first.transactions) != 1:
            return False, "genesis block must contain exactly one tx"
        ok, why = verify_genesis_tx(first.transactions[0], self.chain_id,
                                    self.genesis_address, self.genesis_supply)
        if not ok:
            return False, "genesis invalid: " + why

        balances = {self.genesis_address: self.genesis_supply}
        nonces = {self.genesis_address: 0}
        seen = {first.transactions[0]["txid"]}

        prev = None
        for index, block in enumerate(self.blocks):
            if block.height != index:
                return False, f"height mismatch at {index}"
            if block.difficulty != self.difficulty:
                return False, f"difficulty mismatch at {index}"
            if not is_valid_address(block.miner):
                return False, f"invalid miner address at {index}"
            if not has_leading_zero_hex(block.hash, block.difficulty):
                return False, f"PoW missing at {index}"
            try:
                computed_hash = block.compute_hash()
                block.merkle_root()
            except Exception as exc:
                return False, f"block structure invalid at {index}: {str(exc)[:80]}"
            if computed_hash != block.hash:
                return False, f"hash mismatch at {index}"
            if index == 0:
                if block.prev_hash != HEX64_ZERO:
                    return False, "genesis prev hash not zero"
            else:
                if block.prev_hash != prev.hash:
                    return False, f"prev hash mismatch at {index}"
                if block.timestamp < prev.timestamp:
                    return False, f"timestamp went backwards at {index}"

            if index == 0:
                prev = block
                continue
            for tx in block.transactions:
                if not isinstance(tx, dict) or not isinstance(tx.get("txid"), str):
                    return False, f"malformed tx at {index}"
                if tx["txid"] in seen:
                    return False, f"duplicate txid at {index}"
                seen.add(tx["txid"])
                sender = tx_sender(tx)
                ok, why = verify_tx(tx, self.chain_id,
                                    expected_nonce=nonces.get(sender, 0) + 1,
                                    spendable=balances.get(sender, 0))
                if not ok:
                    return False, f"tx invalid at {index}: " + why
                balances[sender] = balances.get(sender, 0) - tx_spend(tx)
                receiver = tx["body"]["to"]
                balances[receiver] = balances.get(receiver, 0) + tx["body"]["amount"]
                nonces[sender] = tx["body"]["nonce"]
            balances[block.miner] = balances.get(block.miner, 0) + BLOCK_REWARD
            prev = block

        if balances != self.balances:
            return False, "ledger balance mismatch"
        if nonces != self.nonces:
            return False, "ledger nonce mismatch"
        return True, "chain ok"

    def to_dict(self) -> dict:
        return {
            "v": 1,
            "chain_id": self.chain_id,
            "difficulty": self.difficulty,
            "genesis_address": self.genesis_address,
            "genesis_supply": self.genesis_supply,
            "block_reward": BLOCK_REWARD,
            "blocks": [b.to_dict() for b in self.blocks],
            "balances": self.balances,
            "nonces": self.nonces,
            "mempool": self.mempool,
        }

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
        return path

    @classmethod
    def load(cls, path: str | Path, validate: bool = True) -> "Chain":
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        chain = cls(doc["chain_id"], int(doc["difficulty"]))
        chain.genesis_address = str(doc["genesis_address"])
        chain.genesis_supply = int(doc["genesis_supply"])
        chain.blocks = [Block.from_dict(b) for b in doc["blocks"]]
        chain.balances = {k: int(v) for k, v in doc.get("balances", {}).items()}
        chain.nonces = {k: int(v) for k, v in doc.get("nonces", {}).items()}
        chain.mempool = list(doc.get("mempool", []))
        if int(doc.get("block_reward", BLOCK_REWARD)) != BLOCK_REWARD:
            raise ValueError("block reward mismatch; this build has a fixed reward")
        if validate:
            ok, why = chain.validate()
            if not ok:
                raise ValueError("loaded chain failed validation: " + why)
        return chain

    def info(self) -> dict:
        return {
            "chain_id": self.chain_id,
            "height": self.height,
            "difficulty": self.difficulty,
            "genesis_address": self.genesis_address,
            "genesis_supply": self.genesis_supply,
            "block_reward": BLOCK_REWARD,
            "last_hash": self.last_hash,
            "mempool": len(self.mempool),
            "total_balances": sum(self.balances.values()),
        }
