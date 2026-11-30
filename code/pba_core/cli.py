# -*- coding: utf-8 -*-
"""PBA Core 命令行入口。

在 `01_代码` 目录运行：
  python -m pba_core.cli selftest
  python -m pba_core.cli demo
  python -m pba_core.cli keygen --out my.key --pass "至少8位口令"
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from .agent import make_agent_card, verify_agent_card
from .anchor import write_anchor_bundle
from .chain import DEFAULT_CHAIN_ID, DEFAULT_DIFFICULTY, Chain, build_tx
from .dualsig import DualKey, make_migration, pubkey_fingerprint, verify_migration
from .keystore import (
    DEFAULT_MEM_KIB, DEFAULT_PARALLEL, DEFAULT_TIME,
    read_header, seal_file, seal_keypair, unseal_file, unseal_keypair,
)


def _passphrase(args) -> str:
    if getattr(args, "passphrase", None):
        return args.passphrase
    env = os.environ.get("PBA_PASSPHRASE")
    if env:
        return env
    return getpass.getpass("Passphrase: ")


def _print(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _refuse_overwrite(path, force: bool, what: str) -> None:
    if Path(path).exists() and not force:
        raise SystemExit(f"{what} already exists: {path}; use --force only after you have a backup")


def _keygen(args):
    _refuse_overwrite(args.out, args.force, "encrypted key file")
    key = DualKey.generate()
    path = seal_keypair(
        key, _passphrase(args), args.out, label=args.label,
        mem_kib=args.mem_kib, time_cost=args.time_cost, parallelism=args.parallelism,
    )
    _print({
        "ok": True,
        "address": key.address,
        "public_fingerprint": pubkey_fingerprint(key.public_bundle()),
        "encrypted_key_file": str(path),
        "warning": "私钥只存在于这个加密文件；不要把它和口令放在同一处。",
    })


def _pub(args):
    _refuse_overwrite(args.out, args.force, "public key file")
    key = unseal_keypair(args.key, _passphrase(args))
    public = key.public_bundle()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(public, ensure_ascii=False, indent=2), encoding="utf-8")
    _print({"ok": True, "address": key.address, "public_file": str(out)})


def _seal(args):
    _refuse_overwrite(args.out, args.force, "sealed output")
    path = seal_file(args.input, args.out, _passphrase(args), label=args.label,
                     mem_kib=args.mem_kib, time_cost=args.time_cost,
                     parallelism=args.parallelism)
    _print({"ok": True, "out": str(path), "header": read_header(path)})


def _unseal(args):
    _refuse_overwrite(args.out, args.force, "unsealed output")
    path = unseal_file(args.input, args.out, _passphrase(args))
    _print({"ok": True, "out": str(path), "bytes": Path(path).stat().st_size})


def _info(args):
    _print(read_header(args.input))


def _chain_new(args):
    _refuse_overwrite(args.out, args.force, "chain file")
    founder = unseal_keypair(args.key, _passphrase(args))
    chain = Chain(args.chain_id, args.difficulty)
    block = chain.genesis(founder.address, args.supply)
    if args.out:
        chain.save(args.out)
    _print({"ok": True, "chain": chain.info(), "genesis_hash": block.hash,
            "out": args.out})


def _chain_send(args):
    key = unseal_keypair(args.key, _passphrase(args))
    chain = Chain.load(args.chain)
    tx = build_tx(key, args.to, args.amount, args.fee, args.nonce, chain.chain_id,
                  memo=args.memo)
    ok, why = chain.submit(tx)
    if ok:
        chain.save(args.chain)
    _print({"ok": ok, "reason": why, "txid": tx["txid"]})


def _chain_mine(args):
    miner = unseal_keypair(args.key, _passphrase(args)) if args.key else None
    chain = Chain.load(args.chain)
    block = chain.mine_block(miner.address if miner else None)
    chain.save(args.chain)
    _print({"ok": True, "height": block.height, "hash": block.hash,
            "nonce": block.nonce, "txs": len(block.transactions),
            "chain": chain.info()})


def _chain_verify(args):
    chain = Chain.load(args.chain)
    ok, why = chain.validate()
    _print({"ok": ok, "reason": why, "chain": chain.info()})


def _anchor(args):
    chain = Chain.load(args.chain)
    doc = write_anchor_bundle(chain, args.outdir)
    _print({"ok": True, "outdir": str(Path(args.outdir)),
            "height": doc["height"], "block_hash": doc["block_hash"],
            "bitcoin_op_return_script_hex": doc["bitcoin_op_return_script_hex"],
            "evm_calldata_hex": doc["evm_calldata_hex"],
            "note": "只生成载荷，不广播；签名与 gas 由你的钱包完成。"})


def _agent_card(args):
    key = unseal_keypair(args.key, _passphrase(args))
    expires = int(time.time()) + args.expires_days * 86400
    doc = make_agent_card(key, args.agent_id, args.capability, expires)
    ok, why = verify_agent_card(doc, expected_operator=key.address)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    _print({"ok": ok, "reason": why, "card_id": doc["card_id"], "out": str(out)})


def _migrate(args):
    old = unseal_keypair(args.old_key, _passphrase(args))
    new = unseal_keypair(args.new_key, _passphrase(args))
    proof = make_migration(old, new, args.reason, args.chain_id)
    ok, why = verify_migration(proof, expected_old_address=old.address, chain_id=args.chain_id)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(proof, ensure_ascii=False, indent=2), encoding="utf-8")
    _print({"ok": ok, "reason": why, "old": old.address, "new": new.address, "out": str(out)})


def _demo(args):
    t0 = time.time()
    founder = DualKey.generate()
    alice = DualKey.generate()
    chain = Chain("PBA-DEMO", args.difficulty)
    g = chain.genesis(founder.address, args.supply)
    tx = build_tx(founder, alice.address, 120, 5, 1, chain.chain_id, memo="first transfer")
    ok, why = chain.submit(tx)
    if not ok:
        raise SystemExit("submit failed: " + why)
    b1 = chain.mine_block(founder.address)
    ok, why = chain.validate()
    replay_ok, replay_why = chain.submit(tx)
    if args.out:
        chain.save(args.out)
    _print({
        "ok": ok,
        "reason": why,
        "elapsed_sec": round(time.time() - t0, 2),
        "founder": founder.address,
        "alice": alice.address,
        "genesis_hash": g.hash,
        "block1_hash": b1.hash,
        "block1_nonce": b1.nonce,
        "block1_txs": len(b1.transactions),
        "balances": {"founder": chain.balance(founder.address), "alice": chain.balance(alice.address)},
        "nonces": {"founder": chain.nonce(founder.address), "alice": chain.nonce(alice.address)},
        "replay_rejected": not replay_ok,
        "replay_reason": replay_why,
        "chain_file": args.out,
    })


def _selftest(args):
    print("=== PBA Core selftest ===")
    t0 = time.time()
    k1, k2 = DualKey.generate(), DualKey.generate()
    assert k1.address.startswith("PBA1-") and k1.address != k2.address
    msg = b"pba-selftest-message"
    sig = k1.sign(msg)
    from .dualsig import verify_dual
    assert verify_dual(k1.public_bundle(), msg, sig)
    bad = dict(sig); bad["mldsa87_b64"] = sig["mldsa87_b64"][:-4] + "AAAA"
    assert not verify_dual(k1.public_bundle(), msg, bad)
    bad_mode = dict(sig); bad_mode["mode"] = "ECDSA_ONLY"
    assert not verify_dual(k1.public_bundle(), msg, bad_mode)
    print("[1] dual sign/verify + tamper/downgrade rejected: PASS")

    key_file = Path("_selftest.key")
    seal_keypair(k1, "correct horse battery staple", key_file,
                 mem_kib=1024, time_cost=1, parallelism=1)
    k1b = unseal_keypair(key_file, "correct horse battery staple")
    assert k1b.address == k1.address
    try:
        unseal_keypair(key_file, "wrong passphrase")
        raise AssertionError("wrong passphrase accepted")
    except ValueError:
        pass
    key_file.unlink(missing_ok=True)
    print("[2] Argon2id + AES-256-GCM keystore + wrong-pass rejection: PASS")

    chain = Chain("PBA-SELFTEST", args.difficulty)
    g = chain.genesis(k1.address, 1000)
    tx = build_tx(k1, k2.address, 100, 3, 1, chain.chain_id, memo="selftest")
    assert chain.submit(tx)[0]
    b1 = chain.mine_block(k1.address)
    assert chain.validate()[0]
    replay_ok, replay_why = chain.submit(tx)
    assert not replay_ok
    assert "already on chain" in replay_why or "duplicate" in replay_why
    print("[3] genesis + transfer + PoW + validate + replay rejected: PASS")

    tampered = json.loads(json.dumps(chain.to_dict()))
    tampered["blocks"][1]["transactions"][0]["body"]["amount"] = 999999
    tampered_chain = Chain("PBA-SELFTEST", args.difficulty)
    tampered_chain.genesis_address = chain.genesis_address
    tampered_chain.genesis_supply = chain.genesis_supply
    from .chain import Block
    tampered_chain.blocks = [Block.from_dict(b) for b in tampered["blocks"]]
    tampered_chain.balances = dict(chain.balances)
    tampered_chain.nonces = dict(chain.nonces)
    assert not tampered_chain.validate()[0]
    print("[4] tampered block rejected: PASS")

    from .anchor import build_anchor_doc, verify_anchor_doc
    doc = build_anchor_doc(chain)
    assert verify_anchor_doc(doc, chain)[0]
    assert len(bytes.fromhex(doc["payload_hex"])) <= 80
    print("[5] public-chain anchor payload + verification: PASS")

    card = make_agent_card(k1, "agent-selftest", ["read:archive"], int(time.time()) + 86400)
    assert verify_agent_card(card, expected_operator=k1.address)[0]
    print("[6] AI agent card dual-signature: PASS")

    print(f"ALL PASS in {time.time()-t0:.2f}s")


def build_parser():
    p = argparse.ArgumentParser(description="PBA Core")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp):
        sp.add_argument("--pass", dest="passphrase", help="口令（不传则读环境变量 PBA_PASSPHRASE 或交互输入）")

    sp = sub.add_parser("selftest")
    sp.add_argument("--difficulty", type=int, default=3)
    sp.set_defaults(func=_selftest)

    sp = sub.add_parser("demo")
    sp.add_argument("--difficulty", type=int, default=3)
    sp.add_argument("--supply", type=int, default=1000)
    sp.add_argument("--out", default="")
    sp.set_defaults(func=_demo)

    sp = sub.add_parser("keygen")
    sp.add_argument("--out", required=True)
    sp.add_argument("--label", default="")
    sp.add_argument("--force", action="store_true", help="覆盖已存在的密钥文件（先备份）")
    add_common(sp)
    sp.add_argument("--mem-kib", type=int, default=DEFAULT_MEM_KIB)
    sp.add_argument("--time-cost", type=int, default=DEFAULT_TIME)
    sp.add_argument("--parallelism", type=int, default=DEFAULT_PARALLEL)
    sp.set_defaults(func=_keygen)

    sp = sub.add_parser("pub")
    sp.add_argument("--key", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--force", action="store_true", help="覆盖已存在的公钥文件")
    add_common(sp)
    sp.set_defaults(func=_pub)

    sp = sub.add_parser("seal")
    sp.add_argument("--in", dest="input", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--label", default="")
    sp.add_argument("--force", action="store_true", help="覆盖已存在的封装输出")
    add_common(sp)
    sp.add_argument("--mem-kib", type=int, default=DEFAULT_MEM_KIB)
    sp.add_argument("--time-cost", type=int, default=DEFAULT_TIME)
    sp.add_argument("--parallelism", type=int, default=DEFAULT_PARALLEL)
    sp.set_defaults(func=_seal)

    sp = sub.add_parser("unseal")
    sp.add_argument("--in", dest="input", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--force", action="store_true", help="覆盖已存在的解封输出")
    add_common(sp)
    sp.set_defaults(func=_unseal)

    sp = sub.add_parser("info")
    sp.add_argument("--in", dest="input", required=True)
    sp.set_defaults(func=_info)

    sp = sub.add_parser("chain-new")
    sp.add_argument("--key", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--supply", type=int, default=1000)
    sp.add_argument("--chain-id", default=DEFAULT_CHAIN_ID)
    sp.add_argument("--difficulty", type=int, default=DEFAULT_DIFFICULTY)
    sp.add_argument("--force", action="store_true", help="覆盖已存在的链文件")
    add_common(sp)
    sp.set_defaults(func=_chain_new)

    sp = sub.add_parser("chain-send")
    sp.add_argument("--chain", required=True)
    sp.add_argument("--key", required=True)
    sp.add_argument("--to", required=True)
    sp.add_argument("--amount", type=int, required=True)
    sp.add_argument("--fee", type=int, default=0)
    sp.add_argument("--nonce", type=int, required=True)
    sp.add_argument("--memo", default="")
    add_common(sp)
    sp.set_defaults(func=_chain_send)

    sp = sub.add_parser("chain-mine")
    sp.add_argument("--chain", required=True)
    sp.add_argument("--key", default="")
    add_common(sp)
    sp.set_defaults(func=_chain_mine)

    sp = sub.add_parser("chain-verify")
    sp.add_argument("--chain", required=True)
    sp.set_defaults(func=_chain_verify)

    sp = sub.add_parser("anchor")
    sp.add_argument("--chain", required=True)
    sp.add_argument("--outdir", required=True)
    sp.set_defaults(func=_anchor)

    sp = sub.add_parser("agent-card")
    sp.add_argument("--key", required=True)
    sp.add_argument("--agent-id", required=True)
    sp.add_argument("--capability", action="append", default=[])
    sp.add_argument("--expires-days", type=int, default=30)
    sp.add_argument("--out", required=True)
    add_common(sp)
    sp.set_defaults(func=_agent_card)

    sp = sub.add_parser("migrate")
    sp.add_argument("--old-key", required=True)
    sp.add_argument("--new-key", required=True)
    sp.add_argument("--reason", default="algorithm migration")
    sp.add_argument("--chain-id", default=DEFAULT_CHAIN_ID)
    sp.add_argument("--out", required=True)
    add_common(sp)
    sp.set_defaults(func=_migrate)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
