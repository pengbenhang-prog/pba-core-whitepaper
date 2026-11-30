# -*- coding: utf-8 -*-
"""PBA Core 回归测试。在 `01_代码` 目录运行：python -m unittest -v test_pba_core"""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from pba_core.agent import make_agent_card, verify_agent_card
from pba_core.anchor import build_anchor_doc, verify_anchor_doc
from pba_core.chain import Block, Chain, build_tx, verify_tx
from pba_core.dualsig import (
    DualKey, address_of, is_valid_address, make_migration,
    verify_dual, verify_migration,
)
from pba_core.keystore import read_header, seal_bytes, seal_keypair, unseal_bytes, unseal_keypair
from pba_core.primitives import b58check_decode, merkle_root

PASS = "correct horse battery staple"


class TestDualSignature(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k1 = DualKey.generate()
        cls.k2 = DualKey.generate()

    def test_both_signatures_required(self):
        msg = b"message"
        sig = self.k1.sign(msg)
        self.assertTrue(verify_dual(self.k1.public_bundle(), msg, sig))
        self.assertFalse(verify_dual(self.k1.public_bundle(), b"other", sig))

        bad_mode = dict(sig)
        bad_mode["mode"] = "ECDSA_ONLY"
        self.assertFalse(verify_dual(self.k1.public_bundle(), msg, bad_mode))

        missing_ml = dict(sig)
        missing_ml["mldsa87_b64"] = ""
        self.assertFalse(verify_dual(self.k1.public_bundle(), msg, missing_ml))

        bad_ml = dict(sig)
        bad_ml["mldsa87_b64"] = sig["mldsa87_b64"][:-4] + "AAAA"
        self.assertFalse(verify_dual(self.k1.public_bundle(), msg, bad_ml))

    def test_address_bound_to_both_public_keys(self):
        self.assertTrue(is_valid_address(self.k1.address))
        self.assertEqual(address_of(self.k1.ec_pub_der, self.k1.ml_pk), self.k1.address)
        raw = b58check_decode(self.k1.address[len("PBA1-"):])
        self.assertEqual(len(raw), 32)

        swapped = self.k1.public_bundle()
        swapped["mldsa_b64"] = self.k2.public_bundle()["mldsa_b64"]
        self.assertFalse(verify_dual(swapped, b"msg", self.k1.sign(b"msg")))
        self.assertFalse(is_valid_address("PBA1-1111111111111111111111111111111111"))

    def test_migration_proof(self):
        proof = make_migration(self.k1, self.k2, "rotate", "PBA-TEST")
        self.assertTrue(verify_migration(proof, expected_old_address=self.k1.address)[0])
        self.assertFalse(verify_migration(proof, expected_old_address=self.k2.address)[0])
        tampered = json.loads(json.dumps(proof))
        tampered["statement"]["new"]["ecdsa_der_b64"] = tampered["statement"]["new"]["ecdsa_der_b64"][:-4] + "AAAA"
        self.assertFalse(verify_migration(tampered, expected_old_address=self.k1.address)[0])


class TestKeystore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = DualKey.generate()

    def test_keypair_roundtrip_and_wrong_pass(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "k.pba"
            seal_keypair(self.key, PASS, path, label="test",
                         mem_kib=1024, time_cost=1, parallelism=1)
            header = read_header(path)
            self.assertEqual(header["kdf"], "argon2id")
            self.assertEqual(header["cipher"], "AES-256-GCM")
            self.assertNotIn("secret", json.dumps(header).lower())
            loaded = unseal_keypair(path, PASS)
            self.assertEqual(loaded.address, self.key.address)
            with self.assertRaises(ValueError):
                unseal_keypair(path, "wrong password")

    def test_tamper_detected(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "blob.pba"
            blob = seal_bytes(b"hello", PASS, mem_kib=1024, time_cost=1, parallelism=1)
            path.write_bytes(blob)
            doc = json.loads(path.read_text(encoding="utf-8"))
            raw = bytearray(__import__("base64").b64decode(doc["ciphertext_b64"]))
            raw[0] ^= 0x01
            doc["ciphertext_b64"] = __import__("base64").b64encode(bytes(raw)).decode("ascii")
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                unseal_bytes(path.read_bytes(), PASS)


class TestChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.founder = DualKey.generate()
        cls.alice = DualKey.generate()

    def _new_chain(self):
        chain = Chain("PBA-TEST", difficulty=3)
        chain.genesis(self.founder.address, 1000)
        return chain

    def test_transfer_and_ledger(self):
        chain = self._new_chain()
        tx = build_tx(self.founder, self.alice.address, 100, 3, 1, chain.chain_id, memo="test")
        ok, why = chain.submit(tx)
        self.assertTrue(ok, why)
        self.assertEqual(chain.nonce(self.founder.address), 0)
        block = chain.mine_block(self.founder.address)
        self.assertEqual(block.height, 1)
        self.assertEqual(len(block.transactions), 1)
        ok, why = chain.validate()
        self.assertTrue(ok, why)
        self.assertEqual(chain.balance(self.founder.address), 1000 - 103 + 50)
        self.assertEqual(chain.balance(self.alice.address), 100)
        self.assertEqual(chain.nonce(self.founder.address), 1)

        replay, replay_why = chain.submit(tx)
        self.assertFalse(replay)
        self.assertIn("already on chain", replay_why)

    def test_nonce_and_balance_rejections(self):
        chain = self._new_chain()
        wrong_nonce = build_tx(self.founder, self.alice.address, 10, 0, 2, chain.chain_id)
        self.assertFalse(chain.submit(wrong_nonce)[0])
        too_much = build_tx(self.founder, self.alice.address, 1000, 1, 1, chain.chain_id)
        self.assertFalse(chain.submit(too_much)[0])
        cross_chain = build_tx(self.founder, self.alice.address, 10, 0, 1, "OTHER")
        self.assertFalse(chain.submit(cross_chain)[0])
        self.assertFalse(verify_tx(cross_chain, chain.chain_id)[0])

    def test_tamper_and_pow(self):
        chain = self._new_chain()
        tx = build_tx(self.founder, self.alice.address, 10, 0, 1, chain.chain_id)
        self.assertTrue(chain.submit(tx)[0])
        chain.mine_block(self.founder.address)
        self.assertTrue(chain.validate()[0])

        bad = json.loads(json.dumps(chain.to_dict()))
        bad["blocks"][1]["transactions"][0]["body"]["amount"] = 999
        forged = Chain("PBA-TEST", 3)
        forged.genesis_address = chain.genesis_address
        forged.genesis_supply = chain.genesis_supply
        forged.blocks = [Block.from_dict(b) for b in bad["blocks"]]
        forged.balances = dict(chain.balances)
        forged.nonces = dict(chain.nonces)
        self.assertFalse(forged.validate()[0])

    def test_save_load_and_mempool(self):
        chain = self._new_chain()
        tx = build_tx(self.founder, self.alice.address, 10, 0, 1, chain.chain_id)
        self.assertTrue(chain.submit(tx)[0])
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "chain.json"
            chain.save(path)
            loaded = Chain.load(path)
            self.assertTrue(loaded.validate()[0])
            self.assertEqual(len(loaded.mempool), 1)
            loaded.mine_block(self.founder.address)
            self.assertTrue(loaded.validate()[0])
            self.assertEqual(len(loaded.mempool), 0)


class TestAnchorAndAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = DualKey.generate()
        cls.chain = Chain("PBA-ANCHOR", difficulty=2)
        cls.chain.genesis(cls.key.address, 100)
        cls.chain.mine_block(cls.key.address)

    def test_anchor(self):
        doc = build_anchor_doc(self.chain)
        self.assertTrue(verify_anchor_doc(doc, self.chain)[0])
        self.assertLessEqual(len(bytes.fromhex(doc["payload_hex"])), 80)
        self.assertTrue(doc["bitcoin_op_return_script_hex"].startswith("6a"))
        self.assertTrue(doc["evm_calldata_hex"].startswith("0x50424131"))
        bad = dict(doc)
        bad["block_hash"] = "00" * 32
        self.assertFalse(verify_anchor_doc(bad, self.chain)[0])

    def test_agent_card(self):
        card = make_agent_card(self.key, "agent-1", ["read:archive", "sign:none"],
                              int(time.time()) + 3600)
        self.assertTrue(verify_agent_card(card, expected_operator=self.key.address)[0])
        self.assertFalse(verify_agent_card(card, expected_operator="PBA1-xxx")[0])
        expired = make_agent_card(self.key, "agent-1", [], int(time.time()) - 1)
        self.assertFalse(verify_agent_card(expired)[0])
        tampered = json.loads(json.dumps(card))
        tampered["card"]["capabilities"].append("sign:all")
        self.assertFalse(verify_agent_card(tampered, expected_operator=self.key.address)[0])


class TestMerkle(unittest.TestCase):
    def test_deterministic_and_order_sensitive(self):
        a, b, c = "a" * 64, "b" * 64, "c" * 64
        self.assertEqual(merkle_root([a, b, c]), merkle_root([a, b, c]))
        self.assertNotEqual(merkle_root([a, b]), merkle_root([b, a]))
        self.assertNotEqual(merkle_root([a, b]), merkle_root([a, c]))
        self.assertEqual(len(merkle_root([])), 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
