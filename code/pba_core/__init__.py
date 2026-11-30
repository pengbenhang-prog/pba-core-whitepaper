# -*- coding: utf-8 -*-
"""PBA Core：双签名身份 + 私钥封存 + 可验证链 + 公链锚定。

快速验证：python -m pba_core.cli selftest
"""
from .agent import make_agent_card, verify_agent_card
from .anchor import build_anchor_doc, write_anchor_bundle
from .chain import Block, Chain, build_tx, verify_tx
from .dualsig import DualKey, address_of, verify_dual, verify_migration, make_migration
from .keystore import seal_keypair, unseal_keypair

__all__ = [
    "DualKey", "address_of", "verify_dual",
    "make_migration", "verify_migration",
    "seal_keypair", "unseal_keypair",
    "Chain", "Block", "build_tx", "verify_tx",
    "build_anchor_doc", "write_anchor_bundle",
    "make_agent_card", "verify_agent_card",
]
