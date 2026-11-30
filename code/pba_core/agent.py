# -*- coding: utf-8 -*-
"""PBA Core · AI 代理身份卡：双签、可验证、可过期、绑定操作者地址。

定位不是“发币”，而是给 AI 代理一个可离线验证的身份凭证：
  - 卡里写明 agent_id、操作者、能力范围、有效期
  - 操作者用 ECDSA + ML-DSA-87 双签
  - 验证方不需要联网，也不需要相信某个中心化平台
"""
from __future__ import annotations

import time

from .dualsig import DualKey, is_valid_address, verify_dual_detailed
from .primitives import canonical, sha256_hex

CARD_TYPE = "PBA-AGENT-CARD"


def make_agent_card(key: DualKey, agent_id: str, capabilities: list[str],
                    expires: int, chain_id: str = "PBA-AGENT",
                    issued: int | None = None, metadata: dict | None = None) -> dict:
    if not isinstance(agent_id, str) or not (1 <= len(agent_id) <= 128):
        raise ValueError("agent_id must be 1..128 chars")
    if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
        raise ValueError("capabilities must be a list of strings")
    if len(capabilities) > 64:
        raise ValueError("at most 64 capabilities")
    body = {
        "v": 1,
        "type": CARD_TYPE,
        "chain": str(chain_id),
        "agent_id": agent_id,
        "operator": key.address,
        "capabilities": capabilities[:64],
        "issued": int(issued if issued is not None else time.time()),
        "expires": int(expires),
        "pub": key.public_bundle(),
        "metadata": metadata or {},
    }
    message = canonical(body).encode("utf-8")
    return {"card": body, "sig": key.sign(message), "card_id": sha256_hex(message)}


def verify_agent_card(card_doc: dict, expected_operator: str | None = None,
                      now: int | None = None) -> tuple[bool, str]:
    if not isinstance(card_doc, dict) or not isinstance(card_doc.get("card"), dict):
        return False, "agent card must contain a card object"
    body = card_doc["card"]
    if body.get("v") != 1 or body.get("type") != CARD_TYPE:
        return False, "unsupported agent card"
    operator = body.get("operator")
    if not is_valid_address(operator):
        return False, "invalid operator address"
    if expected_operator is not None and operator != expected_operator:
        return False, "operator does not match trust anchor"
    pub = body.get("pub")
    if not isinstance(pub, dict) or pub.get("address") != operator:
        return False, "public keys do not match operator"
    issued = body.get("issued")
    expires = body.get("expires")
    if not isinstance(issued, int) or isinstance(issued, bool):
        return False, "agent card issued time must be an integer"
    if not isinstance(expires, int) or isinstance(expires, bool):
        return False, "agent card expiry must be an integer"
    current = int(now if now is not None else time.time())
    if expires < current:
        return False, "agent card expired"
    if issued > current + 300:
        return False, "agent card issued in the future"
    message = canonical(body).encode("utf-8")
    expected_id = sha256_hex(message)
    if card_doc.get("card_id") != expected_id:
        return False, "card id mismatch"
    ok, why = verify_dual_detailed(pub, message, card_doc.get("sig", {}))
    if not ok:
        return False, "dual signature failed: " + why
    return True, "agent card ok"


def agent_card_fingerprint(card_doc: dict) -> str:
    return sha256_hex(canonical(card_doc).encode("utf-8"))[:16].upper()
