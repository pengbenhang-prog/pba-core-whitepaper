# PBA Core Whitepaper

**PBA Core: Dual-Signature Identity and a Verifiable Chain for AI Agents**

A Beginner-Friendly Comparison with the Bitcoin Whitepaper, Design Notes, and Complete Source Code

Author: Peng Benhang  
Date: 30 November 2026  
Version: Version 1.0

This repository contains the English technical whitepaper for PBA Core. It compares the design with the Bitcoin whitepaper, explains the construction in plain language, and links to the complete source code in `code/`.

## Read the paper

- [PBA Core Whitepaper (English, cover and contents)](whitepaper/PBA_Core_Whitepaper_EN_20261130.md)

The GitHub reading edition is split into four pages so that a browser can render it comfortably:

1. [Abstract and the Bitcoin skeleton](whitepaper/01_abstract_and_bitcoin.md)
2. [PBA design, dual keys, and private-key sealing](whitepaper/02_design_and_keys.md)
3. [The chain, anchoring, AI agent cards, and security](whitepaper/03_chain_agents_security.md)
4. [Implementation, comparison, limitations, and Appendix A](whitepaper/04_implementation_and_comparison.md)

## What PBA Core is

PBA Core is a single-machine, verifiable personal/application-chain kernel and identity tool. It is not a competing public chain and not a token project. Its main pieces are:

- ECDSA (secp256k1) + ML-DSA-87 dual signatures; both legs must pass.
- Address derived from both public keys: `PBA1-` + Base58Check(SHA-256(domain + ECDSA public key DER + ML-DSA public key)).
- Private keys sealed with Argon2id and AES-256-GCM.
- SHA-256 hash chain, Merkle root, leading-zero proof-of-work, account balances, and nonces.
- Optional Bitcoin `OP_RETURN` / EVM calldata anchoring.
- `PBA-AGENT-CARD` for AI agents: operator-bound, dual-signed, expiring.

## Code and checksums

The repository contains all 10 Python files and the requirements file, 72,955 bytes and 1,863 lines, under [code/](code). Table A.1 in the paper gives the byte count, line count, and SHA-256 of each file. The files are copied verbatim, including the original Chinese comments; that is why the checksums still match. The local Word edition contains the same code inline in Appendix A.

## Scope and limits

PBA Core has no peer-to-peer network, no consensus, no difficulty adjustment, no hardware wallet, and no external security audit. The paper states these limits explicitly. Local tests pass; they are not a security certification.

## Repository layout

```text
README.md
whitepaper/
  PBA_Core_Whitepaper_EN_20261130.md
  01_abstract_and_bitcoin.md
  02_design_and_keys.md
  03_chain_agents_security.md
  04_implementation_and_comparison.md
code/
  pba_core/
  test_pba_core.py
  requirements.txt
```
