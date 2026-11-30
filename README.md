# PBA Core Whitepaper

**PBA Core: Dual-Signature Identity and a Verifiable Chain for AI Agents**

A Beginner-Friendly Comparison with the Bitcoin Whitepaper, Design Notes, and Complete Source Code

Author: Peng Benhang  
Date: 30 November 2026  
Version: Version 1.0

This repository contains the English technical whitepaper for PBA Core. It compares the design with the Bitcoin whitepaper, explains the construction in plain language, and reproduces the complete source code in Appendix A.

## Read the paper

- [PBA Core Whitepaper (English, Markdown)](whitepaper/PBA_Core_Whitepaper_EN_20261130.md)

## What PBA Core is

PBA Core is a single-machine, verifiable personal/application-chain kernel and identity tool. It is not a competing public chain and not a token project. Its main pieces are:

- ECDSA (secp256k1) + ML-DSA-87 dual signatures; both legs must pass.
- Address derived from both public keys: `PBA1-` + Base58Check(SHA-256(domain + ECDSA public key DER + ML-DSA public key)).
- Private keys sealed with Argon2id and AES-256-GCM.
- SHA-256 hash chain, Merkle root, leading-zero proof-of-work, account balances, and nonces.
- Optional Bitcoin `OP_RETURN` / EVM calldata anchoring.
- `PBA-AGENT-CARD` for AI agents: operator-bound, dual-signed, expiring.

## Code and checksums

The paper's Appendix A contains all 10 Python files and the requirements file, 72,955 bytes and 1,863 lines. Table A.1 gives the SHA-256 of each file. The code is reproduced verbatim, including the original Chinese comments; that is why the checksums still match.

## Scope and limits

PBA Core has no peer-to-peer network, no consensus, no difficulty adjustment, no hardware wallet, and no external security audit. The paper states these limits explicitly. Local tests pass; they are not a security certification.

## Repository layout

```text
README.md
whitepaper/
  PBA_Core_Whitepaper_EN_20261130.md
```
