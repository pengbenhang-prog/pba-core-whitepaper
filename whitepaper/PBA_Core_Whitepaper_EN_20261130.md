# PBA Core: Dual-Signature Identity and a Verifiable Chain for AI Agents

*A Beginner-Friendly Comparison with the Bitcoin Whitepaper, Design Notes, and Complete Source Code*

**Author:** Peng Benhang  
**Date:** 30 November 2026  
**Version:** Version 1.0

> This English Markdown edition mirrors the Word whitepaper. The full source code is reproduced in Appendix A; code is copied verbatim from the UTF-8 files, including the original Chinese comments.

> **GitHub reading edition.** The Word edition delivered locally contains the complete paper and all source code inline in Appendix A. This GitHub edition splits the paper into reader-friendly pages and links Appendix A to the exact source files in `code/` so every character can be checked without a giant code block.

## Contents

- [Abstract and the Bitcoin skeleton](01_abstract_and_bitcoin.md)
- [PBA design, dual keys, and private-key sealing](02_design_and_keys.md)
- [The chain, public-chain anchoring, AI agent cards, and security](03_chain_agents_security.md)
- [Implementation, point-by-point comparison, limitations, and Appendix A](04_implementation_and_comparison.md)
- [Complete source code](https://github.com/pengbenhang-prog/pba-core-whitepaper/tree/main/code)

## Abstract

Bitcoin's whitepaper solved a narrow, hard problem: how can strangers exchange value without a bank and without double-spending? PBA Core is an engineering attempt at two gaps the Bitcoin paper did not address: identity that survives the failure of one signing algorithm, and an AI agent that can prove who it works for, what it may do, and when its permission ends. PBA Core combines ECDSA (secp256k1) and ML-DSA-87 in one identity; both private keys must sign. It seals private keys with Argon2id and AES-256-GCM, builds a single-machine hash chain with Merkle roots, leading-zero proof-of-work, balances, and nonces, and can anchor the latest block hash to Bitcoin `OP_RETURN` or EVM calldata. It also issues `PBA-AGENT-CARD` credentials for AI agents.

This paper explains the construction in plain language, compares it point by point with the Bitcoin whitepaper, and reproduces the complete source code. PBA Core is not a competing public chain and not a token project. It is a single-machine, verifiable personal/application-chain kernel and identity tool. The paper is explicit about what it protects and what it does not.

**Keywords:** dual signature; post-quantum; ML-DSA-87; ECDSA; Argon2id; AES-256-GCM; hash chain; proof-of-work; Bitcoin whitepaper; AI agent identity

**Author:** Peng Benhang  
**Date:** 30 November 2026  
**Version:** Version 1.0
