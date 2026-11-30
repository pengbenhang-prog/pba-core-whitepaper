## 10 Implementation and Tests
### 10.1 Runtime

The code targets Python 3.11 or newer, with 3.13 recommended. It depends on three libraries: `cryptography` for ECDSA and AES-GCM, `argon2-cffi` for Argon2id, and `dilithium-py` for ML-DSA-87. Install with `python -m pip install -r requirements.txt`.

### 10.2 File inventory

The appendix contains 10 Python files and one requirements file: 72,955 bytes and 1,863 lines. The `pba_core` package has nine Python files. `test_pba_core.py` is the regression suite. `requirements.txt` is the dependency list. `README.md` is documentation, not code; the body summarizes its points, and the appendix does not duplicate it.

The appendix opens with a table of paths, byte counts, line counts, and SHA-256 values. Code is copied as UTF-8 text. A trailing newline appears as a paragraph break in Word, but the file content is not rewritten. To check that nothing was dropped, compare the SHA-256 in the table with the original file.

### 10.3 Test results

The regression suite has 12 tests. They cover the dual signature requiring both legs, the address binding both public keys, migration proofs, key-sealing round trips and wrong passphrases, ciphertext tampering, transfers and ledger updates, nonce and balance rejections, tampered blocks, save/load, anchoring, agent cards, and Merkle determinism. Run with `python -m unittest -v test_pba_core`.

The selftest `python -m pba_core selftest` has six groups: dual sign/verify with tamper and downgrade rejection; Argon2id+AES-GCM with wrong-passphrase rejection; genesis, transfer, PoW, and replay rejection; tampered-block rejection; anchor payload and verification; and the agent card's dual signature. All six groups pass. The command-line flow was also run end to end: `keygen → chain-new → chain-send → chain-mine → chain-verify → anchor → pub → agent-card → migrate → seal/unseal → info`.

These results show that the functions behave as intended. They do not show that the project has passed an external security audit. Unit tests cover code paths, not side channels, supply-chain risk, or a real attacker's full capability. This paper does not turn a local test pass into a security certification.

**Table 13 Test coverage**

| Test group | What is checked | Result |
| --- | --- | --- |
| Dual signature | Both legs required; mode change, missing field, and tampered ML signature are rejected | 3 pass |
| Keystore | Correct passphrase round trip; wrong passphrase rejected; ciphertext tamper rejected | 2 pass |
| Chain | Transfer and ledger; nonce/balance/cross-chain rejection; tampered block; save/load | 4 pass |
| Anchor and agent card | Payload and script verification; card dual signature, expiry, tamper | 2 pass |
| Merkle | Determinism, order sensitivity, empty root | 1 pass |
| Total | 12 tests | All OK |

### 10.4 Performance and limits

The default Argon2id settings are 64 MiB, three passes, and four lanes. On an ordinary laptop this creates a noticeable delay, which is intentional: it makes guessing expensive. ML-DSA-87 keys and signatures are much larger than ECDSA, and key generation and verification are slower. The exact time depends on the machine and the `dilithium-py` implementation. PoW at difficulty 4 is fast on one machine; difficulty 16 is noticeably slower. The paper does not report a large benchmark, and speed is not treated as a security metric.

The chain file is JSON, so it grows with the chain. There is no database, no sharding, and no network synchronization. It suits personal archives, application demos, and offline audits, not high-throughput payments.

## 11 A Side-by-Side Comparison with the Bitcoin Whitepaper
This chapter collects the differences in one table. The left side is the design in the Bitcoin whitepaper. The right side is PBA Core. The last column explains why they differ. The Bitcoin whitepaper is a 2008 paper, not the complete implementation of today. The table compares what the whitepaper states and what PBA actually implements.

**Table 14 Point-by-point comparison**

| Dimension | Bitcoin whitepaper | PBA Core | Why they differ |
| --- | --- | --- | --- |
| Goal | Peer-to-peer electronic cash without a trusted third party | Identity, key sealing, personal/application chain, AI agent card | One is cash; the other is identity and a ledger |
| Transaction | A chain of digital signatures, UTXO-style | Account transfer with a dual-signed body | Accounts fit an application chain and nonce replay protection |
| Timestamp | Block hash chain, public broadcast | Block hash chain, optional public anchoring | A single-machine chain needs an outside time reference |
| PoW | SHA-256 leading zeros, adjustable difficulty | SHA-256 leading zeros, fixed difficulty | A single-machine demo does not run global difficulty adjustment |
| Network | P2P broadcast, nodes join freely | No P2P; single machine | The goal is not global consensus |
| Incentive | Block reward + fees | Fixed ledger reward of 50 | It is not money and does not design an economy |
| Merkle | Pruning and SPV | Compress the transaction set | No SPV or pruning requirement |
| Privacy | Pseudonymous keys, public transactions | No dedicated privacy; anchoring exposes only a block hash | Privacy is not the core goal |
| Signature | One ECDSA key | ECDSA + ML-DSA-87, both required | Algorithm diversity with fail-closed behavior |
| Address | Derived from one public key | Derived from both public keys | The address binds the whole identity |
| Migration | No built-in migration proof | Old/new dual signature + external trust anchor | Suite changes must be verifiable |
| AI identity | None | PBA-AGENT-CARD | AI agents need an offline-verifiable credential |
| Maturity | Long public research and real-world use | Local tests pass; no external audit | A test pass is not a security certification |

## 12 Limitations
First, there is no P2P network, no consensus, and no difficulty adjustment. PBA is a single-machine chain. Its authority comes from the person running it. It cannot make a group of mutually distrusting nodes agree on one history the way Bitcoin does.

Second, there is no monetary economics. The reward is a fixed 50, with no halving, no supply cap, and no fee market. It is not a payment system and is not suitable for speculation.

Third, privacy is not a strength. Addresses are derived from public keys. If transactions are published, the graph can be analyzed. Anchoring exposes only a block hash, but that does not make the whole chain anonymous. A privacy requirement needs a separate design.

Fourth, private-key protection has limits. Argon2id + AES-GCM can stop offline guessing after a static file is stolen, but it cannot stop malware on a running machine, a keylogger, or a memory dump. Python cannot guarantee that a key is erased from memory. There is no hardware wallet, no HSM, and no side-channel evaluation.

Fifth, ML-DSA-87 depends on the third-party `dilithium-py` implementation. This paper does not independently evaluate its correctness, constant-time behavior, or side-channel resistance. Production use should rely on a validated implementation and an independent audit.

Sixth, the old container and the new core are separate systems. `vault_v4.py` uses ML-KEM-1024 and serves the old `档案.v4` file. The S1 core does not use a KEM. Do not attribute the old container's security to the new core, and do not describe the new core's dual signature as a property of the old container.

Seventh, the English paper is in English, but the appendix reproduces the source exactly, including Chinese comments. That is a consequence of copying the code verbatim. Translating a comment would change the characters and break the SHA-256 match.

Eighth, anchoring only builds a payload. It does not broadcast, sign, or pay gas. It does not submit the public-chain transaction or check its confirmation for you.

## 13 Conclusion
The Bitcoin whitepaper replaced trust in people with verification of public computation: a chain of digital signatures proves ownership, a hash chain proves history, proof-of-work makes history expensive to rewrite, and a Merkle tree makes verification light. That skeleton shaped almost every later blockchain, and PBA Core borrows its central pieces.

PBA Core's difference is not a new hash or a new curve. It puts several problems onto one identity: two locks that must open together; a private key sealed with Argon2id and AES-GCM; a ledger that checks itself with a hash chain, a Merkle root, leading-zero PoW, and nonces; a latest block hash that can be anchored to Bitcoin or EVM; and a dual-signed, expiring identity card for an AI agent. It issues no token, has no P2P consensus, and does not pretend to be a public chain.

What is it good for? Long-term personal or small-team archives, an offline-verifiable ledger, identity credentials for automated agents, and anchoring important state to a public chain. What is it not good for? High-throughput payments, strong privacy, replacing a hardware wallet, or holding high-value assets without an audit. Stating those limits is more useful than repeating a slogan about being unbreakable.

The next steps are clear: add P2P and consensus, commission an external audit, integrate hardware keys, evaluate a post-quantum migration schedule, add automatic anchor verification, and connect the agent card's capability list to a real permission system. PBA Core is a working, verifiable starting point with explicit boundaries. It is not the end.

## References
[1] S. Nakamoto. Bitcoin: A Peer-to-Peer Electronic Cash System. 2008. https://bitcoin.org/bitcoin.pdf

[2] National Institute of Standards and Technology. FIPS 204: Module-Lattice-Based Digital Signature Standard. August 2024. https://doi.org/10.6028/NIST.FIPS.204

[3] A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications. RFC 9106, September 2021. https://www.rfc-editor.org/rfc/rfc9106

[4] National Institute of Standards and Technology. SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. November 2007. https://doi.org/10.6028/NIST.SP.800-38D

[5] National Institute of Standards and Technology. FIPS 180-4: Secure Hash Standard (SHS). August 2015. https://doi.org/10.6028/NIST.FIPS.180-4

[6] R. C. Merkle. Protocols for Public Key Cryptosystems. In Proc. 1980 IEEE Symposium on Security and Privacy, pages 122-133, April 1980.

## Appendix A Complete Source Code and Checksums
This appendix lists all PBA Core source code: 10 Python files and one requirements file, 72,955 bytes and 1,863 lines. In this GitHub edition, the table links to the exact files in the `code/` directory; the local Word edition contains the same code inline. Each file is copied as UTF-8 text with no deleted lines and no rewritten comments. Table A.1 lists the byte count, line count, and SHA-256 for each file so the copy can be checked against the original. README.md is documentation, not code; the body summarizes it and the appendix does not duplicate it.

**Table A.1 Appendix file inventory and SHA-256**

| File | Bytes | Lines | SHA-256 |
| --- | --- | --- | --- |
| [pba_core/primitives.py](../code/pba_core/primitives.py) | 2,534 | 83 | eb9b5246c8a60282298a835f311af646a40798b3414daf60a2e6b6f677c6420a |
| [pba_core/dualsig.py](../code/pba_core/dualsig.py) | 9,632 | 259 | d0f26952e8d485063aa36c83da9be2db874672ad68c6e300214c09ca5f8b45ef |
| [pba_core/keystore.py](../code/pba_core/keystore.py) | 6,984 | 185 | 560b6580eec703a6401cfb397a3d4c90fd0683bd5f956f75c9764100c9362e5c |
| [pba_core/chain.py](../code/pba_core/chain.py) | 20,012 | 487 | b43df0757e097cb14ed9886865b76a7d690d5d1c94f7d792d5cbab5fbc2348f8 |
| [pba_core/anchor.py](../code/pba_core/anchor.py) | 5,745 | 151 | ecf19085bfecf5dbaec1c6afd349ff184ec44f79f6b178ed24ccb0ddbe60829a |
| [pba_core/agent.py](../code/pba_core/agent.py) | 3,535 | 81 | cb15600817cb7cb8a5121f3c885617c6e693604ba6fe26630b4c81e5964209af |
| [pba_core/cli.py](../code/pba_core/cli.py) | 14,285 | 376 | e3787b50815be9ca9453dd01932876f6ce97ea9fa5b4b880791e27dff3202b7b |
| [pba_core/__init__.py](../code/pba_core/__init__.py) | 735 | 19 | 2abd3902f4584b33ec461bd6acc115c58c7eac5bd8235fbb663b43afa909cced |
| [pba_core/__main__.py](../code/pba_core/__main__.py) | 85 | 5 | 8869ebadcbeac729575925edf8f8bf3ad347b02725c671124d12ef796981547f |
| [test_pba_core.py](../code/test_pba_core.py) | 9,303 | 213 | 182f86be174483544ddac7aa5f72e15d0aaabc10bae6083bf6198ebc25fc8260 |
| [requirements.txt](../code/requirements.txt) | 105 | 4 | 5efa32d9e564a0aa2981daf5a7a8ab29350b380c974c1115514c164734613fbc |

### Source tree

The complete source tree is available at https://github.com/pengbenhang-prog/pba-core-whitepaper/tree/main/code. The local Word edition contains the complete appendix inline.

---

[Previous: 03_chain_agents_security.md](03_chain_agents_security.md)
