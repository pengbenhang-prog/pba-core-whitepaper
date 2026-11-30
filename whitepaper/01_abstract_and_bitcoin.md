## Abstract
Bitcoin's whitepaper solved a narrow, hard problem: how can strangers exchange value without a bank and without double-spending? It did not try to solve a different problem: what happens to identity if the signing algorithm is broken, and how can an AI agent prove who it works for, what it may do, and when its permission ends. PBA Core is an engineering attempt at those two gaps. It combines ECDSA (secp256k1) and ML-DSA-87 in one identity. Both private keys must sign, and verification requires both legs. The address is derived from both public keys. Private keys are sealed with Argon2id and AES-256-GCM. The ledger borrows Bitcoin's SHA-256 hash chain, Merkle root, and leading-zero proof-of-work, and adds account nonces to stop replay. The latest block hash can be packed into a payload of at most 60 bytes and placed in a Bitcoin OP_RETURN or EVM calldata. This paper explains the design in plain language, compares it point by point with the Bitcoin whitepaper, and reproduces all PBA Core source code in Appendix A: 10 Python files and one requirements file, 72,955 bytes and 1,863 lines. PBA Core is not a competing public chain and not a token project. It is a single-machine, verifiable personal/application-chain kernel and identity tool. The paper is explicit about what it protects and what it does not.

**Keywords:** dual signature; post-quantum; ML-DSA-87; ECDSA; Argon2id; AES-256-GCM; hash chain; proof-of-work; Bitcoin whitepaper; AI agent identity

## 1 Introduction
### 1.1 Where this work started

This code did not start with the idea of launching a new coin. It started with a practical problem: a set of files and keys that must remain readable and verifiable for years. How do you know, many years later, that the file is still yours and has not been changed? Early versions of this project had single-signature entry points, a migration proof that was too permissive, and more than one way to store private keys. Patching those versions was possible, but every patch made the boundary harder to explain. So the old code was moved into an archive folder and a new core was built. Its name is PBA Core.

PBA is a code name for this kernel. It is not the name of a coin, and nothing was issued. The core has four jobs: make an identity that needs two locks at once; seal a private key in a container that is expensive to brute-force; build a ledger that can be checked locally; and give an AI agent an ID card that can be checked offline. None of these ideas is new. The hard part is making them fit together without a hidden downgrade path.

### 1.2 What the Bitcoin whitepaper got right

The strongest move in the Bitcoin whitepaper is not a particular hash function. It is the replacement of trust in a person or a bank with verification of public computation. The paper starts by admitting that digital signatures solve only part of the problem. A signature can prove that the owner signed a transaction. It cannot prove that the owner did not sign the same coin twice somewhere else. Bitcoin then uses a public transaction history, a timestamp server, proof-of-work, and the longest chain to turn the question "which transaction came first?" into a fact that anyone can check.

The whitepaper's definition is plain: "We define an electronic coin as a chain of digital signatures." The carrier of money becomes a chain of signatures, not metal or paper. Blocks, miners, and UTXOs all exist to make that chain work between strangers. PBA Core borrows the skeleton, but not the goal.

### 1.3 Four gaps this paper tries to fill

First, the whitepaper uses one ECDSA private key per identity. One lock is simple, fast, and widely supported. It also has a direct failure mode: if the lock breaks, the identity is gone. PBA Core uses ECDSA plus ML-DSA-87. Both legs must pass. A missing leg, a downgraded mode, or a failed verification returns false. This is not a spare key. It is two locks that must open together.

Second, a private key must not sit on disk in plaintext. PBA Core derives a key from a passphrase with Argon2id, then encrypts with AES-256-GCM. The entire header is used as additional authenticated data. A wrong passphrase, a changed header, or a changed ciphertext all fail at decryption. The code does not return a wrong plaintext and hope the caller notices.

Third, the ledger has to verify itself. PBA Core chains block headers with SHA-256, compresses transactions into a Merkle root, raises the cost of rewriting with leading-zero proof-of-work, and uses account balances plus nonces to stop replay. It has no peer-to-peer network and no consensus. It is a single-machine chain, not a global public chain like Bitcoin.

Fourth, an AI agent needs a card that proves who its operator is, what it may do, and when the permission ends. PBA-AGENT-CARD puts the agent ID, operator address, capability list, issue time, and expiry into canonical JSON, then dual-signs it with the operator's key. A verifier does not need a network or a central platform.

### 1.4 How to read this paper

If you only want the difference from Bitcoin, read Chapters 2, 3, and 11. If you want the mechanics, read Chapters 4 through 8. If you care about failure modes, go to Chapter 9. Chapter 10 covers tests and limits; Chapter 12 lists what the project does not do. All source code is in Appendix A. The body does not repeat large code blocks, not to hide them, but to keep the argument readable and the appendix auditable.

Terms such as hash, public key, signature, and nonce are explained in plain words the first time they appear. You do not need to write Python to follow what each part does.

## 2 The Skeleton of the Bitcoin Whitepaper
### 2.1 A transaction is a chain of signatures

Section 2 of the whitepaper defines an electronic coin as a chain of digital signatures. The current owner signs a hash of the previous transaction together with the public key of the next owner, and appends that signature to the coin. A payee can verify the chain of ownership. The image is close to an endorsed check: every transfer adds another signature on the back.

A signature proves that the current owner signed this transfer. It does not prove that the owner did not sign another transfer of the same coin. To detect double-spending, the payee must know all transactions. The whitepaper says this directly: the only way to confirm that a transaction is absent is to be aware of all transactions. The problem then moves from "how to sign" to "how to make everyone agree on one history."

### 2.2 The timestamp server links history

Section 3 introduces a timestamp server. It hashes a block of items and publishes the hash widely, for example in a newspaper or a Usenet post. The publication proves that the data existed at that time, because changing the data would change the hash. Each new timestamp includes the previous timestamp in its hash. The result is a chain, and each new link makes the earlier links harder to change.

This is the skeleton of every later blockchain. Bitcoin did not actually use a newspaper. It replaced publication with broadcast and replaced the newspaper with a ledger stored by all nodes. PBA Core follows the same idea: every block header carries the previous hash, so changing one block forces a recomputation of every block after it.

### 2.3 Proof-of-work turns bookkeeping into work

Section 4 describes proof-of-work: find a value that makes the block hash begin with a number of binary zeros. That value is the nonce. A miner tries values until the hash meets the target. A verifier needs one hash to check the result, but the producer may need many attempts. The whitepaper uses SHA-256 and says that "the hash begins with a number of zero bits."

Proof-of-work also solves a representation problem. One IP address, one vote, is easy to game by buying many IPs. One CPU, one vote, requires real work and real electricity. The longest chain represents the most work, and nodes follow the longest chain. An attacker who wants to change an old block must redo that block and every block after it, then catch up with the honest chain.

The whitepaper also mentions difficulty adjustment. If blocks are found too fast, the difficulty rises. This moving average lets Bitcoin keep a target of roughly one block every ten minutes while hardware and participation change. PBA Core does not adjust difficulty. That is one of its hard differences from Bitcoin, and the paper returns to it later.

### 2.4 The Merkle tree compresses many transactions into one root

Section 7 is about reclaiming disk space. Transactions in a block are hashed in pairs, then the results are hashed again, until one Merkle root remains. Only the root goes into the block header. Old blocks can drop branches that are no longer needed, while keeping the root and the path for a particular transaction. Section 8 uses the same tree for simplified payment verification. A light client can keep block headers and ask a full node for a Merkle branch that links a transaction to a block.

The important property is not the shape of the tree. It is that changing one leaf changes the root. PBA Core uses the same structure, with transaction IDs as leaves and a domain separator on internal nodes to avoid confusion between levels.

### 2.5 Network, incentive, and the longest chain

Section 5 lists six network steps: new transactions are broadcast to all nodes; each node collects them into a block; each node searches for a difficult proof-of-work; when one finds it, the block is broadcast; other nodes accept the block only if all transactions are valid and not already spent; nodes express acceptance by extending the accepted block. Nodes always treat the longest chain as correct. If two blocks arrive at once, they keep the other branch and switch when one becomes longer.

Section 6 describes the incentive. The first transaction in a block is a special coinbase transaction that pays new coins to the block creator. Transaction fees, the difference between inputs and outputs, are added to that reward. The whitepaper says that after a predetermined number of coins enter circulation, the incentive can shift entirely to fees and the system can be inflation-free. It does not fix "21 million" or "halving every four years." Those are later Bitcoin implementation rules. The whitepaper gives a direction, not a schedule.

### 2.6 What the whitepaper does not cover

The Bitcoin whitepaper is deliberately narrow. It answers one question: how can electronic cash prevent double-spending without a trusted third party? It does not have to answer what happens if a signing algorithm is broken by a quantum computer, how to recover a lost or stolen private key, how an AI agent proves its identity, how a personal chain proves that a state existed at a certain time, or how to design fees and market incentives.

PBA Core does not treat these as Bitcoin's failures. Bitcoin is a cash system. PBA is an identity, key-storage, and verifiable personal/application-chain tool. Different goals produce different answers. The comparison table is there to show which bones were borrowed, not to declare a winner.

---

[Next: 02_design_and_keys.md](02_design_and_keys.md)
