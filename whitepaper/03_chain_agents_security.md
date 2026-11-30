## 6 The Chain
### 6.1 A block header is a sealed label

The block header has eight fields: version, height, previous block hash, timestamp, difficulty, miner address, Merkle root, and nonce. The block hash is `SHA-256(canonical(header))`. `canonical` is deterministic JSON: sorted keys, no extra spaces, Unicode preserved. Why insist on determinism? The same fields with different spacing or key order produce different hashes. Deterministic serialization lets different machines compute the same hash.

**Table 6 Block header fields**

| Field | Meaning |
| --- | --- |
| v | Version, currently 1 |
| height | Block height; genesis is 0 |
| prev_hash | Previous block hash; 64 zeros for genesis |
| timestamp | Block time in integer seconds |
| difficulty | Number of leading zeros, 0 to 16 |
| miner | Miner address; must be a valid PBA address |
| merkle_root | Merkle root of the block's transactions |
| nonce | The value found by proof-of-work |

### 6.2 The hash chain

The genesis block uses 64 zeros as `prev_hash`. Block two carries the genesis hash; block three carries block two's hash, and so on. Every block hash covers its own header, so changing any field changes the current hash. Once the current hash changes, the next block's `prev_hash` no longer matches, and every later block must be recomputed. That is the tamper resistance of a hash chain.

Chain validation starts at genesis and checks height, difficulty, miner address, leading zeros, block hash, `prev_hash`, and timestamp order. It then checks every transaction's dual signature, txid, nonce, and balance, and finally compares the recomputed balance and nonce tables with the stored ones. Any mismatch invalidates the whole chain.

### 6.3 The Merkle root

The Merkle root is built by treating each transaction ID as a leaf. Pairs are concatenated with the domain separator `PBA-MERKLE-NODE` and hashed with SHA-256. If a level has an odd number of nodes, the last node is duplicated. The process repeats until one root remains. An empty list has a fixed root: `SHA-256("PBA-MERKLE-EMPTY")`. The domain separator prevents a leaf hash and an internal node hash from being swapped.

The Merkle root goes into the block header, and the block hash covers the root. Changing one transaction changes its txid, then the root, then the block hash, then every later block. The purpose is the same as Bitcoin's Merkle tree, but PBA does not implement SPV or pruning. The tree mainly compresses a transaction set into a checkable root.

### 6.4 Leading-zero proof-of-work

PBA's proof-of-work requires the block hash to start with `difficulty` hexadecimal zeros. The default is 4, or 16 binary zeros, which averages about 65,536 attempts. Tests and demos often use 2 or 3 to run quickly. Difficulty is allowed from 0 to 16; 0 means no leading-zero requirement, and 16 means 64 binary zeros.

This proof-of-work raises the cost of rewriting a block. It is not designed to resist a nation-state. Four hexadecimal zeros are cheap on a modern computer and will not stop a motivated attacker. It is closer to a demo seal: blocks are not edited casually, and the tests cover finding a nonce and checking the zeros. A real public chain needs difficulty adjustment, a large hash rate, and economic incentives. PBA has none of those.

PBA also has no difficulty adjustment. Bitcoin adjusts difficulty to keep block production steady. PBA fixes difficulty when the chain is created. It cannot maintain a stable block time as hash rate changes. It is a single-machine chain; blocks are produced when the caller asks, so a ten-minute rhythm is not needed.

### 6.5 Accounts and nonces

PBA uses accounts, not Bitcoin's UTXO model. Each address has a balance and a nonce. The nonce starts at 1 and increases by one after each accepted transaction. When a transaction is submitted, `submit` checks how many pending transactions the same sender already has in the mempool and advances the expected nonce. `mine_block` then filters the mempool against simulated balances, so pending transactions cannot overdraw each other.

Replay protection has three layers. The transaction body contains `chain`; a transaction from another chain is rejected. Every transaction has a unique `txid`; the same txid in the mempool or on the chain is rejected. Each account's nonce must increase; an old nonce is rejected. `verify_tx` also checks `amount + fee <= spendable` and rejects an insufficient balance.

The block reward is a fixed 50, paid to the miner when a block is accepted. The 50 is a ledger rule, not a monetary policy. PBA has no halving, no supply cap, and no fee market. It does not try to imitate Bitcoin's economics.

### 6.6 Dual-signature transaction verification

A transaction body has these fields: version, type `transfer`, chain ID, suite `S1`, sender, recipient, amount, fee, nonce, timestamp, memo, and the sender's public bundle. The `txid` is the SHA-256 of the canonical body. The `sig` is the sender's dual signature over the same canonical body.

Verification checks the type, suite, and chain ID first. Then it checks that sender and recipient addresses are valid and not the same. It checks the types and ranges of amount, fee, nonce, timestamp, and memo. It checks that the public bundle and signature exist and that `mode` is `DUAL_ONLY`. It recomputes the txid and compares. It checks that the public bundle's address equals the sender. It verifies the dual signature. Finally it checks the nonce and spendable balance. Any failure returns false with a reason.

**Table 7 Transaction body fields**

| Field | Meaning |
| --- | --- |
| v / type / suite | Version, transaction type, suite |
| chain | Chain ID; stops cross-chain replay |
| from / to | Sender and recipient addresses |
| amount / fee | Integer amount and fee |
| nonce | Starts at 1 and increases for each account |
| timestamp / memo | Time and memo (UTF-8, at most 256 bytes) |
| pub | Sender's public bundle; its address must equal `from` |

### 6.7 Differences from Bitcoin

The clearest difference is UTXO versus accounts. A Bitcoin transaction consumes previous outputs and creates new outputs. PBA debits one balance and credits another. UTXOs are natural for parallel verification and public audit. Accounts are simpler for an application chain but need nonces to stop replay. Neither model is universally better; the use case decides.

The second difference is consensus. Bitcoin has a P2P network, a longest chain, difficulty adjustment, and economic incentives. PBA has none of these; it has local validation. The third is PoW difficulty. Bitcoin adjusts automatically; PBA fixes it. The fourth is supply. Bitcoin later fixed a cap and halving schedule; PBA has a fixed reward and neither.

**Table 8 Chain-layer comparison**

| Dimension | Bitcoin | PBA Core |
| --- | --- | --- |
| Ledger model | UTXO | Account balances + nonces |
| Consensus | P2P, longest chain, difficulty adjustment | None; single-machine validation |
| PoW | SHA-256, leading zeros, dynamic difficulty | SHA-256, leading zeros, fixed difficulty |
| Block production | Global miners compete, about 10 minutes | Caller-triggered; no fixed block time |
| Reward | Block reward + fees, later halving | Fixed 50; no halving, no supply cap |
| Merkle | Pruning and SPV | Compresses the transaction set; no SPV |
| Forks | Longest-chain rule | No multi-node forks |

## 7 Public-Chain Anchoring
### 7.1 Why a personal chain needs a notary

A single-machine chain can prove that its ledger has not been changed. It cannot prove that the ledger existed on a particular date. You can copy the chain file, edit it, re-mine it, and produce a self-consistent fake chain. Local validation will pass, because it is a different chain. To convince the outside world of a time, you need an external timestamp that other people also trust.

The simplest approach is to write the latest block hash onto a public chain. You cannot backdate a public chain's block time. Once the transaction is confirmed, anyone can later compare that hash with the local chain. This is anchoring. It is not consensus, and it does not mean the public chain has certified PBA. It borrows the public chain's timestamp as external evidence.

### 7.2 The 60-byte payload

The anchor payload has five parts: a four-byte magic `PBA1`; a 32-byte block hash; an eight-byte big-endian height; an eight-byte big-endian timestamp; and the first eight UTF-8 bytes of the chain ID. The usual total is 60 bytes, and the maximum is 80 bytes because Bitcoin's OP_RETURN commonly allows up to 80 bytes. The payload contains no private key, no address, and no transaction plaintext. It says only which chain, which block, and what time.

**Table 9 Anchor payload structure**

| Part | Length | Content |
| --- | --- | --- |
| Magic | 4 bytes | PBA1 |
| Block hash | 32 bytes | SHA-256 of the latest block |
| Height | 8 bytes | Big-endian uint64 |
| Timestamp | 8 bytes | Big-endian uint64 |
| Chain ID | Up to 8 bytes | First eight UTF-8 bytes |

### 7.3 Bitcoin OP_RETURN

Bitcoin's OP_RETURN is an unspendable output type used for data. PBA produces script hex: `6a` is OP_RETURN, followed by a push opcode and the payload. Payloads up to 75 bytes use a one-byte length. Payloads from 76 to 80 bytes use `4c` plus a length byte. The script can go into a Bitcoin transaction output, but it needs your own UTXO, miner fee, and signature.

PBA does not create private keys, connect to the network, or broadcast. It writes the script hex into `bitcoin_op_return.txt` and `anchor.json`. Broadcasting happens in your wallet. Anyone with the script and the local chain can rebuild the payload and check the block hash without trusting a PBA server.

### 7.4 EVM calldata

The EVM side produces raw calldata: `0x` plus the payload hex. It is not standard ABI encoding because the current environment has no Keccak library. It is a raw byte string, and a contract or an off-chain program parses it by the `PBA1` magic. The repository includes `PBAAnchor.sol`. The contract emits one `Anchored` event and stores no state, which keeps gas low. The event log is the permanent record.

Again, PBA does not pay gas, sign, or broadcast. You set `to` to the contract address, set `data` to the calldata, and confirm the cost in your wallet.

### 7.5 Payload only, no private keys

The anchoring module has no private-key parameter and makes no network call. `build_anchor_doc` takes a `Chain` and an optional timestamp, then builds the payload, script, calldata, and instructions. `verify_anchor_doc` checks locally: chain ID, height range, block hash, Merkle root, rebuilt payload, script, and calldata. It does not query the public chain for you.

### 7.6 Differences from Bitcoin timestamps

A Bitcoin timestamp lives inside Bitcoin's own chain. When a block is mined and accepted, the time is fixed. A PBA timestamp lives inside the PBA chain, and a single-machine operator can change it. Only after anchoring does a Bitcoin block time become additional evidence. In other words, PBA does not replace Bitcoin's timestamp. It borrows it.

Anchoring also has delay and cost. You wait for Bitcoin confirmations, pay a miner fee, and accept public-chain congestion. PBA does not solve those problems. It only prepares the payload.

## 8 AI Agent Identity Cards
### 8.1 Why AI agents need an ID card

An AI agent that reads files, sends messages, and calls tools needs more than a public key. A public key can prove that some key signed some statement. It cannot tell you who owns the key, what the agent may do, or when the permission ends. PBA-AGENT-CARD writes those facts into a card and dual-signs it with the operator's key.

The card does not issue a token and does not represent an on-chain asset. It is an identity credential: the operator's address vouches that this agent ID belongs to the operator, that the listed capabilities are in scope, and that the permission expires at a given time. A verifier can check it offline without calling a platform.

### 8.2 Card fields

The card has ten fields: version, type `PBA-AGENT-CARD`, chain identifier, agent ID, operator address, capability list, issue time, expiry time, operator public bundle, and metadata. The capability list holds at most 64 strings. The agent ID is 1 to 128 characters. Metadata is any JSON object. The `card_id` is the SHA-256 of the canonical card body, and the signature is the operator's dual signature over the same body.

**Table 10 AI agent card fields**

| Field | Meaning |
| --- | --- |
| v / type | Version and card type PBA-AGENT-CARD |
| chain | Chain identifier; default PBA-AGENT |
| agent_id | Agent ID, 1 to 128 characters |
| operator | Operator's PBA address |
| capabilities | Up to 64 capability strings |
| issued / expires | Issue and expiry time in integer seconds |
| pub | Operator public bundle; address must equal operator |
| metadata | Any JSON object |

### 8.3 Verification flow

Verification checks the card type and version. It checks that the operator address is valid. If the caller supplied `expected_operator`, it requires an exact match. It checks that the public bundle's address equals the operator. It checks that issue and expiry are integers and that the card has not expired. It rejects an issue time more than 300 seconds in the future. It recomputes the `card_id` and checks it. Finally it verifies the dual signature. Any failure rejects the card.

The capability list is a declaration, not an enforcement mechanism. A verifier can check whether the agent claims `read:archive`, but the tool layer must still enforce its own access rules. The card does not replace access control. It makes the question "who represents whom, and within what scope" checkable.

### 8.4 Differences from Bitcoin addresses

A Bitcoin address is a payment identity. It has no capabilities, no expiry, and no distinction between an operator and an agent. A PBA agent card states those facts explicitly and binds them with a dual signature. A Bitcoin address can stay unchanged for years. A PBA agent card deliberately carries an expiry, so a card cannot be used forever. The two solve different problems.

## 9 Security Analysis
### 9.1 Threat model

Start with what the core tries to stop: someone taking the key file from disk; someone changing the chain file; someone forging a transaction or signature; someone replacing one public key in a bundle; someone replaying an old transaction; someone using malicious Argon2 parameters to freeze decryption; and a signing algorithm being broken in the future. Then list what it does not cover: malware on a running machine; a weak passphrase attacked with social engineering; a decrypted private key captured from memory; a poisoned dependency; an unknown implementation bug; and the absence of an external audit.

That boundary matters. A cryptographic tool cannot turn a compromised environment into a safe one. PBA can add a passphrase and authenticated encryption when a static file is stolen. It can detect a changed chain. It can stop a single leg from being accepted. It can require a migration proof when the suite changes. It cannot protect a private key on a machine that is already controlled.

### 9.2 What happens if one leg breaks

The dual signature means both legs must pass. If ECDSA breaks, an attacker can forge the ECDSA leg, but the ML-DSA leg still has to pass. `verify_dual` returns false. The result is denial of service, not a single-leg bypass. If ML-DSA breaks, the same happens with the ECDSA leg. The design trades availability for the guarantee that it will not quietly downgrade.

A broken leg does not make old signatures safe. If ECDSA breaks, an attacker can forge the ECDSA part of an old transaction, but the verifier still requires both legs, so the forged transaction fails. If some other system checks only ECDSA, that system can be fooled. The PBA verifier must run the full dual check; it must not look at one leg and stop.

**Table 11 Impact of a broken algorithm**

| Broken algorithm | Impact on PBA Core |
| --- | --- |
| RSA-2048 | No impact; PBA does not use RSA. |
| ECDSA / secp256k1 | ECDSA leg fails; dual verification fails; service is unavailable; migrate to a new suite. |
| ML-DSA-87 / lattice assumption | ML leg fails; dual verification fails; service is unavailable; migrate to a new suite. |
| ECDSA and ML-DSA both broken | Dual signatures can be forged; there is no fallback for both families failing; migrate or add an OTP layer. |
| SHA-256 | Addresses, txids, Merkle roots, PoW, block hashes, and the hash chain are all affected; change the hash and rebuild the chain. |
| AES-256-GCM | Key sealing fails; a decrypted private key may be exposed; on-chain signatures still bind the private key. |
| Old vault_v4 ML-KEM | The new S1 core does not use KEM; the old container is a separate system and must not be conflated. |
| P=NP proven | Not the same as all cryptography breaking at once; assumptions based on computational hardness are affected, but structural attacks on AES and the information-theoretic security of OTP are different. |

### 9.3 What happens if both families break

If ECDSA and ML-DSA are both effectively broken, the dual signature no longer adds protection. An attacker can forge both legs, and the verifier will pass. At that point the only options are a new suite or an information-theoretically secure OTP layer. OTP requires true randomness, a key at least as long as the message, and no reuse. It is not the default path and cannot be improvised. PBA does not promise that it survives every algorithm being broken. That sentence has to be stated plainly.

### 9.4 Quantum computing and P=NP

The quantum threat to ECDSA and RSA comes from Shor's algorithm. The quantum threat to symmetric encryption such as AES comes from Grover's algorithm, which reduces the brute-force search to a square root, not to an instant break. ML-DSA is a lattice scheme, not a factoring or discrete-log scheme, so it is designed to be post-quantum. It still depends on the hardness of lattice problems; it is not information-theoretically secure.

P=NP is a different subject. If it were proven, it would weaken many assumptions based on computational hardness, but it would not mean that every cipher breaks instantly. Structural attacks on AES and the information-theoretic security of OTP are on different layers from P=NP. PBA makes no claim that it survives P=NP. It only has an engineering path: change the suite and use a migration proof.

### 9.5 Comparison with the Bitcoin security model

Bitcoin's security model is "honest nodes control a majority of hash rate" plus ECDSA, SHA-256, and the longest chain. PBA's model is two independent signature legs, local chain validation, and optional public anchoring. Bitcoin's security is network-level and supported by economic incentives. PBA's security is single-machine level and supported by algorithm diversity and file protection. They cannot be ranked directly because the attack surfaces differ.

**Table 12 Security model comparison**

| Dimension | Bitcoin | PBA Core |
| --- | --- | --- |
| Main defense | Majority hash rate, longest chain, ECDSA, SHA-256 | Dual signatures, Argon2id+GCM, local validation, anchoring |
| Network attacks | 51% hash rate, eclipse, forks | No P2P, so these consensus attacks do not exist |
| Single point of failure | ECDSA broken, SHA-256 broken | One leg broken fails closed; both families must break to lose the dual guarantee |
| Private-key protection | Wallet-dependent | Argon2id + AES-256-GCM sealing |
| External time | Its own chain | Optional BTC/EVM anchoring |
| Audit status | Long public research | Single-machine tests pass; no external security audit |

---

[Previous: 02_design_and_keys.md](02_design_and_keys.md) | [Next: 04_implementation_and_comparison.md](04_implementation_and_comparison.md)
