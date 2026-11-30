## 3 The Design of PBA Core
### 3.1 Goals and boundaries

PBA Core's goals fit in five sentences. One identity consists of two private keys. Both keys must sign. Private keys are sealed before they touch disk. The ledger can verify itself, persist, and anchor to a public chain. An AI agent can carry an offline-verifiable identity card. The project does not aim to be a payment network and does not issue a token. Its "coin" is an integer unit in a local ledger. The block reward is a fixed 50. There is no crowdsale, no exchange, and no price.

The boundaries matter. PBA Core has no peer-to-peer network, no multi-node consensus, no difficulty adjustment, no block synchronization, no SPV, no hardware wallet, and no external security audit. It is a single-machine chain that one person or one application runs and verifies. It can anchor its latest block hash to Bitcoin or an EVM chain, which gives outsiders a time reference. Anchoring is not consensus, and it does not mean Bitcoin has endorsed the chain.

### 3.2 Five modules

The code is split into five functional blocks, plus a command-line layer, package entry points, and tests. The split follows the work: sign, store keys, keep the ledger, anchor, and issue cards. Each part has a clear boundary.

**Table 1 Module map of PBA Core**

| File | Responsibility | Key point |
| --- | --- | --- |
| primitives.py | Canonical JSON, SHA-256, Base58Check, Merkle, leading-zero check | Common base for hashes and encoding |
| dualsig.py | ECDSA + ML-DSA-87 keys, dual signing and verification, addresses, migration proofs | mode is fixed to DUAL_ONLY; no single-sign entry |
| keystore.py | Argon2id key derivation, AES-256-GCM sealing, atomic writes | Header is AAD; one changed field breaks decryption |
| chain.py | Blocks, transactions, Merkle, PoW, balances, nonces | Single-machine verifiable ledger, not a public chain |
| anchor.py | Bitcoin OP_RETURN, EVM calldata, PBAAnchor.sol | Builds payloads only; no broadcast, no keys |
| agent.py | PBA-AGENT-CARD identity card | Operator dual-signs; card can expire |
| cli.py | Command-line entry | keygen, chain, anchor, agent-card, and more |
| test_pba_core.py | 12 regression tests | Covers dual signatures, sealing, chain, anchor, agent card |
| requirements.txt | Dependency list | cryptography, argon2-cffi, dilithium-py |

### 3.3 An everyday analogy and a glossary

One way to picture PBA Core is a safe plus an account book. The dual keys are two different locks that must open together. The address is the joint fingerprint of the two locks. Sealing a private key puts it in a box that opens only after a deliberately slow passphrase mix. The hash chain binds each page number to the fingerprint of the previous page. The Merkle root presses a stack of receipts into one total fingerprint. Proof-of-work stamps each page with a hard-to-make, easy-to-check seal. Public-chain anchoring publishes the latest page fingerprint in a newspaper. The AI agent card is an employee badge with a scope and an expiry date.

The table below explains the terms that appear again and again. If a technical word blocks you, come back here.

**Table 2 A plain-language glossary**

| Term | One-sentence explanation |
| --- | --- |
| Hash | Compresses any content into a fixed-length fingerprint; change the content and the fingerprint changes. |
| Public / private key | The public key is a lock that can be shared; the private key is the key that must be hidden. Sign with the private key, verify with the public key. |
| Digital signature | A stamp made with a private key. Change the content or the key and the stamp no longer matches. |
| Nonce | A number used once. In a chain it stops replay; in PoW it is the value being tried. |
| Merkle root | The total fingerprint obtained by hashing transactions in pairs and moving up the tree. |
| PoW | Proof-of-work. The hash must start with a number of zeros. Hard to produce, fast to check. |
| KDF | Key derivation function. Turns a passphrase into an encryption key; Argon2id is one kind. |
| AEAD | Authenticated encryption with associated data. Encrypts and produces a tamper-evident tag; AES-GCM is one example. |
| Anchoring | Writes this chain's block hash onto another public chain, borrowing its timestamp as outside evidence. |

### 3.4 A high-level comparison with Bitcoin

A rough table first. Bitcoin is a public cash network. PBA is a private identity and ledger kernel. Both use hash chains, Merkle trees, proof-of-work, and digital signatures, but their purpose, trust model, and failure modes are different.

**Table 3 Bitcoin and PBA Core at a glance**

| Dimension | Bitcoin whitepaper | PBA Core |
| --- | --- | --- |
| Main goal | Peer-to-peer electronic cash without a trusted third party | Dual-signature identity, key sealing, personal/application chain, AI agent card |
| Signature | One ECDSA private key | ECDSA + ML-DSA-87; both must sign |
| Address | Derived from one ECDSA public key | Derived from both public keys |
| Ledger | UTXO, public transaction graph | Account balances + nonces, single-machine ledger |
| Consensus | P2P network + longest chain | No P2P, no consensus; local verification |
| PoW | SHA-256, leading zeros, adjustable difficulty | SHA-256, leading zeros, fixed difficulty |
| Incentive | Block reward + fees | Fixed ledger reward of 50; not market money |
| Privacy | Pseudonymous public keys, public transactions | No dedicated privacy; anchoring exposes only a block hash |
| External time | Its own chain is the timestamp | Optional anchoring to BTC / EVM |
| AI identity | None | PBA-AGENT-CARD |

## 4 Dual Keys and Addresses
### 4.1 The risk of one lock

A single-signature scheme puts the whole identity behind one algorithm and one private key. ECDSA has been used for years. It is mature, fast, and available in many libraries. Its security rests on the hardness of the elliptic-curve discrete logarithm. Shor's algorithm on a quantum computer can solve that problem. This is not science fiction; it is a question of schedule. Any algorithm can also suffer implementation bugs, side channels, or a bad random number. With one lock, there is no second door.

PBA Core does not add a spare key. It requires two locks to open together. A spare key means: if one breaks, the other still opens the door. A dual signature means: if either breaks, the door does not open. The security semantics are different. The first degrades quietly. The second fails loudly.

### 4.2 How two locks work together

The first leg is ECDSA on secp256k1 with SHA-256. It is the leg that most systems can verify today. The second leg is ML-DSA-87, a lattice-based signature standardized in FIPS 204. It is the post-quantum leg. ML-DSA-87 public keys are 2,592 bytes, private keys are 4,896 bytes, and signatures are 4,627 bytes. That is much larger than ECDSA. The size is the price of a post-quantum signature.

Both private keys do not sign the raw message. They sign a domain-separated message: `PBA-DUAL-SIGN-V1\0` followed by the message. Domain separation prevents cross-protocol replay. The same bytes used in another protocol produce a different signed input, so the signature does not transfer. The signature bundle has `suite = S1` and `mode = DUAL_ONLY`. There is no `sign_ecdsa_only` and no `sign_mldsa_only`. A caller cannot choose one leg.

### 4.3 The signature format and fail-closed verification

The public bundle has five fields: version `v`, suite `suite`, address `address`, Base64 of the ECDSA public key in DER, and Base64 of the ML-DSA public key. The signature bundle has five fields: version, suite, mode, Base64 of the ECDSA signature, and Base64 of the ML-DSA-87 signature. Verification first checks version and suite, then requires `mode` to be `DUAL_ONLY`, then checks for missing fields, then checks that the address matches both public keys, and finally verifies each leg.

Fail-closed behavior appears in the details. A missing ECDSA field returns false. A missing ML-DSA field returns false. Changing `mode` to `ECDSA_ONLY` returns false. Replacing the ML-DSA public key with someone else's makes the address mismatch and returns false. An exception in either leg returns false. The verifier does not pass because the other leg succeeded, and it does not skip a check because a field looks plausible.

### 4.4 An address is a fingerprint of two public keys

The address formula is `PBA1-` plus Base58Check(SHA-256(domain separator + ECDSA public key DER + ML-DSA public key)). The domain separator is `PBA-ADDR-V1\0`, which keeps address hashing separate from other hash uses. SHA-256 produces 32 bytes. Base58Check appends a four-byte checksum to those 32 bytes and encodes the result in Base58. After decoding, the payload must be exactly 32 bytes, or the address is invalid.

This design has two benefits. First, the address binds both public keys. Replace either key and the address changes. An attacker cannot swap one public key and keep the old address. Second, the address prefix does not name the algorithm suite. The suite lives in the public bundle and the signature bundle. A future suite change keeps the address formula but produces new keys and a new address. The old address does not silently become the new one.

One detail matters when reading the code: PBA's Base58Check uses a single SHA-256 and takes its first four bytes as the checksum. Bitcoin's common Base58Check uses double SHA-256. Both carry the same name, but the checksum step is different.

### 4.5 How migration works when the algorithm changes

Changing an algorithm is not a public announcement. The old address must prove that it is willing to hand the identity to the new address, and the new address must prove that it accepts. PBA Core's migration proof puts the old public bundle, the new public bundle, a reason, a chain ID, and a timestamp into canonical JSON. The old key and the new key each dual-sign the same statement. Verification also requires an external trust anchor, `expected_old_address`. Without that anchor, verification is refused.

This step is essential. If a verifier checks only the signatures and not the old address, an attacker can generate an old key and a new key, sign a "migration" statement, and claim someone else's identity. The external anchor means the verifier must first know the old address from an independent channel. `verify_migration` treats this as a hard condition, not an option.

### 4.6 Differences from Bitcoin addresses

A Bitcoin P2PKH address is derived from the hash of one ECDSA public key. It binds one key. A PBA address binds two keys. That is the fundamental difference. Bitcoin address prefixes and version bytes express network and script type. PBA's prefix only says "this is a PBA address"; suite information lives in the public bundle. Bitcoin has no built-in migration proof. PBA makes migration a separate statement that requires an external trust anchor.

**Table 4 Fields for dual keys and addresses**

| Object | Fields | Purpose |
| --- | --- | --- |
| Public bundle | v, suite, address, ecdsa_der_b64, mldsa_b64 | Public identity; address is derived from both keys |
| Signature bundle | v, suite, mode, ecdsa_b64, mldsa87_b64 | Dual signature; mode is always DUAL_ONLY |
| Address | PBA1- + Base58Check(32-byte digest) | Joint fingerprint of two public keys |
| Migration statement | v, type, chain, old, new, reason, timestamp | Old and new addresses both dual-sign the same statement |

## 5 Private-Key Sealing
### 5.1 Private keys must not be stored in plaintext

A private key in plaintext on disk is readable by anyone who can read the file. Full-disk encryption, ZIP passwords, and operating-system permissions each have limits. Full-disk encryption is usually unlocked while the system runs. ZIP passwords may use weak algorithms. Permissions do not stop someone who has the disk. PBA Core keeps private keys in memory only and writes a passphrase-encrypted JSON container to disk.

### 5.2 Argon2id makes brute force expensive

A passphrase is not a good encryption key by itself. It may be short, have a narrow distribution, and different passphrases can collide after a simple conversion. A KDF turns the passphrase into a 32-byte key. PBA uses Argon2id with 64 MiB of memory, three passes, and four lanes by default. The important difference from a plain hash is memory hardness. An attacker who wants to test many passphrases in parallel must reserve many 64 MiB blocks, which raises the cost quickly.

The salt is 16 random bytes per file. It ensures that the same passphrase produces different keys in different files, so an attacker cannot precompute one table and reuse it. The Argon2id parameters are bounded: memory 8 to 262,144 KiB, time 1 to 20, parallelism 1 to 16. The upper bounds stop a malicious file header from asking the decryptor for a terabyte of memory or a thousand passes and freezing the machine. These bounds are denial-of-service protection, not a performance recommendation.

The passphrase minimum is eight characters. That is a floor in code, not a security recommendation. Eight random characters and eight digits of "12345678" are not the same. Real use should be longer, random, and stored separately from the ciphertext.

### 5.3 AES-256-GCM encrypts and detects tampering

AES-256-GCM is authenticated encryption with associated data. It does two jobs: it turns plaintext into ciphertext, and it produces an authentication tag. Any change to the ciphertext or the associated data makes the tag fail. PBA uses the entire header as associated data, including KDF parameters, salt, nonce, label, creation time, and metadata. An attacker cannot lower `mem_kib` from 64 MiB to 8 KiB to reduce the guessing cost, and cannot swap the nonce. One changed field breaks decryption.

The nonce is 12 random bytes, unique per file, like the salt. GCM nonces must not repeat, or the security breaks. `secrets.token_bytes` avoids predictable randomness. The derived key is held in a `bytearray` and zeroed after use. This zeroing is best effort. Python may leave copies elsewhere, and the interpreter may place intermediate values in memory it does not control. It is not hardware-grade erasure, but it is better than leaving the key in place.

### 5.4 What the file actually contains

The sealed file is JSON with `magic`, `header`, and `ciphertext_b64`. `magic` is `PBA-KEYSTORE-V1`. The header contains version, KDF name, memory/time/parallelism parameters, salt, cipher name, nonce, label, creation time, and metadata. `ciphertext_b64` is the Base64 of the ciphertext and GCM tag. The header contains no private key, only public parameters. `read_header` needs no passphrase and reads only the header, so parameters can be inspected without decryption.

A wrong passphrase, a changed header, or a changed ciphertext all trigger `InvalidTag`. The code reports one message: "wrong passphrase, or keystore has been tampered with." The message deliberately does not distinguish the two cases, so an attacker does not get a confirmation signal.

### 5.5 Parameter limits and atomic writes

Writes go to a temporary `.tmp` file in the same directory, then `os.replace` swaps it atomically. If power fails halfway, the target is either the old file or the new file, not half of each. This detail is easy to miss, but it matters for a key file.

`seal_keypair` seals the canonical JSON of a dual-key bundle. `seal_file` seals arbitrary bytes. `unseal_keypair` and `unseal_file` restore them. After decryption, the private key exists only inside a `DualKey` object. The code has no entry point that prints the private key.

### 5.6 Differences from Bitcoin wallets

Bitcoin wallets manage keys in many ways: hardware wallets, encrypted wallet files, mnemonic phrases, and custodial services. They cannot be reduced to one model. PBA Core does one narrow thing: it seals a dual-key bundle into an offline JSON file with Argon2id and AES-256-GCM. It does not custody funds, does not connect to a network, and does not integrate with hardware. It is not a wallet and is not suitable as a hot wallet. It is closer to a long-term identity key box.

**Table 5 Default sealing parameters**

| Item | Default | Note |
| --- | --- | --- |
| KDF | Argon2id | Memory-hard; parameters are stored in the header |
| Memory | 65,536 KiB (64 MiB) | Upper bound 262,144 KiB to stop DoS |
| Time cost | 3 passes | Upper bound 20 |
| Parallelism | 4 lanes | Upper bound 16 |
| Salt | 16 random bytes | Different for every file |
| Cipher | AES-256-GCM | 12 random nonce bytes |
| AAD | Canonical JSON of the whole header | Any changed field fails |
| Passphrase floor | 8 characters | A minimum, not a strength recommendation |

---

[Previous: 01_abstract_and_bitcoin.md](01_abstract_and_bitcoin.md) | [Next: 03_chain_agents_security.md](03_chain_agents_security.md)
