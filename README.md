# pqc-tpke

A demonstration project for non-interactive, one-round $(t, n)$ threshold encryption/decryption and threshold signatures built with standard post-quantum cryptographic algorithms (**FIPS 203 ML-KEM-768** and **FIPS 204 ML-DSA-44**). The default parameters are $t=5, n=7$.

This project explores a practical migration path from traditional threshold encryption schemes based on BLS12-381 to post-quantum cryptography.

---

## Why this construction?

BLS12-381 provides several useful properties for threshold decryption: bilinear pairings offer noise-free linear homomorphism, relatively convenient signature/decryption isomorphism, and short public keys. PQC migration presents a different set of constraints:

1. **PQC signatures cannot directly replace threshold encryption**
   Hash-based signatures such as SLH-DSA do not provide the required algebraic homomorphism. Lattice signatures such as ML-DSA or Falcon are constrained by short-vector norms and rejection sampling, and cannot directly serve as encryption mechanisms. Encryption and signing keys should also not be safely shared.

2. **Independent public keys may be lighter for a small committee**
   Preserving a single fixed public key with one-round, non-interactive threshold decryption would require threshold Ring-LWE, noise flooding, and integer denominator handling. That generally expands the modulus and ring dimension and can produce public keys and ciphertexts in the approximately 14-40 KB range, often with custom lattice parameters.

   With $(5,7)$ committee sizes, combining Shamir secret sharing with seven standard ML-KEM-768 encapsulations is simpler: the public-key bundle is 8,288 bytes, the key-encapsulation header is 8,220 bytes, and all cryptographic primitives remain standardized.

3. **The business data is encrypted only once**
   Only the 32-byte AES-256 session key is split and separately encapsulated. Whether the plaintext is a few hundred bytes or several gigabytes, the business data is encrypted once with AES-256-GCM.

### Design comparison (default $t=5, n=7$)

| Metric | Traditional BLS12-381 | This project (Shamir + 7 x ML-KEM-768 + ML-DSA-44) | Single-public-key threshold Ring-LWE (reference) |
| :--- | :--- | :--- | :--- |
| Encryption public-key size | 48 B / 96 B | **8,288 B** (with a 32-B external `CommitteeID`) | Approximately 14-40 KB |
| Key-encapsulation header | Approximately 96 B | **8,220 B** (seven key shares and anti-cheating commitments) | Approximately 14-40 KB |
| Threshold-signature size | 48 B / 96 B | **12,156 B** (five ML-DSA-44 signatures plus the ID header) | -- |
| DKG required | Usually | **No** (nodes derive keys locally from a master seed) | Required or a trusted setup |
| Decryption/signing rounds | 1 round, non-interactive | **1 round, non-interactive** (no node-to-node communication) | 1 round, non-interactive |
| Cryptographic primitives | Pairing curve | **FIPS 203 / FIPS 204** through `circl` | Custom lattice parameters |

---

## Core design

### 1. One master seed derives isolated keypairs without DKG

ML-KEM and ML-DSA keys must remain cryptographically isolated. To preserve a single-secret operational model, every node stores one 32-byte `MasterSeed` and deterministically derives both keypairs with domain-separated SHAKE256. See [`NewNodeFromSeed`](committee.go).

* `SHAKE256("pqc-tpke/mlkem768-seed" || MasterSeed)` -> ML-KEM-768 keypair for decryption
* `SHAKE256("pqc-tpke/mldsa44-seed" || MasterSeed)` -> ML-DSA-44 keypair for signing

[`NodePublicIdentity`](committee.go) binds the node ID, KEM public key, and DSA public key and computes a SHA3-256 fingerprint using the `"node-id-v1"` domain prefix. [`NewCommitteePublicKey`](committee.go) validates the threshold range $(2 \leq t \leq n \leq 255)$ and sequential node IDs $(1 \dots n)$, and checks the ML-KEM and ML-DSA public-key encodings.

The committee threshold and public parameters are also summarized into a 32-byte [`CommitteeID`](committee.go) using the `"committee-id-v1"` domain prefix.

---

### 2. One-round, non-interactive $(t, n)$ threshold encryption/decryption

```mermaid
flowchart LR
    P["Plaintext"] -->|"1. Random AES-256 key"| AES["AES-256-GCM encrypt once"]
    K["32-B AES key"] -->|"2. GF(2^8) Shamir (5,7)"| S["7 shares s_1..s_7"]
    S -->|"3. Compute PolyAAD"| AES
    S -->|"4. ML-KEM-768 encapsulation + commitment"| ENV["EncryptedEnvelope<br/>(8220-B header + ciphertext)"]
    ENV -->|"5. Local node decapsulation, no interaction"| DS["DecryptionShare<br/>(s_i, salt_i)"]
    DS -->|"6. Commit checks + interpolation + PolyAAD/GCM validation"| OUT["Recovered plaintext"]
```

* **Finite-field secret sharing** ([shamir.go](shamir.go)):
  The implementation uses $\text{GF}(2^8)$ with the irreducible polynomial $x^8+x^4+x^3+x+1$, or `0x11b`. It performs Shamir splitting and Lagrange interpolation independently for each byte. Evaluation points are fixed at $X=1 \dots n$, and $2 \leq t \leq n \leq 255$ is supported.

* **Share encapsulation and masking**:
  For node $i$, the sender generates a random 16-byte `salt_i`, encapsulates the node's ML-KEM-768 public key to obtain shared secret $ss_i$, and derives a 48-byte mask with `SHAKE256("share-mask-v1" || ss_i)`. The mask XOR-protects `share_i || salt_i`, producing `MaskedShare`.

* **Encrypted-package structure validation**:
  Before aggregation, [`validateEnvelopeStructure`](committee.go) validates that the `CommitteeID` matches, `len(KeyPackages) == committee.Total`, and every package corresponds in the exact expected order to `committee.Nodes`. Missing, duplicate, unknown, or reordered `NodeID` values are rejected. [`PartialDecrypt`](committee.go) also rejects duplicate package IDs.

* **Decryption-side $O(1)$ cheating protection**:
  Every encrypted package includes a commitment:

  $$\text{Commit}_i = \text{SHA3-256}(\texttt{"share-commit-v1} \parallel \text{uint32}(i) \parallel s_i \parallel \text{salt}_i)$$

  [`AggregateDecrypt`](committee.go) compares each submitted [`DecryptionShare`](committee.go) against its commitment using a constant-time comparison before interpolation. Forged shares are removed instead of polluting the reconstructed polynomial.

* **Binding to the complete polynomial**:
  The sender derives `AES-256-GCM` AAD from the committee ID and all $n$ Shamir evaluation points using the `"poly-aad-v1"` domain prefix:

  $$\text{AAD}=\text{SHA3-256}(\texttt{"poly-aad-v1"} \parallel \text{CommitteeID} \parallel X_1 \parallel Y_1 \parallel \dots \parallel X_n \parallel Y_n)$$

  After recovering the key, the aggregator recomputes all $n$ points with [`InterpolateAt`](shamir.go) and opens the AES-GCM ciphertext. This binds the ciphertext to the recovered $(t-1)$-degree polynomial.

---

### 3. One-round threshold signatures and witness separation

The implementation combines independent ML-DSA-44 public keys and separates the signing witnesses from the business-state representation.

* **Deterministic signatures**:
  [`Node.SignPayload`](committee.go) calls `mldsa44.SignTo(..., []byte("pqc-tpke-v1"), false, ...)` to create a deterministic, non-randomized ML-DSA-44 signature over the original payload.

* **Fixed canonical quorum**:
  [`AggregateSignatures`](committee.go) removes invalid and duplicate signatures, sorts valid signatures by ascending `NodeID`, and keeps exactly the lowest $t$ signer IDs. [`VerifyThresholdSignature`](committee.go) requires exactly `committee.Threshold` signatures, ascending IDs, and no duplicates.

  Therefore, every aggregated `(5,7)` signature bundle has a fixed size of **12,156 bytes**. For the same quorum, submitting signatures in a different order produces the same [`ThresholdSignature.Bytes()`](committee.go) encoding.

* **Application-level state digest**:
  [`CorePayloadHash`](committee.go) calculates `SHA3-256("core-payload-v1" || payload)`. This is an optional application-layer helper; it is not currently embedded in `SignPayload` or `ThresholdSignature.Bytes()`. Applications can use it as a business-state identifier that does not change between different valid signing subsets.

---

## Repository layout

| File | Description |
| :--- | :--- |
| [go.mod](go.mod) / [go.sum](go.sum) | Go module configuration (Go `1.23.1`, CIRCL `v1.5.0`, and `golang.org/x/crypto v0.35.0`) |
| [shamir.go](shamir.go) | $\text{GF}(2^8)$ arithmetic and $(t,n)$ Shamir secret sharing (`SplitShamir`, `InterpolateAt`, and `CombineShamir`) |
| [committee.go](committee.go) | Committee identities, master-seed derivation, threshold encryption/decryption, and threshold signatures |
| [main.go](main.go) | End-to-end demonstration for `(5,7)` initialization, encryption, forged-share rejection, and threshold signing |
| [threshold_test.go](threshold_test.go) | Unit tests for deterministic derivation, all 5-of-7 subsets, cheating detection, canonical ordering, and structural validation |

---

## Quick start

### Requirements

* Go 1.23+

### Run the unit tests

```powershell
go test -v ./...
```

The suite contains seven test groups:

1. `TestSingleSeedDeterministicDerivation` verifies deterministic master-seed derivation and public identities.
2. `TestShamirAll5Of7Subsets` exhaustively tests all $\binom{7}{5}=21$ 5-share subsets and verifies that four shares are insufficient.
3. `TestThresholdEncryptDecryptWithCheaterDetection` tests insufficient shares, forged-share rejection, plaintext recovery, and AES-GCM authentication failure after ciphertext tampering.
4. `TestThresholdSigningAndCanonicalVerification` tests forged-signature rejection, canonical ordering, deterministic aggregation, and tampered-payload verification failure.
5. `TestNewCommitteePublicKeyRejectsMalformedKEMPK` verifies that malformed, unnormalized ML-KEM-768 public keys are rejected.
6. `TestAggregateDecryptRejectsMalformedEnvelope` verifies malformed package counts, duplicate IDs, reordered IDs, and unknown IDs.
7. `TestThresholdSigningCanonicalFixedQuorum` verifies that aggregation retains exactly the lowest five node IDs and that oversized signature bundles are rejected.

### Run the end-to-end demo

```powershell
go run .
```

Typical output:

```text
=== Post-Quantum (5, 7) Non-Interactive Threshold Demo (No DKG) ===
KEM: ML-KEM-768 (FIPS 203) | Sig: ML-DSA-44 (FIPS 204) | Data: AES-256-GCM

[1] Committee Initialized (t=5, n=7)
    CommitteeID (32B digest): ...
    KEM Public Key Bundle   : 8288 bytes (7 x ML-KEM-768)
    DSA Public Key Bundle   : 9184 bytes (7 x ML-DSA-44)

[2] Client Encryption (1x AES-256-GCM + 7x ML-KEM-768 Encaps)
    Plaintext Size          : 81 bytes
    AES Ciphertext Size     : 97 bytes (only 1 copy of data!)
    Threshold Key Header    : 8220 bytes (7 key shares + commits)
    ...

[3] Non-Interactive Threshold Decryption
    Submitted Shares        : 6 (Node 2 forged + Nodes 1,3,5,6,7 honest)
    Cheater Detected/Rejected: Node [2] (caught in O(1) via commit check)
    Recovered Plaintext     : "Confidential payload protected against Harvest-Now-Decrypt-Later quantum attacks!"
    ...

[4] Non-Interactive Threshold Signing (Deterministic ML-DSA-44 + Witness Separation)
    Threshold Sig Size (5/7)       : 12156 bytes
    Same Subset Re-ordered Identical: true
    ...
```

---

## Security boundaries and future production work

This repository is a cryptographic protocol and engineering-feasibility prototype. It should not be treated as a production-ready implementation without additional work.

1. **Malicious sender and public verifiability**
   `Commit` and `PolyAAD` efficiently detect cheating by committee members. However, a malicious sender can produce inconsistent packages or encapsulate invalid shares. Honest nodes will detect a final AES-GCM or polynomial-consistency failure, but third parties cannot independently prove consistency of all seven packages at the ingestion stage without decryption. A PVSS scheme or an appropriate zero-knowledge proof would be required for publicly verifiable encryption.

2. **Hybrid migration**
   Existing BLS12-381 deployments can preserve the existing key encapsulation as $K_{\text{BLS}}$ while using this scheme's PQC encapsulation as $K_{\text{PQC}}$. A construction such as $K=\text{HKDF}(K_{\text{BLS}} \parallel K_{\text{PQC}})$ could provide an online compatibility path and mitigate harvest-now/decrypt-later attacks.

3. **Engineering work remaining**
   * Split the demo into reusable library packages and CLI or RPC services.
   * Add standard binary, Protocol Buffers, or JSON encoding and an explicit protocol-version field.
   * Implement explicit zeroization for temporary `aesKey`, `ss`, and `MasterSeed` values.
   * Define committee key rotation and re-sharing procedures.
