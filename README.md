# pqc-tpke

A demonstration project for non-interactive, one-round $(t, n)$ threshold encryption/decryption, verifiable encryption (**MPCitH-VE**), and threshold signatures built with standard post-quantum cryptographic algorithms (**FIPS 203 ML-KEM-512** and **FIPS 204 ML-DSA-44**). The default parameters are $t=5, n=7$.

This project explores a practical migration path from traditional threshold encryption schemes based on BLS12-381 to post-quantum cryptography.

---

## Why this construction?

BLS12-381 provides several useful properties for threshold decryption: bilinear pairings offer noise-free linear homomorphism, relatively convenient signature/decryption isomorphism, and short public keys. PQC migration presents a different set of constraints:

1. **PQC signatures cannot directly replace threshold encryption**
   Hash-based signatures such as SLH-DSA do not provide the required algebraic homomorphism. Lattice signatures such as ML-DSA or Falcon are constrained by short-vector norms and rejection sampling, and cannot directly serve as encryption mechanisms. Encryption and signing keys should also not be safely shared.

2. **Independent public keys may be lighter for a small committee**
   Preserving a single fixed public key with one-round, non-interactive threshold decryption would require threshold Ring-LWE, noise flooding, and integer denominator handling. That generally expands the modulus and ring dimension and can produce public keys and ciphertexts in the approximately 14-40 KB range, often with custom lattice parameters.

   With $(5,7)$ committee sizes, combining Shamir secret sharing with seven standard ML-KEM-512 encapsulations is simpler: the public-key bundle is 5,600 bytes, the baseline key-encapsulation header is 5,980 bytes, and all cryptographic primitives remain standardized. For consensus / mempool scenarios requiring early interception of malformed ciphertexts, [mpcith_ve.go](mpcith_ve.go) adds **MPCitH-VE** ($N=64, \tau=22$, 133.2 KB proof + ciphertexts) using `ML-KEM-512` as a black-box extractable commitment without DKG or lattice ZK circuits.

3. **The business data is encrypted only once**
   Only the 32-byte AES-256 session key is split and separately encapsulated. Whether the plaintext is a few hundred bytes or several gigabytes, the business data is encrypted once with AES-256-GCM.

### Design comparison (default $t=5, n=7$)

| Metric | Traditional BLS12-381 | Baseline (Shamir + 7×ML-KEM-512) | Verifiable (MPCitH-VE, $N=64, \tau=22$) |
| :--- | :--- | :--- | :--- |
| Encryption public-key size | 48 B / 96 B | **5,600 B** (with 32-B `CommitteeID`) | **5,600 B** (same keys) |
| Key-encapsulation / proof size | ~96 B | **5,980 B** (no sender ZK) | **136,409 B (~133.2 KB)** (with ZK proof) |
| Threshold-signature size | 48 B / 96 B | **12,156 B** (5×ML-DSA-44 + IDs) | **12,156 B** |
| DKG required | Usually | **No** (local seed derivation) | **No** (local seed derivation) |
| Early invalid-ciphertext interception | Yes (pairings) | No (detected after decryption) | **Yes** (`VerifyEnvelopeProof`, ~27 ms) |
| Decryption/signing rounds | 1 round, non-interactive | **1 round, non-interactive** | **1 round, non-interactive** |
| Cryptographic primitives | Pairing curve | **FIPS 203 / FIPS 204** (`circl`) | **FIPS 203 / FIPS 204** + MPCitH-VE |

---

## Core design

### 1. One master seed derives isolated keypairs without DKG

ML-KEM and ML-DSA keys must remain cryptographically isolated. To preserve a single-secret operational model, every node stores one 32-byte `MasterSeed` and deterministically derives both keypairs with domain-separated SHAKE256. See [`NewNodeFromSeed`](committee.go).

* `SHAKE256("pqc-tpke/mlkem512-seed" || MasterSeed)` -> ML-KEM-512 keypair for decryption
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
  For node $i$, the sender generates a random 16-byte `salt_i`, encapsulates the node's ML-KEM-512 public key to obtain shared secret $ss_i$, and derives a 48-byte mask with `SHAKE256("share-mask-v1" || ss_i)`. The mask XOR-protects `share_i || salt_i`, producing `MaskedShare`.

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

### 3. Verifiable Encryption via MPCitH-VE (`mpcith_ve.go`)

Based on *Verifiable Encryption from MPC-in-the-Head* (Takahashi & Zaverucha, CiC 2024), [mpcith_ve.go](mpcith_ve.go) provides zero-knowledge ciphertext validity proofs using `ML-KEM-512` (FO-transformed, undeniable) as a black-box extractable commitment:

* **Parameters**: $N = 64$ MPC parties ($\log_2 N = 6$ binary GGM seed tree) and $\tau = 22$ parallel repetitions, giving $(1/64)^{22} = 2^{-132}$ soundness.
* **Early invalid-ciphertext interception**: [`EncryptVerifiable`](mpcith_ve.go) additively shares the $\text{GF}(2^8)$ Shamir polynomial across $N$ MPC parties and binds all party packages and commitments via Fiat-Shamir. [`VerifyEnvelopeProof`](mpcith_ve.go) verifies consistency without any secret key (~27 ms), rejecting malformed or inconsistent ciphertexts before block inclusion or decryption.
* **Mutual accountability**: [`PartialDecryptVerifiable`](mpcith_ve.go) and [`AggregateDecryptVerifiable`](mpcith_ve.go) combine sender-side ZK verification with $O(1)$ per-node `Commit` verification, cleanly attributing cheating to either the sender or specific committee members.

---

### 4. One-round threshold signatures and witness separation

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
| [committee.go](committee.go) | Committee identities, master-seed derivation, baseline threshold encryption/decryption, and threshold signatures |
| [mpcith_ve.go](mpcith_ve.go) | MPCitH-VE verifiable encryption (`EncryptVerifiable`, `VerifyEnvelopeProof`, `PartialDecryptVerifiable`, `AggregateDecryptVerifiable`) |
| [main.go](main.go) | End-to-end demonstration for `(5,7)` baseline encryption, threshold signing, and MPCitH-VE early interception |
| [threshold_test.go](threshold_test.go) | Unit tests for deterministic derivation, all 5-of-7 subsets, cheater detection, canonical ordering, and MPCitH-VE |

---

## Quick start

### Requirements

* Go 1.23+

### Run the unit tests

```powershell
go test -v ./...
```

The suite contains eight test groups:

1. `TestSingleSeedDeterministicDerivation` verifies deterministic master-seed derivation and public identities.
2. `TestShamirAll5Of7Subsets` exhaustively tests all $\binom{7}{5}=21$ 5-share subsets and verifies that four shares are insufficient.
3. `TestThresholdEncryptDecryptWithCheaterDetection` tests insufficient shares, forged-share rejection, plaintext recovery, and AES-GCM authentication failure after ciphertext tampering.
4. `TestThresholdSigningAndCanonicalVerification` tests forged-signature rejection, canonical ordering, deterministic aggregation, and tampered-payload verification failure.
5. `TestNewCommitteePublicKeyRejectsMalformedKEMPK` verifies that malformed, unnormalized ML-KEM-512 public keys are rejected.
6. `TestAggregateDecryptRejectsMalformedEnvelope` verifies malformed package counts, duplicate IDs, reordered IDs, and unknown IDs.
7. `TestThresholdSigningCanonicalFixedQuorum` verifies that aggregation retains exactly the lowest five node IDs and that oversized signature bundles are rejected.
8. `TestMPCitHVE_EncryptVerifyDecryptWithCheaterDetection` verifies early interception of tampered `KEMCT`/`MaskedShare`/`Commit`/AES-GCM payloads and $O(1)$ rejection of forged node decryption shares.

### Run the end-to-end demo

```powershell
go run .
```

Typical output:

```text
=== Post-Quantum (5, 7) Non-Interactive Threshold Demo (No DKG) ===
KEM: ML-KEM-512 (FIPS 203) | Sig: ML-DSA-44 (FIPS 204) | Data: AES-256-GCM

[1] Committee Initialized (t=5, n=7)
    CommitteeID (32B digest): ...
    KEM Public Key Bundle   : 5600 bytes (7 x ML-KEM-512)
    DSA Public Key Bundle   : 9184 bytes (7 x ML-DSA-44)

[2] Client Encryption (1x AES-256-GCM + 7x ML-KEM-512 Encaps)
    Plaintext Size          : 81 bytes
    AES Ciphertext Size     : 97 bytes (only 1 copy of data!)
    Threshold Key Header    : 5980 bytes (7 key shares + commits)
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

[5] MPCitH-VE Verifiable Encryption (N=64, tau=22, ML-KEM-512 ECOM)
    Proof + Ciphertext Size : 136409 bytes (133.2 KB)
    Prove / Verify Latency  : ~31-56ms / ~27ms
    Bad Ciphertext Intercept: true (caught before decryption!)
    Cheater Rejected        : Node [2]
    ...
```

---

## Security boundaries and future production work

This repository is a cryptographic protocol and engineering-feasibility prototype. It should not be treated as a production-ready implementation without additional work.

1. **Malicious sender and public verifiability**
   The baseline `Encrypt` / `AggregateDecrypt` path detects cheating by committee members via `Commit` and by malicious senders after decryption via `PolyAAD` / AES-GCM, without public pre-decryption verification. The `EncryptVerifiable` / `VerifyEnvelopeProof` path ([mpcith_ve.go](mpcith_ve.go)) closes this gap with a 133.2 KB MPCitH-VE proof (~27 ms verification) for early rejection before decryption.

2. **Hybrid migration**
   Existing BLS12-381 deployments can preserve the existing key encapsulation as $K_{\text{BLS}}$ while using this scheme's PQC encapsulation as $K_{\text{PQC}}$. A construction such as $K=\text{HKDF}(K_{\text{BLS}} \parallel K_{\text{PQC}})$ could provide an online compatibility path and mitigate harvest-now/decrypt-later attacks.

3. **Engineering work remaining**
   * Split the demo into reusable library packages and CLI or RPC services.
   * Add standard binary, Protocol Buffers, or JSON encoding and an explicit protocol-version field.
   * Implement explicit zeroization for temporary `aesKey`, `ss`, and `MasterSeed` values.
   * Define committee key rotation and re-sharing procedures.
