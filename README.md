# pqc-tpke

A **DKG-free, 1-round non-interactive, publicly verifiable $(5, 7)$ post-quantum threshold encryption and threshold signing** framework targeting business payloads up to **128 KB**.

Designed for migrating legacy **BLS12-381** threshold encryption schemes to post-quantum cryptography (PQC), this architecture combines **prime-field $\mathbb{F}_{65537}$ Shamir secret sharing + high-rank `Module-LWE (k=4, d=256, q=7681)` + cross-platform `Plonky3` ZK-STARKs (`HidingFriPcs` / `Poseidon2`) + `AES-256-GCM` + `ML-DSA-44`**. It encrypts the bulk payload only once while enforcing **pre-decryption public envelope verification and Split-View prevention** on both `x86-64` (`AVX2`) and `ARM64` (`NEON`) without requiring Distributed Key Generation (DKG) or `AVX-512`.

---

## Architecture & Security Guarantees

```mermaid
flowchart LR
    P["Plaintext <= 128 KB"] -->|"1. Random 32B AES Key"| AES["1x AES-256-GCM Encryption"]
    K["32B AES Key<br/>(16 x F_65537 elements)"] -->|"2. F_65537 Shamir (5,7)"| S["7 field shares s_1..s_7"]
    AES -->|"3. ComputeCiphertextDigest"| FS["Fiat-Shamir Context Binding"]
    S -->|"4. Module-LWE (k=4,d=256,q=7681) + Plonky3 STARK"| ENV["EncryptedEnvelope<br/>(7x 2080B CT + ~1.23MB pi + 1 AES CT)"]
    ENV -->|"5. VerifyEnvelope (Public, No SK)"| GATE{"Prevent Split-View / Tampering"}
    GATE -->|"Valid"| PD["Node Local PartialDecrypt"]
    PD -->|"6. Subset Consistency + AES-GCM"| OUT["Recovered Plaintext"]
```

### Core Components

1. **Prime-Field $\mathbb{F}_{65537}$ Shamir Secret Sharing ([shamir.go](shamir.go))**
   * Losslessly encodes the 32-byte `aesKey` into 16 elements of the Fermat prime field $\mathbb{F}_{65537}$ ($2^{16}+1$, 2 bytes per element) and proves the degree-4 polynomial checks directly inside the `Plonky3` arithmetic intermediate representation (AIR) without wrap-around mod `BabyBear` ($p_{\text{bb}} = 2013265921$).
   * Each node derives its secret/public keypair deterministically from a single 32-byte `MasterSeed` via domain-separated `SHAKE256` ([committee.go](committee.go#L70-L98)), keeping encryption keys and `ML-DSA-44` signing keys isolated with **no DKG**.
2. **Cross-Platform `Plonky3` ZK-STARK Sidecar ([sidecar-plonky3/](sidecar-plonky3/Cargo.toml))**
   * Replaces the Linux/AVX-512 `LaZeR` concept with a pure-Rust `Plonky3` verifiable encryption engine ([mlwe.rs](sidecar-plonky3/src/mlwe.rs), [air.rs](sidecar-plonky3/src/air.rs), [stark.rs](sidecar-plonky3/src/stark.rs), [main.rs](sidecar-plonky3/src/main.rs)) portable across Windows, Linux, and macOS on both `x86-64` (`AVX2`) and `ARM64` (`NEON`).
   * **Algebraic `Module-LWE (k=4, d=256, q=7681)`**: Module rank $k = 4$ ($N = 1024$) defends against rank-exponential structured lattice attacks; packed public key is **1,664 B/node** (`11,648 B` for 7 nodes) and ciphertext is **2,080 B/node** (`14,560 B` for 7 nodes).
   * **Circuit Soundness**: Proves ternary noise bounds $r, e_1, e_2 \in \{-1, 0, 1\}$, 8-stage Pease negacyclic NTT/INTT, modulo-`7681` quotient range checks ($w' \in [0, 4095]$), canonical $\mathbb{F}_{65537}$ 17-bit decoding ($b_{16} \sum_{j=0}^{15} b_j = 0 \implies \text{val} \le 65536$), and degree-4 Shamir evaluation over $\mathbb{F}_{65537}$, verified against negative witness attacks via `p3_air::check_all_constraints`.
   * **True Zero-Knowledge**: Configured with `HidingFriPcs` (`MerkleTreeHidingMmcs`, `Poseidon2BabyBear<16>`, `Shake256Rng`), `log_blowup = 2`, `num_queries = 64`, `commit_proof_of_work_bits = 8`, and `query_proof_of_work_bits = 16`.
3. **Pre-Decryption Public Verification & Byzantine Decryptor Isolation ([committee.go](committee.go))**
   * [`ComputeCiphertextDigest`](committee.go#L238-L247) binds `CommitteeID`, `Nonce`, and the `AES-256-GCM` ciphertext into the STARK Fiat-Shamir public values so ciphertext swapping or tampering is rejected by [`VerifyEnvelope`](committee.go#L356-L359) before any node touches a private key.
   * [`AggregateDecrypt`](committee.go#L388-L453) performs `VerifyEnvelope`, checks share openings, and uses $\mathbb{F}_{65537}$ subset fallback ($\le \binom{7}{5} = 21$ combinations) authenticated by `AES-256-GCM` to isolate Byzantine decryptors without trusting unproved outside-ZK encryptor commits.
4. **Local Test Double vs. Production Sidecar ([backend.go](backend.go))**
   * [`SidecarBackend`](sidecar_client.go): Production HTTP+JSON client connecting to `sidecar-plonky3` (`/health`, `/v1/derive_pubkey`, `/v1/seal_and_prove`, `/v1/verify_proof`, `/v1/partial_decrypt`, `/v1/verify_share`).
   * [`InsecureMockBackend`](mock_backend.go): Non-production test double (`IsProductionSafe() == false`) used only when `PQC_SIDECAR_URL` is unset for fast Go protocol/unit testing without real ZK soundness.
5. **Canonical Fixed-Quorum `ML-DSA-44` Signing ([committee.go](committee.go))**
   * `AggregateSignatures` sorts valid `ML-DSA-44` signatures ascending by `NodeID` and truncates strictly to `Threshold` signatures (**12,156 bytes** canonical 5-of-7 bundle).

---

## Measured Benchmarks

Measured natively on Windows 11 (`12th Gen Intel(R) Core(TM) i5-12500H`, 16 logical cores, AVX2, no AVX-512):

### 1. End-to-End Go + `sidecar-plonky3` (`--release`, `-C target-cpu=native`)

| Metric | Observed Result |
| :--- | :--- |
| Committee KEM Public Keys (`7 x MLWE PK`, `k=4, d=256, q=7681`) | **11,648 bytes** (`1,664 B` / node) |
| Committee DSA Public Keys (`7 x ML-DSA-44`) | **9,184 bytes** |
| Sealed Ciphertext Packages (`7 x MLWE CT`) | **14,560 bytes** (`2,080 B` / node) |
| `Plonky3` ZK-STARK Proof (`HidingFriPcs`, `postcard`) | **~1,261,425 – 1,261,516 bytes** (`~1,232 KB`) |
| Total Key + Proof Header (64 KB payload demo) | **1,276,376 bytes** |
| Client Encryption + `seal_and_prove` (`64 KB`) | **15.55 s** (`prove ~15.99 s` standalone test) |
| Public `VerifyEnvelope` (`verify_sealed_proof`) | **1.78 – 2.04 s** |
| Canonical `5/7 ML-DSA-44` Threshold Signature | **12,156 bytes** |

### 2. Go Core Primitives & Protocol Overhead (`go test -bench=Benchmark`)

| Operation | Latency (`ns/op`) | Throughput / Notes |
| :--- | :--- | :--- |
| `BenchmarkShamirFpSplit_5of7` | `17,646 ns/op` | 32B secret to 7 $\mathbb{F}_{65537}$ shares |
| `BenchmarkShamirFpCombine_5of7` | `1,062 ns/op` | Lagrange interpolation over 5 shares |
| `BenchmarkSignPayload_MLDSA44` | `764,003 ns/op` | Single-node deterministic `ML-DSA-44` sign |
| `BenchmarkAggregateSignatures_5of7` | `602,274 ns/op` | Verify + canonicalize 5-of-7 quorum |
| `BenchmarkVerifyThresholdSignature_5of7` | `563,543 ns/op` | Verify canonical 12,156 B signature |

---

## Repository Layout

| File / Directory | Description |
| :--- | :--- |
| [shamir.go](shamir.go) | $\mathbb{F}_{65537}$ field arithmetic, byte packing/unpacking, $(t, n)$ Shamir split, interpolation, and consistency checks |
| [backend.go](backend.go) | `VerifiableKEMBackend` abstraction interface |
| [sidecar_client.go](sidecar_client.go) | HTTP+JSON client (`SidecarBackend`) targeting `sidecar-plonky3` |
| [mock_backend.go](mock_backend.go) | Fast non-production `ML-KEM-768` test double (`InsecureMockBackend`) |
| [committee.go](committee.go) | Committee validation (`ModuleRank >= 3`), CCA-bound envelopes, `VerifyEnvelope`, Byzantine subset fallback, and `ML-DSA-44` signing |
| [main.go](main.go) | End-to-end demo (auto-selects `PQC_SIDECAR_URL` or `InsecureMockBackend`) |
| [threshold_test.go](threshold_test.go) | Go unit tests covering $\binom{7}{5}=21$ subsets, 128 KB boundary, Byzantine subset isolation, HTTP contract, and canonical signing |
| [benchmark_test.go](benchmark_test.go) | Go microbenchmarks for $\mathbb{F}_{65537}$ Shamir, `AES-GCM`, `InsecureMockBackend`, and `ML-DSA-44` |
| [sidecar-plonky3/](sidecar-plonky3/Cargo.toml) | Cross-platform Rust `Plonky3` ZK-STARK sidecar (`mlwe.rs`, `air.rs`, `stark.rs`, `main.rs`) |

---

## Quick Start

### 1. Build and Test the Cross-Platform `Plonky3` Sidecar

```powershell
cd sidecar-plonky3
$env:RUSTFLAGS="-C target-cpu=native"
cargo test --release --offline -- --nocapture
cargo build --release --offline
```

Start the HTTP sidecar (defaults to `127.0.0.1:8090`, configurable via `--addr` or `SIDECAR_ADDR`):

```powershell
.\target\release\sidecar-plonky3.exe --addr 127.0.0.1:8090
```

### 2. Run Go Tests and End-to-End Demo

Run the Go demo backed by the real `Plonky3` ZK-STARK sidecar:

```powershell
$env:PQC_SIDECAR_URL="http://127.0.0.1:8090"
go run .
```

Run Go unit tests and vet (uses `InsecureMockBackend` when `PQC_SIDECAR_URL` is unset):

```powershell
go test -v -count=1 ./...
go vet ./...
```
