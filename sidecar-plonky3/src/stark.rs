use core::convert::Infallible;
use p3_baby_bear::{BabyBear, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rand_core::{TryCryptoRng, TryRng};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use crate::air::{build_public_values, generate_trace, ModuleLweShamirAir, NUM_NODES};
use crate::mlwe::{
    encrypt_node_share, expand_public_matrix_a, pack_ciphertext, unpack_ciphertext,
    NodeEncWitness, D, K, SHAMIR_PRIME, SHARE_ELEMS,
};

#[derive(Clone)]
pub struct Shake256Rng {
    seed: [u8; 32],
    counter: u64,
}

impl Shake256Rng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl TryRng for Shake256Rng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut h = Shake256::default();
        h.update(b"pqc-tpke/zk-blinding-rng-v2");
        h.update(&self.seed);
        h.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        h.finalize_xof().read(dst);
        Ok(())
    }
}

impl TryCryptoRng for Shake256Rng {}

pub type Val = BabyBear;
pub type Perm = Poseidon2BabyBear<16>;
pub type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
pub type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;
pub type ValHidingMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    MyHash,
    MyCompress,
    Shake256Rng,
    2,
    8,
    8,
>;
pub type Challenge = BinomialExtensionField<Val, 4>;
pub type ChallengeHidingMmcs = ExtensionMmcs<Val, Challenge, ValHidingMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type HidingPcs = HidingFriPcs<Val, Dft, ValHidingMmcs, ChallengeHidingMmcs, Shake256Rng>;
pub type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
pub type ZkStarkConfig = StarkConfig<HidingPcs, Challenge, Challenger>;

pub fn make_zk_config(blinding_seed: [u8; 32]) -> ZkStarkConfig {
    // Fixed deterministic Poseidon2 constants shared by prover and verifier.
    let mut perm_rng = StdRng::seed_from_u64(0x707163_74706b65);
    let perm = Perm::new_from_rng_128(&mut perm_rng);
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());

    let pcs_rng = Shake256Rng::from_seed(blinding_seed);
    let mut mmcs_seed = blinding_seed;
    mmcs_seed[0] ^= 0xA5;
    let mmcs_rng = Shake256Rng::from_seed(mmcs_seed);
    let val_mmcs = ValHidingMmcs::new(hash, compress, 0, mmcs_rng);
    let challenge_mmcs = ChallengeHidingMmcs::new(val_mmcs.clone());
    let dft = Dft::default();

    // ~128-bit FRI soundness: log_blowup=2 (2 bits/query) * 64 queries + 16 PoW bits = 144 bits.
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 2,
        max_log_arity: 1,
        num_queries: 64,
        commit_proof_of_work_bits: 8,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let pcs = HidingPcs::new(dft, val_mmcs, fri_params, 4, pcs_rng);
    let challenger = Challenger::new(perm);
    ZkStarkConfig::new(pcs, challenger)
}

/// Seals 7 node F_65537 Shamir shares (derived from `aes_key` via `shamir_coeffs`) using
/// pure algebraic Module-LWE(k=4, d=256, q=7681) and generates a ZK-STARK proof pi bound
/// to `(committee_id, transcript_digest)`.
pub fn seal_and_prove(
    committee_id: &[u8; 32],
    transcript_digest: &[u8; 32],
    pks: &[[[u16; D]; K]; NUM_NODES],
    share_elems: &[[u32; SHARE_ELEMS]; NUM_NODES],
    shamir_coeffs: &[[u32; 5]; SHARE_ELEMS],
    rng: &mut impl Rng,
) -> Result<(Vec<Vec<u8>>, Proof<ZkStarkConfig>), String> {
    // Verify input Shamir consistency before proving.
    for k in 0..SHARE_ELEMS {
        if shamir_coeffs[k][0] >= 65536 {
            return Err(format!("a0[{}] >= 65536", k));
        }
        for d in 1..5 {
            if shamir_coeffs[k][d] >= SHAMIR_PRIME {
                return Err(format!("a{}[{}] >= {}", d, k, SHAMIR_PRIME));
            }
        }
        for i in 0..NUM_NODES {
            let x = (i + 1) as u64;
            let expected = ((shamir_coeffs[k][0] as u64)
                + x * (shamir_coeffs[k][1] as u64)
                + x * x * (shamir_coeffs[k][2] as u64)
                + x * x * x * (shamir_coeffs[k][3] as u64)
                + x * x * x * x * (shamir_coeffs[k][4] as u64))
                % (SHAMIR_PRIME as u64);
            if expected != share_elems[i][k] as u64 {
                return Err(format!("inconsistent Shamir share for node {} elem {}", i + 1, k));
            }
        }
    }

    let (_, a_ntt) = expand_public_matrix_a(committee_id);
    let mut witnesses: Vec<NodeEncWitness> = Vec::with_capacity(NUM_NODES);
    let mut ct_u = [[[0u16; D]; K]; NUM_NODES];
    let mut ct_v = [[0u16; D]; NUM_NODES];
    let mut packed_cts = Vec::with_capacity(NUM_NODES);

    for i in 0..NUM_NODES {
        let wit = encrypt_node_share(rng, &a_ntt, &pks[i], &share_elems[i])?;
        ct_u[i] = wit.u;
        ct_v[i] = wit.v;
        packed_cts.push(pack_ciphertext(&wit.u, &wit.v));
        witnesses.push(wit);
    }
    let witnesses_arr: [NodeEncWitness; NUM_NODES] = witnesses
        .try_into()
        .map_err(|_| "unexpected witness count".to_string())?;

    let air = ModuleLweShamirAir {
        committee_id: *committee_id,
        pks: *pks,
        ct_u,
        ct_v,
    };
    let trace = generate_trace(committee_id, pks, &witnesses_arr, share_elems, shamir_coeffs);
    let pvs = build_public_values(committee_id, transcript_digest);

    let mut blinding_seed = [0u8; 32];
    rng.fill_bytes(&mut blinding_seed);
    let config = make_zk_config(blinding_seed);

    let proof = prove(&config, &air, trace, &pvs);
    Ok((packed_cts, proof))
}

pub fn serialize_proof(proof: &Proof<ZkStarkConfig>) -> Result<Vec<u8>, String> {
    postcard::to_allocvec(proof).map_err(|e| format!("serialize proof: {e}"))
}

pub fn deserialize_proof(bytes: &[u8]) -> Result<Proof<ZkStarkConfig>, String> {
    postcard::from_bytes(bytes).map_err(|e| format!("deserialize proof: {e}"))
}

/// Publicly verifies the ZK-STARK proof pi without any private keys.
pub fn verify_sealed_proof(
    committee_id: &[u8; 32],
    transcript_digest: &[u8; 32],
    pks: &[[[u16; D]; K]; NUM_NODES],
    packed_cts: &[Vec<u8>],
    proof: &Proof<ZkStarkConfig>,
) -> Result<(), String> {
    if packed_cts.len() != NUM_NODES {
        return Err(format!("expected {} ciphertexts, got {}", NUM_NODES, packed_cts.len()));
    }
    let mut ct_u = [[[0u16; D]; K]; NUM_NODES];
    let mut ct_v = [[0u16; D]; NUM_NODES];
    for i in 0..NUM_NODES {
        let (u, v) = unpack_ciphertext(&packed_cts[i])?;
        ct_u[i] = u;
        ct_v[i] = v;
    }

    let air = ModuleLweShamirAir {
        committee_id: *committee_id,
        pks: *pks,
        ct_u,
        ct_v,
    };
    let pvs = build_public_values(committee_id, transcript_digest);
    // Verifier does not need secret blinding randomness; config uses fixed seed.
    let config = make_zk_config([0u8; 32]);
    verify(&config, &air, proof, &pvs).map_err(|e| format!("STARK verification failed: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlwe::{decrypt_node_share, derive_node_keypair, MSG_BITS};
    use rand::RngExt;

    fn split_shamir_with_coeffs(
        secret: &[u8; 32],
        rng: &mut impl Rng,
    ) -> ([[u32; SHARE_ELEMS]; NUM_NODES], [[u32; 5]; SHARE_ELEMS]) {
        let mut shares = [[0u32; SHARE_ELEMS]; NUM_NODES];
        let mut coeffs = [[0u32; 5]; SHARE_ELEMS];
        for k in 0..SHARE_ELEMS {
            coeffs[k][0] = u16::from_be_bytes([secret[k * 2], secret[k * 2 + 1]]) as u32;
            for d in 1..5 {
                coeffs[k][d] = rng.random_range(0..SHAMIR_PRIME);
            }
            for i in 0..NUM_NODES {
                let x = (i + 1) as u64;
                let mut val = 0u64;
                for d in (0..5).rev() {
                    val = (val * x + (coeffs[k][d] as u64)) % (SHAMIR_PRIME as u64);
                }
                shares[i][k] = val as u32;
            }
        }
        (shares, coeffs)
    }

    #[test]
    fn test_zk_stark_end_to_end_and_tamper_rejection() {
        let mut rng = StdRng::seed_from_u64(2026);
        let committee_id = [0x11u8; 32];
        let transcript_digest = [0x22u8; 32];
        let aes_key = [0x7bu8; 32];

        let mut sks = Vec::with_capacity(NUM_NODES);
        let mut pks = [[[0u16; D]; K]; NUM_NODES];
        for i in 0..NUM_NODES {
            let mut seed = [0u8; 32];
            seed[0] = (i + 1) as u8;
            let (sk, pk) = derive_node_keypair(&committee_id, &seed);
            sks.push(sk);
            pks[i] = pk;
        }

        let (shares, coeffs) = split_shamir_with_coeffs(&aes_key, &mut rng);
        let t_prove = std::time::Instant::now();
        let (cts, proof) = seal_and_prove(
            &committee_id,
            &transcript_digest,
            &pks,
            &shares,
            &coeffs,
            &mut rng,
        )
        .expect("seal_and_prove should succeed");
        let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

        let proof_bytes = serialize_proof(&proof).expect("serialize proof");
        let proof2 = deserialize_proof(&proof_bytes).expect("deserialize proof");

        // 1. Valid proof verifies cleanly.
        let t_verify = std::time::Instant::now();
        verify_sealed_proof(&committee_id, &transcript_digest, &pks, &cts, &proof2)
            .expect("valid STARK proof must verify");
        let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

        let ct_total: usize = cts.iter().map(|c| c.len()).sum();
        println!(
            "[Plonky3 ZK-STARK] prove={:.2}ms | verify={:.2}ms | proof_bytes={} B (~{:.1} KB) | 7xCT={} B",
            prove_ms,
            verify_ms,
            proof_bytes.len(),
            (proof_bytes.len() as f64) / 1024.0,
            ct_total
        );

        // 2. Decryption of each node recovers the exact share elements.
        for i in 0..NUM_NODES {
            let (u, v) = unpack_ciphertext(&cts[i]).unwrap();
            let got = decrypt_node_share(&sks[i], &u, &v).unwrap();
            assert_eq!(got, shares[i]);
        }

        // 3. Tampering AES transcript_digest (ciphertext swap) MUST fail verification.
        let mut bad_digest = transcript_digest;
        bad_digest[0] ^= 0x01;
        assert!(verify_sealed_proof(&committee_id, &bad_digest, &pks, &cts, &proof).is_err());

        // 4. Tampering any node's ciphertext MUST fail verification.
        let mut bad_cts = cts.clone();
        bad_cts[6][0] ^= 0x01;
        assert!(verify_sealed_proof(&committee_id, &transcript_digest, &pks, &bad_cts, &proof).is_err());

        // 5. Tampering committee_id MUST fail verification.
        let mut bad_cid = committee_id;
        bad_cid[31] ^= 0x80;
        assert!(verify_sealed_proof(&bad_cid, &transcript_digest, &pks, &cts, &proof).is_err());
    }

    #[test]
    fn test_air_constraints_soundness_and_negative_cases() {
        use crate::air::{MAIN_WIDTH, NUM_NODES};
        use p3_air::check_all_constraints;
        use p3_field::PrimeCharacteristicRing;

        let mut rng = StdRng::seed_from_u64(777);
        let committee_id = [0x44u8; 32];
        let transcript_digest = [0x55u8; 32];
        let aes_key = [0x9au8; 32];

        let (_, a_ntt) = expand_public_matrix_a(&committee_id);
        let mut pks = [[[0u16; D]; K]; NUM_NODES];
        for i in 0..NUM_NODES {
            let mut seed = [0u8; 32];
            seed[0] = (i + 10) as u8;
            let (_, pk) = derive_node_keypair(&committee_id, &seed);
            pks[i] = pk;
        }
        let (shares, coeffs) = split_shamir_with_coeffs(&aes_key, &mut rng);

        let mut wits = Vec::with_capacity(NUM_NODES);
        let mut ct_u = [[[0u16; D]; K]; NUM_NODES];
        let mut ct_v = [[0u16; D]; NUM_NODES];
        for i in 0..NUM_NODES {
            let w = encrypt_node_share(&mut rng, &a_ntt, &pks[i], &shares[i]).unwrap();
            ct_u[i] = w.u;
            ct_v[i] = w.v;
            wits.push(w);
        }
        let wits_arr: [NodeEncWitness; NUM_NODES] = wits.try_into().unwrap();
        let air = ModuleLweShamirAir {
            committee_id,
            pks,
            ct_u,
            ct_v,
        };
        let trace = generate_trace(&committee_id, &pks, &wits_arr, &shares, &coeffs);
        let pvs = build_public_values(&committee_id, &transcript_digest);

        // Baseline valid trace must satisfy ALL constraints across all 2048 rows.
        assert!(check_all_constraints(&air, &trace, &pvs, Some(1)).is_ok());

        // Attack 1: Non-ternary secret r[0][0] = 2 on row 0 must fail.
        let mut t1 = trace.clone();
        t1.values[0] = BabyBear::from_u32(2);
        assert!(!check_all_constraints(&air, &t1, &pvs, Some(1)).is_ok());

        // Attack 2: Non-ternary noise e1 = 2 on u_0 reduction row (row 40 + 9 = 49) must fail.
        let mut t2 = trace.clone();
        let col_e_offset = D + (K + 1) * D;
        t2.values[49 * MAIN_WIDTH + col_e_offset] = BabyBear::from_u32(2);
        assert!(!check_all_constraints(&air, &t2, &pvs, Some(1)).is_ok());

        // Attack 3: Out-of-range quotient w' = 4096 (attempting >12-bit wrap) on range row 49 must fail.
        let mut t3 = trace.clone();
        let col_aux_offset = D + (K + 1) * D + D;
        t3.values[49 * MAIN_WIDTH + col_aux_offset] = BabyBear::from_u32(4096);
        assert!(!check_all_constraints(&air, &t3, &pvs, Some(1)).is_ok());

        // Attack 4: Out-of-range share element 65537 (b16=1 AND b0=1) on node 0 v_0 row (row 140 + 9 = 149) must fail.
        let mut t4 = trace.clone();
        let col_bits_offset = col_aux_offset + D;
        t4.values[149 * MAIN_WIDTH + col_bits_offset] = BabyBear::ONE;
        t4.values[149 * MAIN_WIDTH + col_bits_offset + 16] = BabyBear::ONE;
        assert!(!check_all_constraints(&air, &t4, &pvs, Some(1)).is_ok());

        // Attack 5: Split-view 7th share modified on Shamir row 1169 must fail Shamir constraint.
        let mut t5 = trace.clone();
        let col_shares_node6 = col_bits_offset + MSG_BITS + 6 * SHARE_ELEMS;
        t5.values[1169 * MAIN_WIDTH + col_shares_node6] += BabyBear::ONE;
        assert!(!check_all_constraints(&air, &t5, &pvs, Some(1)).is_ok());

        // Attack 6: Non-boolean bit (bit = 2) on Shamir row 1169 must fail.
        let mut t6 = trace.clone();
        t6.values[1169 * MAIN_WIDTH + col_bits_offset] = BabyBear::from_u32(2);
        assert!(!check_all_constraints(&air, &t6, &pvs, Some(1)).is_ok());
    }
}
