use p3_baby_bear::BabyBear;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use rand::Rng;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

pub const D: usize = 256;
pub const LOG_D: usize = 8;
pub const K: usize = 4; // High-rank Module-LWE (N = K * D = 1024)
pub const Q_LWE: i32 = 7681;
pub const DELTA_MSG: i32 = 1920; // floor(7681 / 4) for 2 bits per coefficient
pub const SHARE_ELEMS: usize = 16; // 16 elements of F_65537 = 32 bytes
pub const BITS_PER_ELEM: usize = 17;
pub const MSG_BITS: usize = SHARE_ELEMS * BITS_PER_ELEM; // 272 bits
pub const MSG_COEFFS: usize = MSG_BITS / 2; // 136 coefficients (2 bits each)
pub const SHAMIR_PRIME: u32 = 65537;
pub const PACKED_POLY_BYTES: usize = (D * 13) / 8; // 416 bytes per R_7681 polynomial
pub const PK_BYTES: usize = K * PACKED_POLY_BYTES; // 1664 bytes per node public key
pub const CT_U_BYTES: usize = K * PACKED_POLY_BYTES; // 1664 bytes
pub const CT_V_BYTES: usize = PACKED_POLY_BYTES; // 416 bytes
pub const CT_TOTAL_BYTES: usize = CT_U_BYTES + CT_V_BYTES; // 2080 bytes per node

/// Returns a primitive 512th root of unity psi in BabyBear (psi^256 = -1).
pub fn babybear_psi_512() -> BabyBear {
    BabyBear::two_adic_generator(9)
}

/// Pease cyclic DFT (input: natural order; output: bit-reversed order? Let's verify via unit test!).
/// Actually in DIF Pease (cur[i], cur[i+D/2]) -> (next[2i], next[2i+1]):
/// Wait: let's use DIF Pease where:
///   next[2*i]     = cur[i] + cur[i + D/2]
///   next[2*i + 1] = (cur[i] - cur[i + D/2]) * twiddle[s][i]
/// Let's verify exact twiddle table and ordering!
pub fn pease_dif_twiddles(inv: bool) -> [[BabyBear; D / 2]; LOG_D] {
    let omega_base = babybear_psi_512().square();
    let omega = if inv { omega_base.inverse() } else { omega_base };
    let mut table = [[BabyBear::ZERO; D / 2]; LOG_D];
    for s in 0..LOG_D {
        let block = 1usize << s;
        for i in 0..(D / 2) {
            let exp = (i / block) * block;
            table[s][i] = omega.exp_u64(exp as u64);
        }
    }
    table
}

/// Applies one DIF Pease stage:
///   out[2*i]     = cur[i] + cur[i + D/2]
///   out[2*i + 1] = (cur[i] - cur[i + D/2]) * twiddles[i]
pub fn pease_dif_step(cur: &[BabyBear; D], twiddles: &[BabyBear; D / 2]) -> [BabyBear; D] {
    let mut next = [BabyBear::ZERO; D];
    for i in 0..(D / 2) {
        let a = cur[i];
        let b = cur[i + D / 2];
        next[2 * i] = a + b;
        next[2 * i + 1] = (a - b) * twiddles[i];
    }
    next
}

/// Applies one DIT Pease stage (exact transpose/inverse wiring of DIF):
///   out[i]       = cur[2*i] + twiddles[i] * cur[2*i + 1]
///   out[i + D/2] = cur[2*i] - twiddles[i] * cur[2*i + 1]
pub fn pease_dit_twiddles(inv: bool) -> [[BabyBear; D / 2]; LOG_D] {
    let omega_base = babybear_psi_512().square();
    let omega = if inv { omega_base.inverse() } else { omega_base };
    let mut table = [[BabyBear::ZERO; D / 2]; LOG_D];
    for s in 0..LOG_D {
        let block = 1usize << (LOG_D - 1 - s);
        for i in 0..(D / 2) {
            let exp = (i / block) * block;
            table[s][i] = omega.exp_u64(exp as u64);
        }
    }
    table
}

pub fn pease_dit_step(cur: &[BabyBear; D], twiddles: &[BabyBear; D / 2]) -> [BabyBear; D] {
    let mut next = [BabyBear::ZERO; D];
    for i in 0..(D / 2) {
        let a = cur[2 * i];
        let b = cur[2 * i + 1] * twiddles[i];
        next[i] = a + b;
        next[i + D / 2] = a - b;
    }
    next
}

/// Computes forward negacyclic NTT of `coeffs` over BabyBear[X]/(X^256 + 1) using
/// psi-twist followed by 8 DIF Pease stages. Output is in bit-reversed frequency order.
pub fn negacyclic_ntt(coeffs: &[BabyBear; D]) -> [BabyBear; D] {
    let psi = babybear_psi_512();
    let mut state = [BabyBear::ZERO; D];
    let mut psi_pow = BabyBear::ONE;
    for j in 0..D {
        state[j] = coeffs[j] * psi_pow;
        psi_pow *= psi;
    }
    let tw = pease_dif_twiddles(false);
    for s in 0..LOG_D {
        state = pease_dif_step(&state, &tw[s]);
    }
    state
}

/// Computes inverse negacyclic NTT from bit-reversed frequency order back to natural
/// coefficient order over BabyBear[X]/(X^256 + 1).
pub fn negacyclic_intt(evals_br: &[BabyBear; D]) -> [BabyBear; D] {
    let mut state = *evals_br;
    let tw = pease_dit_twiddles(true);
    for s in 0..LOG_D {
        state = pease_dit_step(&state, &tw[s]);
    }
    let inv_d = BabyBear::from_u32(D as u32).inverse();
    let psi_inv = babybear_psi_512().inverse();
    let mut psi_inv_pow = inv_d;
    for j in 0..D {
        state[j] *= psi_inv_pow;
        psi_inv_pow *= psi_inv;
    }
    state
}

#[inline]
pub fn i32_to_bb(v: i32) -> BabyBear {
    if v >= 0 {
        BabyBear::from_u32(v as u32)
    } else {
        -BabyBear::from_u32((-v) as u32)
    }
}

#[inline]
pub fn bb_to_centered_i32(x: BabyBear) -> i32 {
    let u = x.as_canonical_u32();
    let p = BabyBear::ORDER_U32;
    if u > p / 2 {
        (u as i64 - p as i64) as i32
    } else {
        u as i32
    }
}

/// Expands the public matrix A in R_{7681}^{K x K} deterministically from `committee_id`.
/// Stored both in coefficient form and in BabyBear negacyclic NTT form.
pub fn expand_public_matrix_a(committee_id: &[u8; 32]) -> ([[[u16; D]; K]; K], [[[BabyBear; D]; K]; K]) {
    let mut a_coeff = [[[0u16; D]; K]; K];
    let mut a_ntt = [[[BabyBear::ZERO; D]; K]; K];
    for row in 0..K {
        for col in 0..K {
            let mut hasher = Shake256::default();
            hasher.update(b"pqc-tpke/mlwe-matrix-a-v2");
            hasher.update(committee_id);
            hasher.update(&[row as u8, col as u8]);
            let mut xof = hasher.finalize_xof();

            let mut coeff_idx = 0usize;
            let mut buf = [0u8; 2];
            while coeff_idx < D {
                xof.read(&mut buf);
                let cand = u16::from_le_bytes(buf) & 0x1fff; // 13 bits [0, 8191]
                if (cand as i32) < Q_LWE {
                    a_coeff[row][col][coeff_idx] = cand;
                    coeff_idx += 1;
                }
            }
            let bb_poly: [BabyBear; D] = a_coeff[row][col].map(|c| BabyBear::from_u32(c as u32));
            a_ntt[row][col] = negacyclic_ntt(&bb_poly);
        }
    }
    (a_coeff, a_ntt)
}

/// Samples a deterministic ternary polynomial in {-1, 0, 1}^D using SHAKE256.
fn sample_ternary_poly_from_xof(xof: &mut impl XofReader) -> [i8; D] {
    let mut out = [0i8; D];
    let mut idx = 0usize;
    let mut byte = [0u8; 1];
    while idx < D {
        xof.read(&mut byte);
        // Extract up to 4 2-bit samples per byte, rejecting 3 to remain uniform over {-1, 0, 1}.
        let mut b = byte[0];
        for _ in 0..4 {
            if idx >= D {
                break;
            }
            let v = b & 0x03;
            b >>= 2;
            if v < 3 {
                out[idx] = (v as i8) - 1;
                idx += 1;
            }
        }
    }
    out
}

pub fn sample_random_ternary_poly(rng: &mut impl Rng) -> [i8; D] {
    let mut out = [0i8; D];
    let mut idx = 0usize;
    let mut buf = [0u8; 64];
    while idx < D {
        rng.fill_bytes(&mut buf);
        for &byte in &buf {
            let mut b = byte;
            for _ in 0..4 {
                if idx >= D {
                    break;
                }
                let v = b & 0x03;
                b >>= 2;
                if v < 3 {
                    out[idx] = (v as i8) - 1;
                    idx += 1;
                }
            }
        }
    }
    out
}

/// Derives a node's Module-LWE secret vector `s` in {-1, 0, 1}^{K x D} and public key `b = A*s + e mod 7681`
/// deterministically from `kem_seed` (32 bytes) and `committee_id` (32 bytes).
pub fn derive_node_keypair(
    committee_id: &[u8; 32],
    kem_seed: &[u8; 32],
) -> ([[i8; D]; K], [[u16; D]; K]) {
    let (_, a_ntt) = expand_public_matrix_a(committee_id);

    let mut hasher = Shake256::default();
    hasher.update(b"pqc-tpke/mlwe-sk-v2");
    hasher.update(committee_id);
    hasher.update(kem_seed);
    let mut xof = hasher.finalize_xof();

    let mut s = [[0i8; D]; K];
    let mut e = [[0i8; D]; K];
    for j in 0..K {
        s[j] = sample_ternary_poly_from_xof(&mut xof);
    }
    for j in 0..K {
        e[j] = sample_ternary_poly_from_xof(&mut xof);
    }

    let mut s_ntt = [[BabyBear::ZERO; D]; K];
    for j in 0..K {
        let bb = s[j].map(|c| i32_to_bb(c as i32));
        s_ntt[j] = negacyclic_ntt(&bb);
    }

    let mut b_pk = [[0u16; D]; K];
    for row in 0..K {
        let mut acc_ntt = [BabyBear::ZERO; D];
        for col in 0..K {
            for ell in 0..D {
                acc_ntt[ell] += a_ntt[row][col][ell] * s_ntt[col][ell];
            }
        }
        let conv = negacyclic_intt(&acc_ntt);
        for c in 0..D {
            let exact = bb_to_centered_i32(conv[c]) + (e[row][c] as i32);
            b_pk[row][c] = exact.rem_euclid(Q_LWE) as u16;
        }
    }
    (s, b_pk)
}

/// Packs a polynomial mod 7681 (13 bits per coefficient) into 416 bytes.
pub fn pack_poly_7681(coeffs: &[u16; D]) -> [u8; PACKED_POLY_BYTES] {
    let mut out = [0u8; PACKED_POLY_BYTES];
    let mut bit_pos = 0usize;
    for &c in coeffs {
        debug_assert!((c as i32) < Q_LWE);
        for b in 0..13 {
            if (c >> b) & 1 != 0 {
                out[bit_pos >> 3] |= 1u8 << (bit_pos & 7);
            }
            bit_pos += 1;
        }
    }
    out
}

/// Unpacks 416 bytes into 256 coefficients in [0, 7680], rejecting out-of-range values.
pub fn unpack_poly_7681(bytes: &[u8]) -> Result<[u16; D], String> {
    if bytes.len() != PACKED_POLY_BYTES {
        return Err(format!(
            "invalid packed polynomial length: got {}, want {}",
            bytes.len(),
            PACKED_POLY_BYTES
        ));
    }
    let mut coeffs = [0u16; D];
    let mut bit_pos = 0usize;
    for c in &mut coeffs {
        let mut val = 0u16;
        for b in 0..13 {
            let bit = (bytes[bit_pos >> 3] >> (bit_pos & 7)) & 1;
            val |= (bit as u16) << b;
            bit_pos += 1;
        }
        if (val as i32) >= Q_LWE {
            return Err(format!("unpacked polynomial coefficient {} >= {}", val, Q_LWE));
        }
        *c = val;
    }
    Ok(coeffs)
}

pub fn pack_pk(pk: &[[u16; D]; K]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PK_BYTES);
    for j in 0..K {
        out.extend_from_slice(&pack_poly_7681(&pk[j]));
    }
    out
}

pub fn unpack_pk(bytes: &[u8]) -> Result<[[u16; D]; K], String> {
    if bytes.len() != PK_BYTES {
        return Err(format!("invalid PK length: got {}, want {}", bytes.len(), PK_BYTES));
    }
    let mut pk = [[0u16; D]; K];
    for j in 0..K {
        pk[j] = unpack_poly_7681(&bytes[j * PACKED_POLY_BYTES..(j + 1) * PACKED_POLY_BYTES])?;
    }
    Ok(pk)
}

/// Encodes 16 F_65537 elements into 272 bits (17 bits per element).
pub fn encode_share_bits(elems: &[u32]) -> Result<[u8; MSG_BITS], String> {
    if elems.len() != SHARE_ELEMS {
        return Err(format!(
            "expected {} F_65537 elements, got {}",
            SHARE_ELEMS,
            elems.len()
        ));
    }
    let mut bits = [0u8; MSG_BITS];
    for (idx, &v) in elems.iter().enumerate() {
        if v >= SHAMIR_PRIME {
            return Err(format!("element {} ({}) >= {}", idx, v, SHAMIR_PRIME));
        }
        for b in 0..BITS_PER_ELEM {
            bits[idx * BITS_PER_ELEM + b] = ((v >> b) & 1) as u8;
        }
    }
    Ok(bits)
}

/// Decodes 272 bits back into 16 F_65537 elements, rejecting values >= 65537.
pub fn decode_share_bits(bits: &[u8; MSG_BITS]) -> Result<Vec<u32>, String> {
    let mut elems = Vec::with_capacity(SHARE_ELEMS);
    for idx in 0..SHARE_ELEMS {
        let mut v = 0u32;
        for b in 0..BITS_PER_ELEM {
            v |= ((bits[idx * BITS_PER_ELEM + b] & 1) as u32) << b;
        }
        if v >= SHAMIR_PRIME {
            return Err(format!("decoded F_65537 element {} out of range: {}", idx, v));
        }
        elems.push(v);
    }
    Ok(elems)
}

/// Witness for encrypting one node's share under Module-LWE(k=4, d=256, q=7681).
#[derive(Debug)]
pub struct NodeEncWitness {
    pub r: [[i8; D]; K],
    pub e1: [[i8; D]; K],
    pub e2: [i8; D],
    pub msg_bits: [u8; MSG_BITS],
    pub u: [[u16; D]; K],
    pub v: [u16; D],
}

/// Encrypts one node's 16 F_65537 share elements using pure algebraic Module-LWE.
/// Computes u = A^T * r + e1 mod 7681 and v = b^T * r + e2 + 1920 * msg mod 7681.
pub fn encrypt_node_share(
    rng: &mut impl Rng,
    a_ntt: &[[[BabyBear; D]; K]; K],
    b_pk: &[[u16; D]; K],
    share_elems: &[u32],
) -> Result<NodeEncWitness, String> {
    let msg_bits = encode_share_bits(share_elems)?;
    let mut r = [[0i8; D]; K];
    let mut e1 = [[0i8; D]; K];
    for j in 0..K {
        r[j] = sample_random_ternary_poly(rng);
        e1[j] = sample_random_ternary_poly(rng);
    }
    let e2 = sample_random_ternary_poly(rng);

    let mut r_ntt = [[BabyBear::ZERO; D]; K];
    for j in 0..K {
        let bb = r[j].map(|c| i32_to_bb(c as i32));
        r_ntt[j] = negacyclic_ntt(&bb);
    }

    // u = A^T * r + e1 mod 7681 (note transpose: sum_j A[j][m] * r[j])
    let mut u = [[0u16; D]; K];
    for m in 0..K {
        let mut acc_ntt = [BabyBear::ZERO; D];
        for j in 0..K {
            for ell in 0..D {
                acc_ntt[ell] += a_ntt[j][m][ell] * r_ntt[j][ell];
            }
        }
        let conv = negacyclic_intt(&acc_ntt);
        for c in 0..D {
            let exact = bb_to_centered_i32(conv[c]) + (e1[m][c] as i32);
            u[m][c] = exact.rem_euclid(Q_LWE) as u16;
        }
    }

    // v = b^T * r + e2 + 1920 * msg mod 7681
    let mut b_ntt = [[BabyBear::ZERO; D]; K];
    for j in 0..K {
        let bb = b_pk[j].map(|c| BabyBear::from_u32(c as u32));
        b_ntt[j] = negacyclic_ntt(&bb);
    }
    let mut acc_v = [BabyBear::ZERO; D];
    for j in 0..K {
        for ell in 0..D {
            acc_v[ell] += b_ntt[j][ell] * r_ntt[j][ell];
        }
    }
    let conv_v = negacyclic_intt(&acc_v);
    let mut v = [0u16; D];
    for c in 0..D {
        let msg_val = if c < MSG_COEFFS {
            (msg_bits[2 * c] as i32) + 2 * (msg_bits[2 * c + 1] as i32)
        } else {
            0
        };
        let exact = bb_to_centered_i32(conv_v[c]) + (e2[c] as i32) + DELTA_MSG * msg_val;
        v[c] = exact.rem_euclid(Q_LWE) as u16;
    }

    Ok(NodeEncWitness {
        r,
        e1,
        e2,
        msg_bits,
        u,
        v,
    })
}

pub fn pack_ciphertext(u: &[[u16; D]; K], v: &[u16; D]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CT_TOTAL_BYTES);
    for m in 0..K {
        out.extend_from_slice(&pack_poly_7681(&u[m]));
    }
    out.extend_from_slice(&pack_poly_7681(v));
    out
}

pub fn unpack_ciphertext(bytes: &[u8]) -> Result<([[u16; D]; K], [u16; D]), String> {
    if bytes.len() != CT_TOTAL_BYTES {
        return Err(format!(
            "invalid ciphertext length: got {}, want {}",
            bytes.len(),
            CT_TOTAL_BYTES
        ));
    }
    let mut u = [[0u16; D]; K];
    for m in 0..K {
        u[m] = unpack_poly_7681(&bytes[m * PACKED_POLY_BYTES..(m + 1) * PACKED_POLY_BYTES])?;
    }
    let v = unpack_poly_7681(&bytes[CT_U_BYTES..])?;
    Ok((u, v))
}

/// Decrypts a node's ciphertext (u, v) using secret `s` to recover the 16 F_65537 share elements.
pub fn decrypt_node_share(
    s: &[[i8; D]; K],
    u: &[[u16; D]; K],
    v: &[u16; D],
) -> Result<Vec<u32>, String> {
    let mut s_ntt = [[BabyBear::ZERO; D]; K];
    let mut u_ntt = [[BabyBear::ZERO; D]; K];
    for j in 0..K {
        s_ntt[j] = negacyclic_ntt(&s[j].map(|c| i32_to_bb(c as i32)));
        u_ntt[j] = negacyclic_ntt(&u[j].map(|c| BabyBear::from_u32(c as u32)));
    }
    let mut acc = [BabyBear::ZERO; D];
    for j in 0..K {
        for ell in 0..D {
            acc[ell] += s_ntt[j][ell] * u_ntt[j][ell];
        }
    }
    let s_dot_u = negacyclic_intt(&acc);

    let mut bits = [0u8; MSG_BITS];
    for c in 0..MSG_COEFFS {
        let su_mod = bb_to_centered_i32(s_dot_u[c]).rem_euclid(Q_LWE);
        let diff = ((v[c] as i32) - su_mod).rem_euclid(Q_LWE);
        // Round diff / 1920 to nearest integer in {0, 1, 2, 3}.
        let decoded = ((diff + DELTA_MSG / 2) / DELTA_MSG) & 0x03;
        bits[2 * c] = (decoded & 1) as u8;
        bits[2 * c + 1] = ((decoded >> 1) & 1) as u8;
    }
    decode_share_bits(&bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn schoolbook_negacyclic(a: &[BabyBear; D], b: &[BabyBear; D]) -> [BabyBear; D] {
        let mut out = [BabyBear::ZERO; D];
        for i in 0..D {
            for j in 0..D {
                let prod = a[i] * b[j];
                if i + j < D {
                    out[i + j] += prod;
                } else {
                    out[i + j - D] -= prod;
                }
            }
        }
        out
    }

    #[test]
    fn test_pease_negacyclic_ntt_matches_schoolbook() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut a = [BabyBear::ZERO; D];
        let mut b = [BabyBear::ZERO; D];
        for i in 0..D {
            a[i] = BabyBear::from_u32(rng.next_u32() % (Q_LWE as u32));
            b[i] = i32_to_bb(((rng.next_u32() % 3) as i32) - 1);
        }
        let expected = schoolbook_negacyclic(&a, &b);

        let a_hat = negacyclic_ntt(&a);
        let b_hat = negacyclic_ntt(&b);
        let mut c_hat = [BabyBear::ZERO; D];
        for i in 0..D {
            c_hat[i] = a_hat[i] * b_hat[i];
        }
        let got = negacyclic_intt(&c_hat);
        assert_eq!(got, expected);
    }

    #[test]
    fn test_mlwe_keygen_encrypt_decrypt_roundtrip() {
        let mut rng = StdRng::seed_from_u64(99);
        let cid = [0x5au8; 32];
        let seed = [0x33u8; 32];
        let (_, a_ntt) = expand_public_matrix_a(&cid);
        let (sk, pk) = derive_node_keypair(&cid, &seed);

        let pk_bytes = pack_pk(&pk);
        assert_eq!(pk_bytes.len(), PK_BYTES);
        let pk2 = unpack_pk(&pk_bytes).unwrap();
        assert_eq!(pk, pk2);

        let share_elems: Vec<u32> = (0..SHARE_ELEMS)
            .map(|i| ((i as u32) * 4099) % SHAMIR_PRIME)
            .collect();
        // Also test boundary 65536 explicitly.
        let mut elems_with_max = share_elems;
        elems_with_max[0] = 65536;

        let wit = encrypt_node_share(&mut rng, &a_ntt, &pk, &elems_with_max).unwrap();
        let ct_bytes = pack_ciphertext(&wit.u, &wit.v);
        assert_eq!(ct_bytes.len(), CT_TOTAL_BYTES);
        let (u2, v2) = unpack_ciphertext(&ct_bytes).unwrap();
        let recovered = decrypt_node_share(&sk, &u2, &v2).unwrap();
        assert_eq!(recovered, elems_with_max);
    }
}
