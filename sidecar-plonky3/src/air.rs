use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use crate::mlwe::{
    babybear_psi_512, bb_to_centered_i32, expand_public_matrix_a, i32_to_bb,
    negacyclic_ntt, pease_dif_step, pease_dif_twiddles, pease_dit_step, pease_dit_twiddles,
    NodeEncWitness, DELTA_MSG, D, K, LOG_D, MSG_BITS, MSG_COEFFS, Q_LWE, SHAMIR_PRIME,
    SHARE_ELEMS,
};

pub const NUM_NODES: usize = 7;
pub const TRACE_HEIGHT: usize = 2048; // 2^11 rows

// Row schedule per node (167 rows):
// - 4 x forward NTT of r_{i,j} (10 rows each = 40 rows):
//     row 0: cur = r (ternary), next_cur = twist(cur)
//     rows 1..8: 8 Pease DIF stages -> row 9 holds r_hat
//     row 9: accumulate A_hat * r_hat and b_hat * r_hat into next_acc
// - 4 x inverse NTT + reduction + 16 range rows for u_{i,m} (25 rows each = 100 rows):
//     row 0: cur = acc[m]; rows 0..7: 8 Pease DIT stages
//     row 8: twist_inv -> row 9 holds exact integer conv
//     row 9: reduce_u + aux = (conv + e1 - u)/7681 + 1025 + range check aux[0..15]
//     rows 9..24 (16 rows): 12-bit range check with shift left by 16
// - 1 x inverse NTT + reduction + message decoding + 16 range rows for v_i (27 rows):
//     rows 0..7: load acc[4] -> 8 Pease DIT stages; row 8: twist_inv
//     row 9: reduce_v + msg bits + check s_k <= 65536 + write shares[i][0..15] + hold aux
//     rows 10..25 (16 rows): 12-bit range check with shift left by 16
//     row 26: reset_acc_next = 1 (clears acc for next node)
const NTT_BLOCK_ROWS: usize = 10;
const U_BLOCK_ROWS: usize = 25;
const V_BLOCK_ROWS: usize = 27;
const NODE_ROWS: usize = K * NTT_BLOCK_ROWS + K * U_BLOCK_ROWS + V_BLOCK_ROWS; // 40 + 100 + 27 = 167
const SHAMIR_START_ROW: usize = NUM_NODES * NODE_ROWS; // 7 * 167 = 1169
const SHAMIR_ROWS: usize = SHARE_ELEMS; // 16 rows (1169..1184)

// Main trace column layout:
const COL_CUR: usize = 0; // 256
const COL_ACC: usize = COL_CUR + D; // 5 * 256 = 1280
const COL_E: usize = COL_ACC + (K + 1) * D; // 256
const COL_AUX: usize = COL_E + D; // 256
const COL_BITS: usize = COL_AUX + D; // 272
const COL_SHARES: usize = COL_BITS + MSG_BITS; // 7 * 16 = 112
pub const MAIN_WIDTH: usize = COL_SHARES + NUM_NODES * SHARE_ELEMS; // 2432

// Periodic column layout (period = TRACE_HEIGHT = 2048):
const PER_TW: usize = 0; // 256 (psi powers on twist, w[0..127] on butterflies)
const PER_PUB: usize = PER_TW + D; // 1280 (A_hat[0..3] + b_hat on accum; uv_pub on reduce)
const PER_SEL_TERNARY_CUR: usize = PER_PUB + (K + 1) * D;
const PER_SEL_TWIST: usize = PER_SEL_TERNARY_CUR + 1;
const PER_SEL_NTT: usize = PER_SEL_TWIST + 1;
const PER_SEL_ACCUM: usize = PER_SEL_NTT + 1;
const PER_SEL_RESET_ACC_NEXT: usize = PER_SEL_ACCUM + 1;
const PER_SEL_LOAD_ACC: usize = PER_SEL_RESET_ACC_NEXT + 1; // 5 selectors (u0..u3, v)
const PER_SEL_INTT: usize = PER_SEL_LOAD_ACC + (K + 1);
const PER_SEL_REDUCE_U: usize = PER_SEL_INTT + 1;
const PER_SEL_REDUCE_V: usize = PER_SEL_REDUCE_U + 1;
const PER_SEL_WRITE_SHARE: usize = PER_SEL_REDUCE_V + 1; // 7 selectors
const PER_SEL_HOLD_AUX: usize = PER_SEL_WRITE_SHARE + NUM_NODES;
const PER_SEL_RANGE: usize = PER_SEL_HOLD_AUX + 1;
const PER_SEL_SHIFT_AUX: usize = PER_SEL_RANGE + 1;
const PER_SEL_SHAMIR: usize = PER_SEL_SHIFT_AUX + 1;
const PER_SEL_SHAMIR_SHIFT: usize = PER_SEL_SHAMIR + 1;
const PER_SEL_CARRY_SHARES: usize = PER_SEL_SHAMIR_SHIFT + 1;
const PER_SEL_BITS_BOOL: usize = PER_SEL_CARRY_SHARES + 1;
pub const NUM_PERIODIC_COLS: usize = PER_SEL_BITS_BOOL + 1;

pub const NUM_PUBLIC_VALUES: usize = 32; // 16 limbs committee_id + 16 limbs transcript_digest

/// Packs a 32-byte digest into 16 BabyBear elements (2 bytes big-endian per element).
pub fn bytes32_to_bb16(bytes: &[u8; 32]) -> [BabyBear; 16] {
    let mut out = [BabyBear::ZERO; 16];
    for i in 0..16 {
        let v = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]) as u32;
        out[i] = BabyBear::from_u32(v);
    }
    out
}

pub fn build_public_values(committee_id: &[u8; 32], transcript_digest: &[u8; 32]) -> Vec<BabyBear> {
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&bytes32_to_bb16(committee_id));
    pv.extend_from_slice(&bytes32_to_bb16(transcript_digest));
    pv
}

/// Public instance defining the periodic columns for verifying 7-node Module-LWE + F_65537 Shamir.
#[derive(Clone)]
pub struct ModuleLweShamirAir {
    pub committee_id: [u8; 32],
    pub pks: [[[u16; D]; K]; NUM_NODES],
    pub ct_u: [[[u16; D]; K]; NUM_NODES],
    pub ct_v: [[u16; D]; NUM_NODES],
}

impl ModuleLweShamirAir {
    fn build_periodic_columns(&self) -> Vec<Vec<BabyBear>> {
        let mut cols = vec![vec![BabyBear::ZERO; TRACE_HEIGHT]; NUM_PERIODIC_COLS];

        let (_, a_ntt) = expand_public_matrix_a(&self.committee_id);
        let mut b_ntt = [[[BabyBear::ZERO; D]; K]; NUM_NODES];
        for i in 0..NUM_NODES {
            for j in 0..K {
                b_ntt[i][j] = negacyclic_ntt(&self.pks[i][j].map(|c| BabyBear::from_u32(c as u32)));
            }
        }

        let psi = babybear_psi_512();
        let psi_inv = psi.inverse();
        let inv_d = BabyBear::from_u32(D as u32).inverse();
        let mut psi_pows = [BabyBear::ZERO; D];
        let mut psi_inv_pows = [BabyBear::ZERO; D];
        let (mut pf, mut pi) = (BabyBear::ONE, inv_d);
        for c in 0..D {
            psi_pows[c] = pf;
            psi_inv_pows[c] = pi;
            pf *= psi;
            pi *= psi_inv;
        }
        let dif_tw = pease_dif_twiddles(false);
        let dit_tw = pease_dit_twiddles(true);

        for i in 0..NUM_NODES {
            let nbase = i * NODE_ROWS;

            // 1. 4 forward NTT blocks for r_{i, j}
            for j in 0..K {
                let b = nbase + j * NTT_BLOCK_ROWS;
                cols[PER_SEL_TERNARY_CUR][b] = BabyBear::ONE;
                cols[PER_SEL_TWIST][b] = BabyBear::ONE;
                for c in 0..D {
                    cols[PER_TW + c][b] = psi_pows[c];
                }
                for s in 0..LOG_D {
                    cols[PER_SEL_NTT][b + 1 + s] = BabyBear::ONE;
                    for c in 0..(D / 2) {
                        cols[PER_TW + c][b + 1 + s] = dif_tw[s][c];
                    }
                }
                let acc_row = b + 9;
                cols[PER_SEL_ACCUM][acc_row] = BabyBear::ONE;
                for m in 0..K {
                    for c in 0..D {
                        cols[PER_PUB + m * D + c][acc_row] = a_ntt[j][m][c];
                    }
                }
                for c in 0..D {
                    cols[PER_PUB + K * D + c][acc_row] = b_ntt[i][j][c];
                }
            }

            // 2. 4 inverse NTT + reduction + range blocks for u_{i, m}
            let u_base = nbase + K * NTT_BLOCK_ROWS;
            for m in 0..K {
                let b = u_base + m * U_BLOCK_ROWS;
                cols[PER_SEL_LOAD_ACC + m][b] = BabyBear::ONE;
                for s in 0..LOG_D {
                    cols[PER_SEL_INTT][b + s] = BabyBear::ONE;
                    for c in 0..(D / 2) {
                        cols[PER_TW + c][b + s] = dit_tw[s][c];
                    }
                }
                cols[PER_SEL_TWIST][b + 8] = BabyBear::ONE;
                for c in 0..D {
                    cols[PER_TW + c][b + 8] = psi_inv_pows[c];
                }
                let red_row = b + 9;
                cols[PER_SEL_REDUCE_U][red_row] = BabyBear::ONE;
                for c in 0..D {
                    cols[PER_PUB + c][red_row] = BabyBear::from_u32(self.ct_u[i][m][c] as u32);
                }
                for r in 0..16 {
                    let rrow = red_row + r;
                    cols[PER_SEL_RANGE][rrow] = BabyBear::ONE;
                    cols[PER_SEL_BITS_BOOL][rrow] = BabyBear::ONE;
                    if r < 15 {
                        cols[PER_SEL_SHIFT_AUX][rrow] = BabyBear::ONE;
                    }
                }
            }

            // 3. 1 inverse NTT + reduction + msg decoding + range block for v_i
            let v_base = u_base + K * U_BLOCK_ROWS;
            cols[PER_SEL_LOAD_ACC + K][v_base] = BabyBear::ONE;
            for s in 0..LOG_D {
                cols[PER_SEL_INTT][v_base + s] = BabyBear::ONE;
                for c in 0..(D / 2) {
                    cols[PER_TW + c][v_base + s] = dit_tw[s][c];
                }
            }
            cols[PER_SEL_TWIST][v_base + 8] = BabyBear::ONE;
            for c in 0..D {
                cols[PER_TW + c][v_base + 8] = psi_inv_pows[c];
            }
            let red_v = v_base + 9;
            cols[PER_SEL_REDUCE_V][red_v] = BabyBear::ONE;
            cols[PER_SEL_WRITE_SHARE + i][red_v] = BabyBear::ONE;
            cols[PER_SEL_HOLD_AUX][red_v] = BabyBear::ONE;
            cols[PER_SEL_BITS_BOOL][red_v] = BabyBear::ONE;
            for c in 0..D {
                cols[PER_PUB + c][red_v] = BabyBear::from_u32(self.ct_v[i][c] as u32);
            }
            for r in 0..16 {
                let rrow = v_base + 10 + r;
                cols[PER_SEL_RANGE][rrow] = BabyBear::ONE;
                cols[PER_SEL_BITS_BOOL][rrow] = BabyBear::ONE;
                if r < 15 {
                    cols[PER_SEL_SHIFT_AUX][rrow] = BabyBear::ONE;
                }
            }
            cols[PER_SEL_RESET_ACC_NEXT][v_base + V_BLOCK_ROWS - 1] = BabyBear::ONE;
        }

        // Carry shares unchanged from row 0 down to SHAMIR_START_ROW.
        for r in 0..SHAMIR_START_ROW {
            cols[PER_SEL_CARRY_SHARES][r] = BabyBear::ONE;
        }

        // 16 Shamir consistency rows.
        for k in 0..SHAMIR_ROWS {
            let r = SHAMIR_START_ROW + k;
            cols[PER_SEL_SHAMIR][r] = BabyBear::ONE;
            cols[PER_SEL_BITS_BOOL][r] = BabyBear::ONE;
            if k < SHAMIR_ROWS - 1 {
                cols[PER_SEL_SHAMIR_SHIFT][r] = BabyBear::ONE;
            }
        }

        cols
    }
}

impl BaseAir<BabyBear> for ModuleLweShamirAir {
    fn width(&self) -> usize {
        MAIN_WIDTH
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC_COLS
    }

    fn periodic_columns(&self) -> Vec<Vec<BabyBear>> {
        self.build_periodic_columns()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for ModuleLweShamirAir {
    fn eval(&self, builder: &mut AB) {
        let (cur, next, per) = {
            let main = builder.main();
            (
                main.current_slice().to_vec(),
                main.next_slice().to_vec(),
                builder.periodic_values().to_vec(),
            )
        };

        // Bind public values explicitly into a harmless constraint? No, p3-uni-stark already observes
        // all public_values into the Fiat-Shamir Challenger; referencing len validates shape.
        debug_assert_eq!(builder.public_values().len(), NUM_PUBLIC_VALUES);

        let sel_ternary_cur: AB::Expr = per[PER_SEL_TERNARY_CUR].into();
        let sel_twist: AB::Expr = per[PER_SEL_TWIST].into();
        let sel_ntt: AB::Expr = per[PER_SEL_NTT].into();
        let sel_accum: AB::Expr = per[PER_SEL_ACCUM].into();
        let sel_reset_acc: AB::Expr = per[PER_SEL_RESET_ACC_NEXT].into();
        let sel_intt: AB::Expr = per[PER_SEL_INTT].into();
        let sel_reduce_u: AB::Expr = per[PER_SEL_REDUCE_U].into();
        let sel_reduce_v: AB::Expr = per[PER_SEL_REDUCE_V].into();
        let sel_hold_aux: AB::Expr = per[PER_SEL_HOLD_AUX].into();
        let sel_range: AB::Expr = per[PER_SEL_RANGE].into();
        let sel_shift_aux: AB::Expr = per[PER_SEL_SHIFT_AUX].into();
        let sel_shamir: AB::Expr = per[PER_SEL_SHAMIR].into();
        let sel_shamir_shift: AB::Expr = per[PER_SEL_SHAMIR_SHIFT].into();
        let sel_carry_shares: AB::Expr = per[PER_SEL_CARRY_SHARES].into();
        let sel_bits_bool: AB::Expr = per[PER_SEL_BITS_BOOL].into();
        let is_trans = builder.is_transition();

        // 1. First row initializes accumulators to zero.
        let mut first = builder.when_first_row();
        for idx in 0..((K + 1) * D) {
            first.assert_zero(cur[COL_ACC + idx]);
        }

        // 2. Boolean bit check on active bit rows (degree 3).
        for b in 0..MSG_BITS {
            let bit: AB::Expr = cur[COL_BITS + b].into();
            builder.assert_zero(sel_bits_bool.clone() * bit.clone() * (bit - AB::Expr::ONE));
        }

        // 3. Secret ternary check on cur (r_{i,j}) and cur_e (e1 / e2) (degree 4).
        let sel_reduce_any = sel_reduce_u.clone() + sel_reduce_v.clone();
        for c in 0..D {
            let x: AB::Expr = cur[COL_CUR + c].into();
            builder.assert_zero(
                sel_ternary_cur.clone() * x.clone() * (x.clone() - AB::Expr::ONE) * (x + AB::Expr::ONE),
            );

            let e: AB::Expr = cur[COL_E + c].into();
            builder.assert_zero(
                sel_reduce_any.clone() * e.clone() * (e.clone() - AB::Expr::ONE) * (e + AB::Expr::ONE),
            );
        }

        // 4. Twist (forward psi^c or inverse D^{-1} * psi^{-c}) (degree 2).
        for c in 0..D {
            let lhs: AB::Expr = next[COL_CUR + c].into();
            let rhs: AB::Expr = cur[COL_CUR + c].into() * per[PER_TW + c].into();
            builder.assert_zero(is_trans.clone() * sel_twist.clone() * (lhs - rhs));
        }

        // 5. Pease DIF NTT & DIT INTT butterfly transitions (degree 3).
        for m in 0..(D / 2) {
            let tw: AB::Expr = per[PER_TW + m].into();

            // DIF NTT: next[2m] = cur[m] + cur[m+128], next[2m+1] = (cur[m] - cur[m+128]) * tw
            let a_dif: AB::Expr = cur[COL_CUR + m].into();
            let b_dif: AB::Expr = cur[COL_CUR + m + D / 2].into();
            let n_even: AB::Expr = next[COL_CUR + 2 * m].into();
            let n_odd: AB::Expr = next[COL_CUR + 2 * m + 1].into();
            builder.assert_zero(is_trans.clone() * sel_ntt.clone() * (n_even - (a_dif.clone() + b_dif.clone())));
            builder.assert_zero(is_trans.clone() * sel_ntt.clone() * (n_odd - (a_dif - b_dif) * tw.clone()));

            // DIT INTT: next[m] = cur[2m] + tw*cur[2m+1], next[m+128] = cur[2m] - tw*cur[2m+1]
            let a_dit: AB::Expr = cur[COL_CUR + 2 * m].into();
            let b_dit: AB::Expr = AB::Expr::from(cur[COL_CUR + 2 * m + 1]) * tw;
            let n_top: AB::Expr = next[COL_CUR + m].into();
            let n_bot: AB::Expr = next[COL_CUR + m + D / 2].into();
            builder.assert_zero(is_trans.clone() * sel_intt.clone() * (n_top - (a_dit.clone() + b_dit.clone())));
            builder.assert_zero(is_trans.clone() * sel_intt.clone() * (n_bot - (a_dit - b_dit)));
        }

        // 6. Accumulator transition: next_acc = (1 - reset) * cur_acc + accum * pub * cur (degree 3).
        for idx in 0..((K + 1) * D) {
            let c = idx % D;
            let cur_acc: AB::Expr = cur[COL_ACC + idx].into();
            let nxt_acc: AB::Expr = next[COL_ACC + idx].into();
            let keep = (AB::Expr::ONE - sel_reset_acc.clone()) * cur_acc;
            let add = sel_accum.clone() * per[PER_PUB + idx].into() * cur[COL_CUR + c].into();
            builder.assert_zero(is_trans.clone() * (nxt_acc - keep - add));
        }

        // 7. Load accumulator into cur at start of u_{i,m} and v_i INTT blocks (degree 2).
        for m in 0..(K + 1) {
            let sel_load: AB::Expr = per[PER_SEL_LOAD_ACC + m].into();
            for c in 0..D {
                let diff: AB::Expr = cur[COL_CUR + c] - cur[COL_ACC + m * D + c];
                builder.assert_zero(sel_load.clone() * diff);
            }
        }

        // 8. Modulo-7681 ciphertext equations for u and v (degree 2).
        let q_lwe = AB::Expr::from_u32(Q_LWE as u32);
        let q_shift = AB::Expr::from_u32(1025);
        let delta_msg = AB::Expr::from_u32(DELTA_MSG as u32);
        let two = AB::Expr::from_u32(2);

        for c in 0..D {
            let base_diff: AB::Expr = cur[COL_CUR + c] + cur[COL_E + c] - per[PER_PUB + c].into();
            let q_rhs = q_lwe.clone() * (cur[COL_AUX + c].into() - q_shift.clone());

            builder.assert_zero(sel_reduce_u.clone() * (base_diff.clone() - q_rhs.clone()));

            let msg_term = if c < MSG_COEFFS {
                let b0: AB::Expr = cur[COL_BITS + 2 * c].into();
                let b1: AB::Expr = cur[COL_BITS + 2 * c + 1].into();
                delta_msg.clone() * (b0 + two.clone() * b1)
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(sel_reduce_v.clone() * (base_diff + msg_term - q_rhs));
        }

        // 9. Aux hold & shift + 12-bit range check over 16 coefficients/row (degree 2).
        for c in 0..D {
            let hold_diff: AB::Expr = next[COL_AUX + c] - cur[COL_AUX + c];
            builder.assert_zero(is_trans.clone() * sel_hold_aux.clone() * hold_diff);
        }
        for c in 0..(D - 16) {
            let shift_diff: AB::Expr = next[COL_AUX + c] - cur[COL_AUX + c + 16];
            builder.assert_zero(is_trans.clone() * sel_shift_aux.clone() * shift_diff);
        }
        for g in 0..16 {
            let mut sum = AB::Expr::ZERO;
            for bit in 0..12 {
                sum += AB::Expr::from_u32(1u32 << bit) * cur[COL_BITS + g * 12 + bit].into();
            }
            builder.assert_zero(sel_range.clone() * (cur[COL_AUX + g].into() - sum));
        }

        // 10. Decode 16 F_65537 share elements on v_i row, enforce <= 65536, and pin to shares[i] (degree 3).
        for k in 0..SHARE_ELEMS {
            let mut s_k = AB::Expr::ZERO;
            let mut low_sum = AB::Expr::ZERO;
            for b in 0..16 {
                let bit: AB::Expr = cur[COL_BITS + k * 17 + b].into();
                s_k += AB::Expr::from_u32(1u32 << b) * bit.clone();
                low_sum += bit;
            }
            let b16: AB::Expr = cur[COL_BITS + k * 17 + 16].into();
            s_k += AB::Expr::from_u32(1u32 << 16) * b16.clone();

            // If bit 16 == 1 (65536), bits 0..15 must all be 0 => s_k <= 65536.
            builder.assert_zero(sel_reduce_v.clone() * b16 * low_sum);

            for i in 0..NUM_NODES {
                let sel_w: AB::Expr = per[PER_SEL_WRITE_SHARE + i].into();
                builder.assert_zero(sel_w * (cur[COL_SHARES + i * SHARE_ELEMS + k].into() - s_k.clone()));
            }
        }

        // 11. Carry shares down to SHAMIR_START_ROW, then shift left across 16 Shamir rows (degree 2).
        for i in 0..NUM_NODES {
            for k in 0..SHARE_ELEMS {
                let idx = COL_SHARES + i * SHARE_ELEMS + k;
                builder.assert_zero(
                    is_trans.clone() * sel_carry_shares.clone() * (next[idx] - cur[idx]),
                );
                if k < SHARE_ELEMS - 1 {
                    builder.assert_zero(
                        is_trans.clone() * sel_shamir_shift.clone() * (next[idx] - cur[idx + 1]),
                    );
                }
            }
        }

        // 12. Degree-4 Shamir verification over F_65537 on Shamir rows (degree 3 max for <= 65536).
        // bits[0..16]: a_0 (16 bits => 0..65535)
        // bits[16..84]: a_1..a_4 (4 * 17 bits => 0..65536)
        // bits[84..168]: q'_0..q'_6 (7 * 12 bits => 0..4095, actual quotient q = q' - 1)
        let mut coeffs = Vec::with_capacity(5);
        let mut a0 = AB::Expr::ZERO;
        for b in 0..16 {
            a0 += AB::Expr::from_u32(1u32 << b) * cur[COL_BITS + b].into();
        }
        coeffs.push(a0);

        for d in 0..4 {
            let base = 16 + d * 17;
            let mut ad = AB::Expr::ZERO;
            let mut low_sum = AB::Expr::ZERO;
            for b in 0..16 {
                let bit: AB::Expr = cur[COL_BITS + base + b].into();
                ad += AB::Expr::from_u32(1u32 << b) * bit.clone();
                low_sum += bit;
            }
            let b16: AB::Expr = cur[COL_BITS + base + 16].into();
            ad += AB::Expr::from_u32(1u32 << 16) * b16.clone();
            builder.assert_zero(sel_shamir.clone() * b16 * low_sum);
            coeffs.push(ad);
        }

        let shamir_p = AB::Expr::from_u32(SHAMIR_PRIME);
        for i in 0..NUM_NODES {
            let x = AB::Expr::from_u32((i + 1) as u32);
            // Horner evaluation f(x) = a0 + x*(a1 + x*(a2 + x*(a3 + x*a4)))
            let mut poly_val = coeffs[4].clone();
            for d in (0..4).rev() {
                poly_val = poly_val * x.clone() + coeffs[d].clone();
            }

            let q_base = 84 + i * 12;
            let mut q_shifted = AB::Expr::ZERO;
            for b in 0..12 {
                q_shifted += AB::Expr::from_u32(1u32 << b) * cur[COL_BITS + q_base + b].into();
            }
            let share_val: AB::Expr = cur[COL_SHARES + i * SHARE_ELEMS].into();
            builder.assert_zero(
                sel_shamir.clone() * (poly_val - share_val - shamir_p.clone() * (q_shifted - AB::Expr::ONE)),
            );
        }
    }
}

/// Generates the full BabyBear main trace matrix for the 7-node Module-LWE + F_65537 Shamir AIR.
pub fn generate_trace(
    committee_id: &[u8; 32],
    pks: &[[[u16; D]; K]; NUM_NODES],
    witnesses: &[NodeEncWitness; NUM_NODES],
    share_elems: &[[u32; SHARE_ELEMS]; NUM_NODES],
    shamir_coeffs: &[[u32; 5]; SHARE_ELEMS], // [k][0..4] for element k
) -> RowMajorMatrix<BabyBear> {
    let mut values = BabyBear::zero_vec(TRACE_HEIGHT * MAIN_WIDTH);
    let (_, a_ntt) = expand_public_matrix_a(committee_id);
    let mut b_ntt = [[[BabyBear::ZERO; D]; K]; NUM_NODES];
    for i in 0..NUM_NODES {
        for j in 0..K {
            b_ntt[i][j] = negacyclic_ntt(&pks[i][j].map(|c| BabyBear::from_u32(c as u32)));
        }
    }

    let psi = babybear_psi_512();
    let psi_inv = psi.inverse();
    let inv_d = BabyBear::from_u32(D as u32).inverse();
    let mut psi_pows = [BabyBear::ZERO; D];
    let mut psi_inv_pows = [BabyBear::ZERO; D];
    let (mut pf, mut pi) = (BabyBear::ONE, inv_d);
    for c in 0..D {
        psi_pows[c] = pf;
        psi_inv_pows[c] = pi;
        pf *= psi;
        pi *= psi_inv;
    }
    let dif_tw = pease_dif_twiddles(false);
    let dit_tw = pease_dit_twiddles(true);

    let set_row = |values: &mut [BabyBear], r: usize, col: usize, slice: &[BabyBear]| {
        let start = r * MAIN_WIDTH + col;
        values[start..start + slice.len()].copy_from_slice(slice);
    };

    // Helper to copy `shares` across rows 0..=SHAMIR_START_ROW
    let mut flat_shares = [BabyBear::ZERO; NUM_NODES * SHARE_ELEMS];
    for i in 0..NUM_NODES {
        for k in 0..SHARE_ELEMS {
            flat_shares[i * SHARE_ELEMS + k] = BabyBear::from_u32(share_elems[i][k]);
        }
    }
    for r in 0..=SHAMIR_START_ROW {
        set_row(&mut values, r, COL_SHARES, &flat_shares);
    }

    for i in 0..NUM_NODES {
        let nbase = i * NODE_ROWS;
        let mut acc = [[BabyBear::ZERO; D]; K + 1];

        // 1. 4 forward NTT blocks
        for j in 0..K {
            let b = nbase + j * NTT_BLOCK_ROWS;
            let mut cur_poly = witnesses[i].r[j].map(|x| i32_to_bb(x as i32));
            set_row(&mut values, b, COL_CUR, &cur_poly);
            for m in 0..(K + 1) {
                set_row(&mut values, b, COL_ACC + m * D, &acc[m]);
            }

            // Twist forward
            for c in 0..D {
                cur_poly[c] *= psi_pows[c];
            }
            set_row(&mut values, b + 1, COL_CUR, &cur_poly);
            for m in 0..(K + 1) {
                set_row(&mut values, b + 1, COL_ACC + m * D, &acc[m]);
            }

            for s in 0..LOG_D {
                cur_poly = pease_dif_step(&cur_poly, &dif_tw[s]);
                let r_row = b + 2 + s;
                set_row(&mut values, r_row, COL_CUR, &cur_poly);
                for m in 0..(K + 1) {
                    set_row(&mut values, r_row, COL_ACC + m * D, &acc[m]);
                }
            }

            // Row b+9 holds r_hat, so accumulate into `acc` for row b+10!
            for m in 0..K {
                for c in 0..D {
                    acc[m][c] += a_ntt[j][m][c] * cur_poly[c];
                }
            }
            for c in 0..D {
                acc[K][c] += b_ntt[i][j][c] * cur_poly[c];
            }
        }

        // 2. 4 inverse NTT + reduction + range blocks for u_{i,m}
        let u_base = nbase + K * NTT_BLOCK_ROWS;
        for m in 0..K {
            let b = u_base + m * U_BLOCK_ROWS;
            let mut cur_poly = acc[m];
            for s in 0..LOG_D {
                set_row(&mut values, b + s, COL_CUR, &cur_poly);
                for a in 0..(K + 1) {
                    set_row(&mut values, b + s, COL_ACC + a * D, &acc[a]);
                }
                cur_poly = pease_dit_step(&cur_poly, &dit_tw[s]);
            }
            // Row b+8: pre-twist
            set_row(&mut values, b + 8, COL_CUR, &cur_poly);
            for a in 0..(K + 1) {
                set_row(&mut values, b + 8, COL_ACC + a * D, &acc[a]);
            }
            // Twist inverse
            for c in 0..D {
                cur_poly[c] *= psi_inv_pows[c];
            }
            let red_row = b + 9;
            set_row(&mut values, red_row, COL_CUR, &cur_poly);
            for a in 0..(K + 1) {
                set_row(&mut values, red_row, COL_ACC + a * D, &acc[a]);
            }
            let e_poly = witnesses[i].e1[m].map(|x| i32_to_bb(x as i32));
            set_row(&mut values, red_row, COL_E, &e_poly);

            let mut w_shifted = [0u32; D];
            for c in 0..D {
                let diff = bb_to_centered_i32(cur_poly[c])
                    + (witnesses[i].e1[m][c] as i32)
                    - (witnesses[i].u[m][c] as i32);
                debug_assert_eq!(diff.rem_euclid(Q_LWE), 0);
                let w = diff / Q_LWE;
                debug_assert!((-1025..=3070).contains(&w));
                w_shifted[c] = (w + 1025) as u32;
            }
            let mut aux = w_shifted.map(BabyBear::from_u32);
            for r in 0..16 {
                let rrow = red_row + r;
                set_row(&mut values, rrow, COL_AUX, &aux);
                for a in 0..(K + 1) {
                    set_row(&mut values, rrow, COL_ACC + a * D, &acc[a]);
                }
                for g in 0..16 {
                    let val = aux[g].as_canonical_u32();
                    for bit in 0..12 {
                        values[rrow * MAIN_WIDTH + COL_BITS + g * 12 + bit] =
                            BabyBear::from_u32((val >> bit) & 1);
                    }
                }
                if r < 15 {
                    for c in 0..(D - 16) {
                        aux[c] = aux[c + 16];
                    }
                    for c in (D - 16)..D {
                        aux[c] = BabyBear::ZERO;
                    }
                }
            }
        }

        // 3. 1 inverse NTT + reduction + msg decoding + range block for v_i
        let v_base = u_base + K * U_BLOCK_ROWS;
        let mut cur_poly = acc[K];
        for s in 0..LOG_D {
            set_row(&mut values, v_base + s, COL_CUR, &cur_poly);
            for a in 0..(K + 1) {
                set_row(&mut values, v_base + s, COL_ACC + a * D, &acc[a]);
            }
            cur_poly = pease_dit_step(&cur_poly, &dit_tw[s]);
        }
        set_row(&mut values, v_base + 8, COL_CUR, &cur_poly);
        for a in 0..(K + 1) {
            set_row(&mut values, v_base + 8, COL_ACC + a * D, &acc[a]);
        }
        for c in 0..D {
            cur_poly[c] *= psi_inv_pows[c];
        }
        let red_v = v_base + 9;
        set_row(&mut values, red_v, COL_CUR, &cur_poly);
        for a in 0..(K + 1) {
            set_row(&mut values, red_v, COL_ACC + a * D, &acc[a]);
        }
        let e2_poly = witnesses[i].e2.map(|x| i32_to_bb(x as i32));
        set_row(&mut values, red_v, COL_E, &e2_poly);
        let msg_bits_bb = witnesses[i].msg_bits.map(|b| BabyBear::from_u32(b as u32));
        set_row(&mut values, red_v, COL_BITS, &msg_bits_bb);

        let mut w_shifted = [0u32; D];
        for c in 0..D {
            let msg_val = if c < MSG_COEFFS {
                (witnesses[i].msg_bits[2 * c] as i32) + 2 * (witnesses[i].msg_bits[2 * c + 1] as i32)
            } else {
                0
            };
            let diff = bb_to_centered_i32(cur_poly[c])
                + (witnesses[i].e2[c] as i32)
                + DELTA_MSG * msg_val
                - (witnesses[i].v[c] as i32);
            debug_assert_eq!(diff.rem_euclid(Q_LWE), 0);
            let w = diff / Q_LWE;
            debug_assert!((-1025..=3070).contains(&w));
            w_shifted[c] = (w + 1025) as u32;
        }
        let mut aux = w_shifted.map(BabyBear::from_u32);
        // Row red_v holds aux untouched (sel_hold_aux), rows v_base+10..v_base+25 do range check.
        set_row(&mut values, red_v, COL_AUX, &aux);
        for r in 0..16 {
            let rrow = v_base + 10 + r;
            set_row(&mut values, rrow, COL_AUX, &aux);
            for a in 0..(K + 1) {
                set_row(&mut values, rrow, COL_ACC + a * D, &acc[a]);
            }
            for g in 0..16 {
                let val = aux[g].as_canonical_u32();
                for bit in 0..12 {
                    values[rrow * MAIN_WIDTH + COL_BITS + g * 12 + bit] =
                        BabyBear::from_u32((val >> bit) & 1);
                }
            }
            if r < 15 {
                for c in 0..(D - 16) {
                    aux[c] = aux[c + 16];
                }
                for c in (D - 16)..D {
                    aux[c] = BabyBear::ZERO;
                }
            }
        }
        // Row v_base + 26 = last row of node i (resets acc on transition to next node)
        for a in 0..(K + 1) {
            set_row(&mut values, v_base + 26, COL_ACC + a * D, &acc[a]);
        }
    }

    // 4. Fill the 16 Shamir rows (SHAMIR_START_ROW .. SHAMIR_START_ROW + 16)
    for k in 0..SHAMIR_ROWS {
        let r = SHAMIR_START_ROW + k;
        // Shifted shares: shares[i][0] holds element k, shares[i][j] holds k+j
        for i in 0..NUM_NODES {
            for col_k in 0..(SHARE_ELEMS - k) {
                values[r * MAIN_WIDTH + COL_SHARES + i * SHARE_ELEMS + col_k] =
                    BabyBear::from_u32(share_elems[i][k + col_k]);
            }
        }
        // a0 (16 bits)
        for b in 0..16 {
            values[r * MAIN_WIDTH + COL_BITS + b] =
                BabyBear::from_u32((shamir_coeffs[k][0] >> b) & 1);
        }
        // a1..a4 (4 * 17 bits)
        for d in 0..4 {
            let base = 16 + d * 17;
            for b in 0..17 {
                values[r * MAIN_WIDTH + COL_BITS + base + b] =
                    BabyBear::from_u32((shamir_coeffs[k][d + 1] >> b) & 1);
            }
        }
        // q'_0..q'_6 (7 * 12 bits)
        for i in 0..NUM_NODES {
            let x = (i + 1) as u64;
            let poly_val = (shamir_coeffs[k][0] as u64)
                + x * (shamir_coeffs[k][1] as u64)
                + x * x * (shamir_coeffs[k][2] as u64)
                + x * x * x * (shamir_coeffs[k][3] as u64)
                + x * x * x * x * (shamir_coeffs[k][4] as u64);
            let s_val = share_elems[i][k] as u64;
            debug_assert_eq!((poly_val - s_val) % (SHAMIR_PRIME as u64), 0);
            let q_shifted = ((poly_val - s_val) / (SHAMIR_PRIME as u64)) + 1;
            let q_base = 84 + i * 12;
            for b in 0..12 {
                values[r * MAIN_WIDTH + COL_BITS + q_base + b] =
                    BabyBear::from_u32(((q_shifted >> b) & 1) as u32);
            }
        }
    }

    RowMajorMatrix::new(values, MAIN_WIDTH)
}
