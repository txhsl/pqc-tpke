mod air;
mod mlwe;
mod stark;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand08::RngCore as _;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::env;
use std::io::Read;
use tiny_http::{Header, Method, Request, Response, StatusCode};

use crate::air::NUM_NODES;
use crate::mlwe::{
    decrypt_node_share, derive_node_keypair, pack_pk, unpack_ciphertext, unpack_pk,
    CT_TOTAL_BYTES, D, K, PK_BYTES, SHAMIR_PRIME, SHARE_ELEMS,
};
use crate::stark::{
    deserialize_proof, seal_and_prove, serialize_proof, verify_sealed_proof,
};

#[derive(Serialize)]
struct HealthResponse {
    status: String,
    engine: String,
    ready: bool,
    message: String,
}

#[derive(Deserialize)]
struct DerivePubkeyRequest {
    committee_id_hex: String,
    kem_seed_b64: String,
}

#[derive(Serialize)]
struct DerivePubkeyResponse {
    mlwe_pk_b64: String,
}

#[derive(Deserialize)]
struct SidecarNodePub {
    id: usize,
    mlwe_pk_b64: String,
}

#[derive(Deserialize)]
struct SidecarShare {
    x: u32,
    y: Vec<u32>,
}

#[derive(Serialize, Deserialize, Clone)]
struct SidecarCipherPkg {
    node_id: usize,
    kem_ciphertext_b64: String,
    masked_share_b64: String,
    share_commit_hex: String,
}

#[derive(Deserialize)]
struct SealAndProveRequest {
    threshold: usize,
    total: usize,
    module_rank: usize,
    shamir_prime: u32,
    committee_id_hex: String,
    transcript_digest_hex: String,
    nodes: Vec<SidecarNodePub>,
    shares: Vec<SidecarShare>,
}

#[derive(Serialize)]
struct SealAndProveResponse {
    key_packages: Vec<SidecarCipherPkg>,
    zk_proof_b64: String,
}

#[derive(Deserialize)]
struct VerifyProofRequest {
    threshold: usize,
    total: usize,
    module_rank: usize,
    shamir_prime: u32,
    committee_id_hex: String,
    transcript_digest_hex: String,
    nodes: Vec<SidecarNodePub>,
    key_packages: Vec<SidecarCipherPkg>,
    zk_proof_b64: String,
}

#[derive(Serialize)]
struct VerifyResponse {
    valid: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
}

#[derive(Deserialize)]
struct PartialDecryptRequest {
    node_id: usize,
    module_rank: usize,
    committee_id_hex: String,
    kem_seed_b64: String,
    key_package: SidecarCipherPkg,
}

#[derive(Serialize, Deserialize)]
struct PartialDecryptPayload {
    node_id: usize,
    elements: Vec<u32>,
    opening_b64: String,
}

#[derive(Deserialize)]
struct VerifyShareRequest {
    committee_id_hex: String,
    key_package: SidecarCipherPkg,
    share: PartialDecryptPayload,
}

#[inline]
fn fp_mul(a: u64, b: u64) -> u64 {
    (a * b) % (SHAMIR_PRIME as u64)
}

#[inline]
fn fp_add(a: u64, b: u64) -> u64 {
    (a + b) % (SHAMIR_PRIME as u64)
}

#[inline]
fn fp_sub(a: u64, b: u64) -> u64 {
    let p = SHAMIR_PRIME as u64;
    (a + p - (b % p)) % p
}

fn fp_pow(mut base: u64, mut exp: u64) -> u64 {
    let p = SHAMIR_PRIME as u64;
    let mut res = 1u64;
    base %= p;
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base) % p;
        }
        base = (base * base) % p;
        exp >>= 1;
    }
    res
}

#[inline]
fn fp_inv(a: u64) -> Result<u64, String> {
    if a % (SHAMIR_PRIME as u64) == 0 {
        return Err("division by zero in F_65537".to_string());
    }
    Ok(fp_pow(a, (SHAMIR_PRIME - 2) as u64))
}

/// Uniquely recovers the 16 degree-4 Shamir polynomials a[k][0..5] over F_65537
/// from the evaluation points x = 1..5, then verifies all 7 shares and a0 < 65536.
fn recover_shamir_coeffs(shares: &[SidecarShare]) -> Result<([[u32; SHARE_ELEMS]; NUM_NODES], [[u32; 5]; SHARE_ELEMS]), String> {
    if shares.len() != NUM_NODES {
        return Err(format!("expected {} shares, got {}", NUM_NODES, shares.len()));
    }
    let mut share_elems = [[0u32; SHARE_ELEMS]; NUM_NODES];
    for (i, sh) in shares.iter().enumerate() {
        if sh.x as usize != i + 1 {
            return Err(format!("expected sequential share x={}, got {}", i + 1, sh.x));
        }
        if sh.y.len() != SHARE_ELEMS {
            return Err(format!("expected {} elements for node {}, got {}", SHARE_ELEMS, sh.x, sh.y.len()));
        }
        for (k, &v) in sh.y.iter().enumerate() {
            if v >= SHAMIR_PRIME {
                return Err(format!("share element node {} idx {} ({}) >= {}", sh.x, k, v, SHAMIR_PRIME));
            }
            share_elems[i][k] = v;
        }
    }

    // Precompute degree-4 Lagrange basis polynomials L_j(X) for x in {1, 2, 3, 4, 5}.
    let xs = [1u64, 2, 3, 4, 5];
    let mut basis = [[0u64; 5]; 5];
    for j in 0..5 {
        let mut poly = [1u64, 0, 0, 0, 0];
        let mut denom = 1u64;
        for m in 0..5 {
            if m == j {
                continue;
            }
            denom = fp_mul(denom, fp_sub(xs[j], xs[m]));
            // Multiply poly(X) by (X - xs[m])
            let mut next = [0u64; 5];
            for d in 0..4 {
                next[d + 1] = fp_add(next[d + 1], poly[d]);
            }
            for d in 0..5 {
                next[d] = fp_sub(next[d], fp_mul(poly[d], xs[m]));
            }
            poly = next;
        }
        let inv_denom = fp_inv(denom)?;
        for d in 0..5 {
            basis[j][d] = fp_mul(poly[d], inv_denom);
        }
    }

    let mut coeffs = [[0u32; 5]; SHARE_ELEMS];
    for k in 0..SHARE_ELEMS {
        for d in 0..5 {
            let mut acc = 0u64;
            for j in 0..5 {
                acc = fp_add(acc, fp_mul(share_elems[j][k] as u64, basis[j][d]));
            }
            coeffs[k][d] = acc as u32;
        }
        if coeffs[k][0] >= 65536 {
            return Err(format!("reconstructed secret limb a0[{}] = 65536 is invalid for byte encoding", k));
        }
        // Verify all 7 shares lie on this exact degree-4 polynomial.
        for i in 0..NUM_NODES {
            let x = (i + 1) as u64;
            let mut eval = 0u64;
            let mut x_pow = 1u64;
            for d in 0..5 {
                eval = fp_add(eval, fp_mul(coeffs[k][d] as u64, x_pow));
                x_pow = fp_mul(x_pow, x);
            }
            if eval != share_elems[i][k] as u64 {
                return Err(format!(
                    "inconsistent Shamir share at x={} elem {}: got {}, expected {}",
                    i + 1,
                    k,
                    share_elems[i][k],
                    eval
                ));
            }
        }
    }

    Ok((share_elems, coeffs))
}

fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str).map_err(|e| format!("invalid {} hex: {}", label, e))?;
    if raw.len() != 32 {
        return Err(format!("invalid {} byte length: got {}, want 32", label, raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn decode_seed_32(b64_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = B64.decode(b64_str).map_err(|e| format!("invalid {} base64: {}", label, e))?;
    let mut out = [0u8; 32];
    if raw.len() == 32 {
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    if raw.len() == 64 {
        let mut h = Sha3_256::new();
        h.update(b"pqc-tpke/mlwe-seed-64to32-v1");
        h.update(&raw);
        out.copy_from_slice(&h.finalize());
        return Ok(out);
    }
    Err(format!("invalid {} length: got {}, want 32 or 64", label, raw.len()))
}

fn compute_ct_digest_hex(committee_id: &[u8; 32], node_id: usize, packed_ct: &[u8]) -> String {
    let mut h = Sha3_256::new();
    h.update(b"pqc-tpke/mlwe-ct-digest-v2");
    h.update(committee_id);
    h.update(&(node_id as u32).to_be_bytes());
    h.update(packed_ct);
    hex::encode(h.finalize())
}

fn compute_opening_b64(committee_id: &[u8; 32], node_id: usize, elems: &[u32]) -> String {
    let mut h = Sha3_256::new();
    h.update(b"pqc-tpke/share-opening-v2");
    h.update(committee_id);
    h.update(&(node_id as u32).to_be_bytes());
    for &e in elems {
        h.update(&e.to_be_bytes());
    }
    B64.encode(h.finalize())
}

fn parse_pks(nodes: &[SidecarNodePub]) -> Result<[[[u16; D]; K]; NUM_NODES], String> {
    if nodes.len() != NUM_NODES {
        return Err(format!("expected {} nodes, got {}", NUM_NODES, nodes.len()));
    }
    let mut pks = [[[0u16; D]; K]; NUM_NODES];
    for (i, node) in nodes.iter().enumerate() {
        if node.id != i + 1 {
            return Err(format!("expected sequential node id {}, got {}", i + 1, node.id));
        }
        let raw = B64
            .decode(&node.mlwe_pk_b64)
            .map_err(|e| format!("invalid mlwe_pk_b64 for node {}: {}", node.id, e))?;
        if raw.len() != PK_BYTES {
            return Err(format!(
                "invalid Module-LWE PK size for node {}: got {}, want {} (provision committee Module-LWE keys first)",
                node.id,
                raw.len(),
                PK_BYTES
            ));
        }
        pks[i] = unpack_pk(&raw)?;
    }
    Ok(pks)
}

fn validate_committee_meta(threshold: usize, total: usize, module_rank: usize, shamir_prime: u32) -> Result<(), String> {
    if threshold != 5 || total != NUM_NODES {
        return Err(format!(
            "Plonky3 AIR enforces (5, {}) threshold; got ({}, {})",
            NUM_NODES, threshold, total
        ));
    }
    if module_rank < 3 {
        return Err(format!("module_rank must be >= 3, got {}", module_rank));
    }
    if shamir_prime != SHAMIR_PRIME {
        return Err(format!("shamir_prime must be {}, got {}", SHAMIR_PRIME, shamir_prime));
    }
    Ok(())
}

fn handle_derive_pubkey(body: &[u8]) -> Result<DerivePubkeyResponse, String> {
    let req: DerivePubkeyRequest = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {}", e))?;
    let cid = decode_hex_32(&req.committee_id_hex, "committee_id_hex")?;
    let seed = decode_seed_32(&req.kem_seed_b64, "kem_seed_b64")?;
    let (_sk, pk) = derive_node_keypair(&cid, &seed);
    let packed = pack_pk(&pk);
    Ok(DerivePubkeyResponse {
        mlwe_pk_b64: B64.encode(packed),
    })
}

fn handle_seal_and_prove(body: &[u8]) -> Result<SealAndProveResponse, String> {
    let req: SealAndProveRequest = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {}", e))?;
    validate_committee_meta(req.threshold, req.total, req.module_rank, req.shamir_prime)?;
    let cid = decode_hex_32(&req.committee_id_hex, "committee_id_hex")?;
    let transcript = decode_hex_32(&req.transcript_digest_hex, "transcript_digest_hex")?;
    let pks = parse_pks(&req.nodes)?;
    let (share_elems, shamir_coeffs) = recover_shamir_coeffs(&req.shares)?;

    let mut seed = [0u8; 32];
    rand08::rngs::OsRng.fill_bytes(&mut seed);
    let mut rng = StdRng::from_seed(seed);

    let (packed_cts, proof) = seal_and_prove(&cid, &transcript, &pks, &share_elems, &shamir_coeffs, &mut rng)?;
    let proof_bytes = serialize_proof(&proof)?;

    let mut key_packages = Vec::with_capacity(NUM_NODES);
    for (i, ct) in packed_cts.iter().enumerate() {
        let node_id = i + 1;
        key_packages.push(SidecarCipherPkg {
            node_id,
            kem_ciphertext_b64: B64.encode(ct),
            masked_share_b64: String::new(),
            share_commit_hex: compute_ct_digest_hex(&cid, node_id, ct),
        });
    }

    Ok(SealAndProveResponse {
        key_packages,
        zk_proof_b64: B64.encode(proof_bytes),
    })
}

fn verify_result(res: Result<(), String>) -> VerifyResponse {
    match res {
        Ok(()) => VerifyResponse { valid: true, reason: String::new() },
        Err(reason) => VerifyResponse { valid: false, reason },
    }
}

fn verify_proof_inner(req: &VerifyProofRequest) -> Result<(), String> {
    validate_committee_meta(req.threshold, req.total, req.module_rank, req.shamir_prime)?;
    let cid = decode_hex_32(&req.committee_id_hex, "committee_id_hex")?;
    let transcript = decode_hex_32(&req.transcript_digest_hex, "transcript_digest_hex")?;
    let pks = parse_pks(&req.nodes)?;
    if req.key_packages.len() != NUM_NODES {
        return Err(format!("expected {} key packages, got {}", NUM_NODES, req.key_packages.len()));
    }

    let mut packed_cts = Vec::with_capacity(NUM_NODES);
    for (i, pkg) in req.key_packages.iter().enumerate() {
        let expected_id = i + 1;
        if pkg.node_id != expected_id {
            return Err(format!("malformed package node_id: got {}, want {}", pkg.node_id, expected_id));
        }
        let ct_raw = B64
            .decode(&pkg.kem_ciphertext_b64)
            .map_err(|e| format!("decode kem_ciphertext: {}", e))?;
        if pkg.share_commit_hex != compute_ct_digest_hex(&cid, expected_id, &ct_raw) {
            return Err(format!("share_commit_hex mismatch for node {}", expected_id));
        }
        unpack_ciphertext(&ct_raw).map_err(|e| format!("invalid ciphertext for node {}: {}", expected_id, e))?;
        packed_cts.push(ct_raw);
    }

    let proof_raw = B64
        .decode(&req.zk_proof_b64)
        .map_err(|e| format!("decode zk_proof_b64: {}", e))?;
    let proof = deserialize_proof(&proof_raw)?;
    verify_sealed_proof(&cid, &transcript, &pks, &packed_cts, &proof)
}

fn handle_verify_proof(body: &[u8]) -> Result<VerifyResponse, String> {
    let req: VerifyProofRequest = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {}", e))?;
    Ok(verify_result(verify_proof_inner(&req)))
}

fn handle_partial_decrypt(body: &[u8]) -> Result<PartialDecryptPayload, String> {
    let req: PartialDecryptRequest = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {}", e))?;
    if req.node_id < 1 || req.node_id > NUM_NODES {
        return Err(format!("node_id {} out of range 1..{}", req.node_id, NUM_NODES));
    }
    if req.module_rank < 3 {
        return Err(format!("module_rank must be >= 3, got {}", req.module_rank));
    }
    if req.key_package.node_id != req.node_id {
        return Err(format!(
            "package node_id {} does not match node_id {}",
            req.key_package.node_id, req.node_id
        ));
    }
    let cid = decode_hex_32(&req.committee_id_hex, "committee_id_hex")?;
    let kem_seed = decode_seed_32(&req.kem_seed_b64, "kem_seed_b64")?;
    let ct_raw = B64
        .decode(&req.key_package.kem_ciphertext_b64)
        .map_err(|e| format!("decode kem_ciphertext_b64: {}", e))?;
    let expected_commit = compute_ct_digest_hex(&cid, req.node_id, &ct_raw);
    if req.key_package.share_commit_hex != expected_commit {
        return Err("key_package share_commit_hex mismatch".to_string());
    }
    let (u, v) = unpack_ciphertext(&ct_raw)?;
    let (sk, _) = derive_node_keypair(&cid, &kem_seed);
    let elements = decrypt_node_share(&sk, &u, &v)?;
    let opening_b64 = compute_opening_b64(&cid, req.node_id, &elements);

    Ok(PartialDecryptPayload {
        node_id: req.node_id,
        elements,
        opening_b64,
    })
}

fn verify_share_inner(req: &VerifyShareRequest) -> Result<(), String> {
    let cid = decode_hex_32(&req.committee_id_hex, "committee_id_hex")?;
    if req.share.node_id < 1 || req.share.node_id > NUM_NODES || req.share.node_id != req.key_package.node_id {
        return Err(format!(
            "node_id mismatch between share ({}) and package ({})",
            req.share.node_id, req.key_package.node_id
        ));
    }
    if req.share.elements.len() != SHARE_ELEMS {
        return Err(format!("expected {} share elements, got {}", SHARE_ELEMS, req.share.elements.len()));
    }
    for (idx, &v) in req.share.elements.iter().enumerate() {
        if v >= SHAMIR_PRIME {
            return Err(format!("share element {} out of range F_65537: {}", idx, v));
        }
    }
    let ct_raw = B64
        .decode(&req.key_package.kem_ciphertext_b64)
        .map_err(|e| format!("decode kem_ciphertext_b64: {}", e))?;
    if ct_raw.len() != CT_TOTAL_BYTES || unpack_ciphertext(&ct_raw).is_err() {
        return Err("invalid encrypted Module-LWE key_package".to_string());
    }
    if req.key_package.share_commit_hex != compute_ct_digest_hex(&cid, req.share.node_id, &ct_raw) {
        return Err("share_commit_hex mismatch".to_string());
    }
    if req.share.opening_b64 != compute_opening_b64(&cid, req.share.node_id, &req.share.elements) {
        return Err("malformed share opening digest".to_string());
    }
    Ok(())
}

fn handle_verify_share(body: &[u8]) -> Result<VerifyResponse, String> {
    let req: VerifyShareRequest = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {}", e))?;
    Ok(verify_result(verify_share_inner(&req)))
}

fn json_response(status: u16, body: Vec<u8>) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_data(body).with_status_code(StatusCode(status));
    if let Ok(hdr) = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]) {
        resp.add_header(hdr);
    }
    resp
}

fn dispatch_request(req: &mut Request) -> (u16, Vec<u8>) {
    let url = req.url().split('?').next().unwrap_or(req.url()).to_string();
    let method = req.method().clone();

    if method == Method::Get && url == "/health" {
        let resp = HealthResponse {
            status: "ok".to_string(),
            engine: "Plonky3 HidingFriPcs (Module-LWE k=4 d=256 q=7681 + F_65537 Shamir)".to_string(),
            ready: true,
            message: format!(
                "Cross-platform Plonky3 STARK sidecar ready (k={}, d={}, pk={}B, ct={}B)",
                K, D, PK_BYTES, CT_TOTAL_BYTES
            ),
        };
        return (200, serde_json::to_vec(&resp).unwrap());
    }

    if method != Method::Post {
        return (405, br#"{"error":"method not allowed"}"#.to_vec());
    }

    const MAX_BODY: usize = 16 * 1024 * 1024;
    let mut body = Vec::new();
    if let Err(e) = req.as_reader().take((MAX_BODY + 1) as u64).read_to_end(&mut body) {
        return (400, format!("{{\"error\":\"read body: {}\"}}", e).into_bytes());
    }
    if body.len() > MAX_BODY {
        return (413, br#"{"error":"request body too large"}"#.to_vec());
    }

    let result: Result<Vec<u8>, String> = match url.as_str() {
        "/v1/derive_pubkey" => handle_derive_pubkey(&body).map(|r| serde_json::to_vec(&r).unwrap()),
        "/v1/seal_and_prove" => handle_seal_and_prove(&body).map(|r| serde_json::to_vec(&r).unwrap()),
        "/v1/verify_proof" => handle_verify_proof(&body).map(|r| serde_json::to_vec(&r).unwrap()),
        "/v1/partial_decrypt" => handle_partial_decrypt(&body).map(|r| serde_json::to_vec(&r).unwrap()),
        "/v1/verify_share" => handle_verify_share(&body).map(|r| serde_json::to_vec(&r).unwrap()),
        _ => return (404, br#"{"error":"unknown endpoint"}"#.to_vec()),
    };

    match result {
        Ok(bytes) => (200, bytes),
        Err(err) => (400, serde_json::to_vec(&serde_json::json!({"error": err})).unwrap()),
    }
}

fn main() {
    let mut addr = env::var("SIDECAR_ADDR").unwrap_or_else(|_| "127.0.0.1:8090".to_string());
    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--addr" && i + 1 < args.len() {
            addr = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }

    let server = tiny_http::Server::http(&addr).unwrap_or_else(|e| {
        panic!("failed to bind sidecar HTTP server at {}: {}", addr, e);
    });
    println!("sidecar-plonky3 listening on http://{}", addr);

    for mut req in server.incoming_requests() {
        std::thread::spawn(move || {
            let (status, bytes) = dispatch_request(&mut req);
            let _ = req.respond(json_response(status, bytes));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlwe::encrypt_node_share;

    #[test]
    fn test_recover_shamir_coeffs_roundtrip() {
        let mut coeffs = [[0u32; 5]; SHARE_ELEMS];
        for k in 0..SHARE_ELEMS {
            coeffs[k] = [(k as u32) * 1337 + 42, 101 + k as u32, 2020, 33333, 60000 - k as u32];
        }
        let mut shares = Vec::with_capacity(NUM_NODES);
        for i in 0..NUM_NODES {
            let x = (i + 1) as u64;
            let mut y = Vec::with_capacity(SHARE_ELEMS);
            for k in 0..SHARE_ELEMS {
                let mut v = 0u64;
                let mut xp = 1u64;
                for d in 0..5 {
                    v = (v + (coeffs[k][d] as u64) * xp) % (SHAMIR_PRIME as u64);
                    xp = (xp * x) % (SHAMIR_PRIME as u64);
                }
                y.push(v as u32);
            }
            shares.push(SidecarShare { x: (i + 1) as u32, y });
        }

        let (_, recovered) = recover_shamir_coeffs(&shares).expect("recover should succeed");
        assert_eq!(recovered, coeffs);

        // Corrupting node 7 share must be rejected.
        shares[6].y[0] = (shares[6].y[0] + 1) % SHAMIR_PRIME;
        assert!(recover_shamir_coeffs(&shares).is_err());
    }

    #[test]
    fn test_http_handlers_derive_decrypt_verify_share() {
        let cid = [0x11u8; 32];
        let cid_hex = hex::encode(cid);
        let seed = [0x22u8; 32];
        let seed_b64 = B64.encode(seed);

        let derive_req = serde_json::json!({
            "committee_id_hex": cid_hex,
            "kem_seed_b64": seed_b64,
        });
        let derive_resp = handle_derive_pubkey(&serde_json::to_vec(&derive_req).unwrap()).unwrap();
        let pk_raw = B64.decode(&derive_resp.mlwe_pk_b64).unwrap();
        assert_eq!(pk_raw.len(), PK_BYTES);
        let pk = unpack_pk(&pk_raw).unwrap();

        let (_, a_ntt) = crate::mlwe::expand_public_matrix_a(&cid);
        let elems: Vec<u32> = (0..SHARE_ELEMS).map(|k| (k as u32 * 4001 + 7) % SHAMIR_PRIME).collect();
        let mut rng = StdRng::seed_from_u64(777);
        let wit = encrypt_node_share(&mut rng, &a_ntt, &pk, &elems).unwrap();
        let ct_bytes = crate::mlwe::pack_ciphertext(&wit.u, &wit.v);
        let commit_hex = compute_ct_digest_hex(&cid, 1, &ct_bytes);

        let pkg = SidecarCipherPkg {
            node_id: 1,
            kem_ciphertext_b64: B64.encode(&ct_bytes),
            masked_share_b64: String::new(),
            share_commit_hex: commit_hex,
        };

        let pd_req = serde_json::json!({
            "node_id": 1,
            "module_rank": 4,
            "committee_id_hex": cid_hex,
            "kem_seed_b64": seed_b64,
            "key_package": pkg.clone(),
        });
        let pd_resp = handle_partial_decrypt(&serde_json::to_vec(&pd_req).unwrap()).unwrap();
        assert_eq!(pd_resp.elements, elems);

        let vs_req = serde_json::json!({
            "committee_id_hex": cid_hex,
            "key_package": pkg,
            "share": pd_resp,
        });
        let vs_resp = handle_verify_share(&serde_json::to_vec(&vs_req).unwrap()).unwrap();
        assert!(vs_resp.valid);
    }
}
