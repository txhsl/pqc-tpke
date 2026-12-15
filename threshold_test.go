package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func mustB64Enc(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func mustB64Dec(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}

func setupTestCommittee(t *testing.T) ([]*Node, *CommitteePublicKey) {
	t.Helper()
	nodes := make([]*Node, DefaultTotal)
	pubs := make([]NodePublicIdentity, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		n, err := GenerateRandomNode(i + 1)
		if err != nil {
			t.Fatalf("GenerateRandomNode(%d): %v", i+1, err)
		}
		nodes[i] = n
		pubs[i] = n.PublicIdentity()
	}
	committee, err := NewCommitteePublicKeyWithRank(DefaultThreshold, DefaultModuleRank, pubs)
	if err != nil {
		t.Fatalf("NewCommitteePublicKeyWithRank: %v", err)
	}
	return nodes, committee
}

func TestSingleSeedDeterministicDerivation(t *testing.T) {
	var seed [32]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		t.Fatal(err)
	}
	n1, err := NewNodeFromSeed(1, seed)
	if err != nil {
		t.Fatal(err)
	}
	n2, err := NewNodeFromSeed(1, seed)
	if err != nil {
		t.Fatal(err)
	}
	p1 := n1.PublicIdentity()
	p2 := n2.PublicIdentity()
	if p1.Fingerprint() != p2.Fingerprint() {
		t.Fatal("expected identical composite public identity from same master seed")
	}
	if !bytes.Equal(p1.KEMPK[:], p2.KEMPK[:]) || !bytes.Equal(p1.DSAPK[:], p2.DSAPK[:]) {
		t.Fatal("expected deterministic KEM and ML-DSA public keys")
	}
	kemSeed := n1.KEMSeed()
	if bytes.Equal(kemSeed[:], seed[:]) {
		t.Fatal("expected domain-separated KEM seed to differ from master seed")
	}
}

func TestShamirFpAll5Of7SubsetsAndConsistency(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	shares, err := SplitShamirFp(secret, 5, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySharesConsistentFp(shares, 5); err != nil {
		t.Fatalf("expected consistent F_65537 shares: %v", err)
	}

	// Test every C(7,5) = 21 subset of size 5.
	count := 0
	for a := 0; a < 7; a++ {
		for b := a + 1; b < 7; b++ {
			var subset []ShareFp
			for i := 0; i < 7; i++ {
				if i != a && i != b {
					subset = append(subset, shares[i])
				}
			}
			got, err := CombineShamirFp(subset, 5, len(secret))
			if err != nil {
				t.Fatalf("CombineShamirFp failed: %v", err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatalf("recovered secret mismatch: got %x, want %x", got, secret)
			}
			count++
		}
	}
	if count != 21 {
		t.Fatalf("expected 21 subsets, tested %d", count)
	}

	// 4 shares must fail.
	if _, err := CombineShamirFp(shares[:4], 5, len(secret)); err == nil {
		t.Fatal("expected error with only 4 shares")
	}

	// Tampered 7th share (split-view) must fail consistency check.
	badShares := append([]ShareFp(nil), shares...)
	badShares[6].Y = append([]uint32(nil), shares[6].Y...)
	badShares[6].Y[0] = (badShares[6].Y[0] + 1) % ShamirPrime
	if err := VerifySharesConsistentFp(badShares, 5); err == nil {
		t.Fatal("expected VerifySharesConsistentFp to reject split-view share")
	}

	// Exactly threshold shares with an out-of-range element must also fail validation.
	exactBad := append([]ShareFp(nil), shares[:5]...)
	exactBad[0].Y = append([]uint32(nil), shares[0].Y...)
	exactBad[0].Y[0] = ShamirPrime
	if err := VerifySharesConsistentFp(exactBad, 5); err == nil {
		t.Fatal("expected VerifySharesConsistentFp to reject out-of-field element at len == threshold")
	}
}

func TestCommitteeRejectsLowRankAndMalformedKEMPK(t *testing.T) {
	_, committee := setupTestCommittee(t)
	if _, err := NewCommitteePublicKeyWithRank(DefaultThreshold, 2, committee.Nodes); err == nil {
		t.Fatal("expected ModuleRank < 3 to be rejected")
	}

	badNodes := make([]NodePublicIdentity, len(committee.Nodes))
	copy(badNodes, committee.Nodes)
	for i := range badNodes[2].KEMPK {
		badNodes[2].KEMPK[i] = 0xff
	}
	if _, err := NewCommitteePublicKeyWithRank(DefaultThreshold, DefaultModuleRank, badNodes); err == nil {
		t.Fatal("expected NewCommitteePublicKeyWithRank to reject unnormalized KEM public key")
	}
}

func TestEncryptDecrypt128KBAndPreDecryptionChecks(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	backend := &InsecureMockBackend{}

	// Reject > 128 KB payload.
	oversized := make([]byte, MaxPayloadBytes+1)
	if _, err := Encrypt(backend, committee, oversized); err == nil {
		t.Fatal("expected Encrypt to reject > 128 KB payload")
	}

	// Full 128 KB payload succeeds.
	payload128K := make([]byte, MaxPayloadBytes)
	if _, err := io.ReadFull(rand.Reader, payload128K); err != nil {
		t.Fatal(err)
	}
	env, err := Encrypt(backend, committee, payload128K)
	if err != nil {
		t.Fatalf("Encrypt(128KB): %v", err)
	}

	if err := VerifyEnvelope(backend, committee, env); err != nil {
		t.Fatalf("VerifyEnvelope failed: %v", err)
	}

	// Tampered AES ciphertext, Nonce, ZKProof, or KeyPackages must be rejected before decryption.
	badCT := *env
	badCT.Ciphertext = append([]byte(nil), env.Ciphertext...)
	badCT.Ciphertext[0] ^= 0xff
	if err := VerifyEnvelope(backend, committee, &badCT); err == nil {
		t.Fatal("expected VerifyEnvelope to reject tampered ciphertext")
	}
	if _, err := nodes[0].PartialDecrypt(backend, committee, &badCT); err == nil {
		t.Fatal("expected PartialDecrypt to refuse touching secret key when VerifyEnvelope fails")
	}

	badNonce := *env
	badNonce.Nonce[0] ^= 0x01
	if err := VerifyEnvelope(backend, committee, &badNonce); err == nil {
		t.Fatal("expected VerifyEnvelope to reject tampered nonce")
	}

	badProof := *env
	badProof.ZKProof = append([]byte(nil), env.ZKProof...)
	badProof.ZKProof[len(badProof.ZKProof)-1] ^= 0x01
	if err := VerifyEnvelope(backend, committee, &badProof); err == nil {
		t.Fatal("expected VerifyEnvelope to reject tampered ZK proof")
	}

	// Insufficient shares (4 honest) must fail.
	var fourShares []DecryptionShare
	for i := 0; i < 4; i++ {
		ds, err := nodes[i].PartialDecrypt(backend, committee, env)
		if err != nil {
			t.Fatal(err)
		}
		fourShares = append(fourShares, *ds)
	}
	if _, _, err := AggregateDecrypt(backend, committee, env, fourShares); err == nil {
		t.Fatal("expected failure when only 4 shares provided")
	}

	// 1 forged decryption share + 5 honest shares catches cheater in O(1) and recovers 128 KB payload.
	badShare, err := nodes[0].PartialDecrypt(backend, committee, env)
	if err != nil {
		t.Fatal(err)
	}
	badShare.Elements[3] = (badShare.Elements[3] + 7) % ShamirPrime

	shares := []DecryptionShare{*badShare}
	for i := 2; i < 7; i++ {
		ds, err := nodes[i].PartialDecrypt(backend, committee, env)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, *ds)
	}

	got, rejected, err := AggregateDecrypt(backend, committee, env, shares)
	if err != nil {
		t.Fatalf("AggregateDecrypt failed: %v", err)
	}
	if !bytes.Equal(got, payload128K) {
		t.Fatal("recovered 128 KB plaintext mismatch")
	}
	if len(rejected) != 1 || rejected[0] != 1 {
		t.Fatalf("expected node 1 rejected, got %v", rejected)
	}
}

func TestAggregateDecryptRejectsMalformedEnvelopeStructure(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	backend := &InsecureMockBackend{}
	env, err := Encrypt(backend, committee, []byte("structural test"))
	if err != nil {
		t.Fatal(err)
	}

	var shares []DecryptionShare
	for i := 0; i < DefaultThreshold; i++ {
		ds, err := nodes[i].PartialDecrypt(backend, committee, env)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, *ds)
	}

	shortEnv := *env
	shortEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages[:DefaultTotal-1]...)
	if _, _, err := AggregateDecrypt(backend, committee, &shortEnv, shares); err == nil {
		t.Fatal("expected error when KeyPackages count != committee.Total")
	}

	dupEnv := *env
	dupEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages...)
	dupEnv.KeyPackages[1] = dupEnv.KeyPackages[0]
	if _, _, err := AggregateDecrypt(backend, committee, &dupEnv, shares); err == nil {
		t.Fatal("expected error on duplicate NodeID in KeyPackages")
	}

	swappedEnv := *env
	swappedEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages...)
	swappedEnv.KeyPackages[0], swappedEnv.KeyPackages[1] = swappedEnv.KeyPackages[1], swappedEnv.KeyPackages[0]
	if _, _, err := AggregateDecrypt(backend, committee, &swappedEnv, shares); err == nil {
		t.Fatal("expected error on out-of-order KeyPackages")
	}

	badRankEnv := *env
	badRankEnv.ModuleRank = 1
	if _, _, err := AggregateDecrypt(backend, committee, &badRankEnv, shares); err == nil {
		t.Fatal("expected error on ModuleRank mismatch")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type rangeOnlyShareBackend struct {
	*InsecureMockBackend
}

func (b *rangeOnlyShareBackend) VerifyShareOpening(committee *CommitteePublicKey, pkg NodeCipherPackage, share DecryptionShare) error {
	if share.NodeID != pkg.NodeID || len(share.Elements) != 16 {
		return http.ErrBodyNotAllowed
	}
	return nil
}

func TestByzantineSubsetFallbackRejectsCheaterWithoutTrustedCommit(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	backend := &rangeOnlyShareBackend{InsecureMockBackend: &InsecureMockBackend{}}
	msg := []byte("byzantine-subset-fallback-payload")
	env, err := Encrypt(backend, committee, msg)
	if err != nil {
		t.Fatal(err)
	}

	// Collect all 7 shares, corrupting node 2 and node 6 so VerifyShareOpening passes range checks
	// while Shamir + AES-GCM subset fallback isolates both Byzantine nodes cleanly.
	var shares []DecryptionShare
	for i := 0; i < DefaultTotal; i++ {
		ds, err := nodes[i].PartialDecrypt(backend, committee, env)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 || i == 5 {
			ds.Elements[0] = (ds.Elements[0] + 77) % ShamirPrime
		}
		shares = append(shares, *ds)
	}

	got, rejected, err := AggregateDecrypt(backend, committee, env, shares)
	if err != nil {
		t.Fatalf("AggregateDecrypt subset fallback failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, msg)
	}
	if len(rejected) != 2 || rejected[0] != 2 || rejected[1] != 6 {
		t.Fatalf("expected nodes [2 6] rejected, got %v", rejected)
	}
}

func TestSidecarBackendHTTPContract(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	delegate := &InsecureMockBackend{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(SidecarHealth{
				Status: "ok",
				Engine: "httptest-plonky3-contract",
				Ready:  true,
			})
		case "/v1/seal_and_prove":
			var req sealAndProveRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var digest [32]byte
			copy(digest[:], mustHex(t, req.TranscriptHex))
			shares := make([]ShareFp, len(req.Shares))
			for i, s := range req.Shares {
				shares[i] = ShareFp{X: s.X, Y: s.Y}
			}
			pkgs, proof, err := delegate.SealAndProve(committee, shares, digest)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(sealAndProveResponse{
				KeyPackages: toSidecarPackages(pkgs),
				ZKProofB64:  mustB64Enc(proof),
			})
		case "/v1/verify_proof":
			var req verifyProofRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var digest [32]byte
			copy(digest[:], mustHex(t, req.TranscriptHex))
			pkgs := make([]NodeCipherPackage, len(req.KeyPackages))
			for i, p := range req.KeyPackages {
				decoded, err := fromSidecarPackage(p)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				pkgs[i] = decoded
			}
			proof := mustB64Dec(t, req.ZKProofB64)
			err := delegate.VerifyProof(committee, pkgs, proof, digest)
			resp := verifyProofResponse{Valid: err == nil}
			if err != nil {
				resp.Reason = err.Error()
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/v1/partial_decrypt":
			var req partialDecryptRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			pkg, err := fromSidecarPackage(req.KeyPackage)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ds, err := delegate.PartialDecrypt(nodes[req.NodeID-1], committee, pkg)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(partialDecryptResponse{
				NodeID:     ds.NodeID,
				Elements:   ds.Elements,
				OpeningB64: mustB64Enc(ds.Opening),
			})
		case "/v1/verify_share":
			var req verifyShareRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			pkg, err := fromSidecarPackage(req.KeyPackage)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			err = delegate.VerifyShareOpening(committee, pkg, DecryptionShare{
				NodeID:   req.Share.NodeID,
				Elements: req.Share.Elements,
				Opening:  mustB64Dec(t, req.Share.OpeningB64),
			})
			resp := verifyProofResponse{Valid: err == nil}
			if err != nil {
				resp.Reason = err.Error()
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	})

	sb, err := NewSidecarBackend("http://sidecar.local")
	if err != nil {
		t.Fatal(err)
	}
	sb.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
	health, err := sb.Health()
	if err != nil || !health.Ready {
		t.Fatalf("unexpected health response: %+v, err=%v", health, err)
	}

	msg := []byte("sidecar-http-contract-payload")
	env, err := Encrypt(sb, committee, msg)
	if err != nil {
		t.Fatalf("Encrypt via SidecarBackend: %v", err)
	}
	var shares []DecryptionShare
	for i := 0; i < DefaultThreshold; i++ {
		ds, err := nodes[i].PartialDecrypt(sb, committee, env)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, *ds)
	}
	got, rejected, err := AggregateDecrypt(sb, committee, env, shares)
	if err != nil || len(rejected) != 0 || !bytes.Equal(got, msg) {
		t.Fatalf("AggregateDecrypt via SidecarBackend failed: got=%q rejected=%v err=%v", got, rejected, err)
	}
}

func TestThresholdSigningAndCanonicalFixedQuorum(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	payload := []byte("block-header-or-tx-core-payload")

	badSig, err := nodes[0].SignPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	badSig.Signature[10] ^= 0x80

	sigs := []NodeSignature{*badSig}
	for _, idx := range []int{6, 5, 4, 3, 2, 1} { // 6 valid + 1 bad
		s, err := nodes[idx].SignPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, *s)
	}

	ts, rejected, err := AggregateSignatures(committee, payload, sigs)
	if err != nil {
		t.Fatalf("AggregateSignatures: %v", err)
	}
	if len(rejected) != 1 || rejected[0] != 1 {
		t.Fatalf("expected forged signature from node 1 rejected, got %v", rejected)
	}
	if len(ts.Signatures) != DefaultThreshold || len(ts.Bytes()) != 12156 {
		t.Fatalf("expected canonical 5/7 signature size 12156, got count=%d bytes=%d", len(ts.Signatures), len(ts.Bytes()))
	}
	if err := VerifyThresholdSignature(committee, payload, ts); err != nil {
		t.Fatalf("VerifyThresholdSignature: %v", err)
	}

	unsorted := ThresholdSignature{
		CommitteeID: ts.CommitteeID,
		Signatures:  []NodeSignature{ts.Signatures[1], ts.Signatures[0], ts.Signatures[2], ts.Signatures[3], ts.Signatures[4]},
	}
	if err := VerifyThresholdSignature(committee, payload, &unsorted); err == nil {
		t.Fatal("expected VerifyThresholdSignature to reject unsorted signatures")
	}

	extra := ThresholdSignature{
		CommitteeID: ts.CommitteeID,
		Signatures:  append(append([]NodeSignature(nil), ts.Signatures...), sigs[1]),
	}
	if err := VerifyThresholdSignature(committee, payload, &extra); err == nil {
		t.Fatal("expected VerifyThresholdSignature to reject > Threshold signatures")
	}

	if err := VerifyThresholdSignature(committee, []byte("tampered"), ts); err == nil {
		t.Fatal("expected verification failure on tampered payload")
	}
}
