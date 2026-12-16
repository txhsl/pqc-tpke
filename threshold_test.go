package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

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
	committee, err := NewCommitteePublicKey(DefaultThreshold, pubs)
	if err != nil {
		t.Fatalf("NewCommitteePublicKey: %v", err)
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
		t.Fatal("expected deterministic ML-KEM and ML-DSA public keys")
	}
}

func TestShamirAll5Of7Subsets(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	shares, err := SplitShamir(secret, 5, 7)
	if err != nil {
		t.Fatal(err)
	}

	// Test every C(7,5) = 21 subset of size 5.
	count := 0
	for a := 0; a < 7; a++ {
		for b := a + 1; b < 7; b++ {
			var subset []Share
			for i := 0; i < 7; i++ {
				if i != a && i != b {
					subset = append(subset, shares[i])
				}
			}
			got, err := CombineShamir(subset, 5)
			if err != nil {
				t.Fatalf("CombineShamir failed: %v", err)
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

	// Verify 4 shares fail.
	if _, err := CombineShamir(shares[:4], 5); err == nil {
		t.Fatal("expected error with only 4 shares")
	}
}

func TestThresholdEncryptDecryptWithCheaterDetection(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	msg := []byte("post-quantum threshold encryption test payload")

	env, err := Encrypt(committee, msg)
	if err != nil {
		t.Fatal(err)
	}

	// Insufficient shares (4 honest) must fail.
	var fourShares []DecryptionShare
	for i := 0; i < 4; i++ {
		ds, err := nodes[i].PartialDecrypt(env)
		if err != nil {
			t.Fatal(err)
		}
		fourShares = append(fourShares, *ds)
	}
	if _, _, err := AggregateDecrypt(committee, env, fourShares); err == nil {
		t.Fatal("expected failure when only 4 shares provided")
	}

	// 1 forged share + 5 honest shares must detect the cheater and recover plaintext.
	badShare, err := nodes[0].PartialDecrypt(env)
	if err != nil {
		t.Fatal(err)
	}
	badShare.Share[5] ^= 0x01

	shares := []DecryptionShare{*badShare}
	for i := 2; i < 7; i++ { // nodes 3..7
		ds, err := nodes[i].PartialDecrypt(env)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, *ds)
	}

	got, rejected, err := AggregateDecrypt(committee, env, shares)
	if err != nil {
		t.Fatalf("AggregateDecrypt failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, msg)
	}
	if len(rejected) != 1 || rejected[0] != 1 {
		t.Fatalf("expected node 1 rejected, got %v", rejected)
	}

	// Tampering ciphertext must fail GCM authentication.
	env.Ciphertext[0] ^= 0xff
	if _, _, err := AggregateDecrypt(committee, env, shares); err == nil {
		t.Fatal("expected AES-GCM auth failure on tampered ciphertext")
	}
}

func TestThresholdSigningAndCanonicalVerification(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	payload := []byte("block-header-or-tx-core-payload")

	// Sign in reverse order with 5 nodes + 1 forged signature.
	badSig, err := nodes[0].SignPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	badSig.Signature[10] ^= 0x80

	sigs := []NodeSignature{*badSig}
	for _, idx := range []int{6, 5, 4, 3, 2} {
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
	if err := VerifyThresholdSignature(committee, payload, ts); err != nil {
		t.Fatalf("VerifyThresholdSignature: %v", err)
	}

	// Duplicate or unsorted signatures must be rejected by VerifyThresholdSignature.
	unsorted := ThresholdSignature{
		CommitteeID: ts.CommitteeID,
		Signatures:  []NodeSignature{ts.Signatures[1], ts.Signatures[0], ts.Signatures[2], ts.Signatures[3], ts.Signatures[4]},
	}
	if err := VerifyThresholdSignature(committee, payload, &unsorted); err == nil {
		t.Fatal("expected VerifyThresholdSignature to reject unsorted signatures")
	}

	// Deterministic re-signing by same subset produces identical canonical bytes.
	var sigsRepeat []NodeSignature
	for _, idx := range []int{2, 4, 6, 3, 5} {
		s, err := nodes[idx].SignPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		sigsRepeat = append(sigsRepeat, *s)
	}
	tsRepeat, _, err := AggregateSignatures(committee, payload, sigsRepeat)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyDeterministicWitnessEqual(ts, tsRepeat) {
		t.Fatal("expected deterministic canonical signature bytes for same subset")
	}

	// Wrong payload must fail verification.
	if err := VerifyThresholdSignature(committee, []byte("tampered"), ts); err == nil {
		t.Fatal("expected verification failure on tampered payload")
	}
}

func TestNewCommitteePublicKeyRejectsMalformedKEMPK(t *testing.T) {
	_, committee := setupTestCommittee(t)
	badNodes := make([]NodePublicIdentity, len(committee.Nodes))
	copy(badNodes, committee.Nodes)
	// Fill ML-KEM-512 public key with 0xff so 12-bit coefficients exceed q=3329.
	for i := range badNodes[2].KEMPK {
		badNodes[2].KEMPK[i] = 0xff
	}
	if _, err := NewCommitteePublicKey(DefaultThreshold, badNodes); err == nil {
		t.Fatal("expected NewCommitteePublicKey to reject unnormalized ML-KEM-512 public key")
	}
}

func TestAggregateDecryptRejectsMalformedEnvelope(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	env, err := Encrypt(committee, []byte("structural integrity test"))
	if err != nil {
		t.Fatal(err)
	}

	var shares []DecryptionShare
	for i := 0; i < DefaultThreshold; i++ {
		ds, err := nodes[i].PartialDecrypt(env)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, *ds)
	}

	// 1. Wrong KeyPackages count.
	shortEnv := *env
	shortEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages[:DefaultTotal-1]...)
	if _, _, err := AggregateDecrypt(committee, &shortEnv, shares); err == nil {
		t.Fatal("expected error when KeyPackages count != committee.Total")
	}

	// 2. Duplicate NodeID inside KeyPackages (still length 7).
	dupEnv := *env
	dupEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages...)
	dupEnv.KeyPackages[1] = dupEnv.KeyPackages[0]
	if _, _, err := AggregateDecrypt(committee, &dupEnv, shares); err == nil {
		t.Fatal("expected error on duplicate NodeID in KeyPackages")
	}
	if _, err := nodes[0].PartialDecrypt(&dupEnv); err == nil {
		t.Fatal("expected PartialDecrypt to reject duplicate NodeID package")
	}

	// 3. Out-of-order KeyPackages.
	swappedEnv := *env
	swappedEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages...)
	swappedEnv.KeyPackages[0], swappedEnv.KeyPackages[1] = swappedEnv.KeyPackages[1], swappedEnv.KeyPackages[0]
	if _, _, err := AggregateDecrypt(committee, &swappedEnv, shares); err == nil {
		t.Fatal("expected error on out-of-order KeyPackages")
	}

	// 4. Unknown NodeID inside KeyPackages.
	unknownEnv := *env
	unknownEnv.KeyPackages = append([]NodeCipherPackage(nil), env.KeyPackages...)
	unknownEnv.KeyPackages[6].NodeID = 99
	if _, _, err := AggregateDecrypt(committee, &unknownEnv, shares); err == nil {
		t.Fatal("expected error on unknown NodeID in KeyPackages")
	}
}

func TestThresholdSigningCanonicalFixedQuorum(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	payload := []byte("canonical-quorum-payload")

	// Submit all 7 valid signatures in reverse order.
	var allSigs []NodeSignature
	for i := DefaultTotal - 1; i >= 0; i-- {
		s, err := nodes[i].SignPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		allSigs = append(allSigs, *s)
	}

	ts, rejected, err := AggregateSignatures(committee, payload, allSigs)
	if err != nil {
		t.Fatalf("AggregateSignatures: %v", err)
	}
	if len(rejected) != 0 {
		t.Fatalf("expected 0 rejected signatures, got %v", rejected)
	}
	if len(ts.Signatures) != DefaultThreshold {
		t.Fatalf("expected exactly %d canonical signatures, got %d", DefaultThreshold, len(ts.Signatures))
	}
	for i, s := range ts.Signatures {
		if s.NodeID != i+1 {
			t.Fatalf("expected lowest sorted NodeID %d at index %d, got %d", i+1, i, s.NodeID)
		}
	}
	if len(ts.Bytes()) != 12156 {
		t.Fatalf("expected canonical 5/7 signature byte size 12156, got %d", len(ts.Bytes()))
	}
	if err := VerifyThresholdSignature(committee, payload, ts); err != nil {
		t.Fatalf("VerifyThresholdSignature: %v", err)
	}

	// VerifyThresholdSignature must reject > Threshold signatures.
	extra := ThresholdSignature{
		CommitteeID: ts.CommitteeID,
		Signatures:  append(append([]NodeSignature(nil), ts.Signatures...), allSigs[0]), // Node 7
	}
	if err := VerifyThresholdSignature(committee, payload, &extra); err == nil {
		t.Fatal("expected VerifyThresholdSignature to reject > Threshold signatures")
	}
}

func TestMPCitHVE_EncryptVerifyDecryptWithCheaterDetection(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	plaintext := []byte("Verifiable encryption payload via MPCitH-VE + ML-KEM-512!")

	env, err := EncryptVerifiable(committee, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}

	if _, err := VerifyEnvelopeProof(committee, env); err != nil {
		t.Fatalf("VerifyEnvelopeProof on honest envelope failed: %v", err)
	}

	// Early interception: tampering any field in the verifiable envelope must fail BEFORE decryption.
	badCT := *env
	badCT.RepProofs = env.RepProofs
	badCT.RepProofs[0].UnopenedPackages = append([]NodeCipherPackage(nil), env.RepProofs[0].UnopenedPackages...)
	badCT.RepProofs[0].UnopenedPackages[2].KEMCT[0] ^= 0xff
	if _, err := VerifyEnvelopeProof(committee, &badCT); err == nil {
		t.Fatal("expected VerifyEnvelopeProof to reject tampered KEMCT")
	}

	badMask := *env
	badMask.RepProofs = env.RepProofs
	badMask.RepProofs[3].UnopenedPackages = append([]NodeCipherPackage(nil), env.RepProofs[3].UnopenedPackages...)
	badMask.RepProofs[3].UnopenedPackages[0].MaskedShare[0] ^= 0x01
	if _, err := VerifyEnvelopeProof(committee, &badMask); err == nil {
		t.Fatal("expected VerifyEnvelopeProof to reject tampered MaskedShare")
	}

	badCom := *env
	badCom.RepProofs = env.RepProofs
	badCom.RepProofs[7].UnopenedPackages = append([]NodeCipherPackage(nil), env.RepProofs[7].UnopenedPackages...)
	badCom.RepProofs[7].UnopenedPackages[4].Commit[0] ^= 0x42
	if _, err := VerifyEnvelopeProof(committee, &badCom); err == nil {
		t.Fatal("expected VerifyEnvelopeProof to reject tampered Commit")
	}

	badCipher := *env
	badCipher.Ciphertext = append([]byte(nil), env.Ciphertext...)
	badCipher.Ciphertext[0] ^= 0x80
	if _, err := VerifyEnvelopeProof(committee, &badCipher); err == nil {
		t.Fatal("expected VerifyEnvelopeProof to reject tampered AES-GCM ciphertext")
	}

	// Decryption-side O(1) cheater detection: Node 2 forges its decryption shares.
	forged, err := nodes[1].PartialDecryptVerifiable(env)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable node 2: %v", err)
	}
	for j := range forged.Shares {
		forged.Shares[j][0] ^= 0xff
	}

	shares := []VerifiableDecryptionShare{*forged}
	for _, idx := range []int{0, 2, 4, 5, 6} {
		ds, err := nodes[idx].PartialDecryptVerifiable(env)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable node %d: %v", idx+1, err)
		}
		shares = append(shares, *ds)
	}

	recovered, rejected, err := AggregateDecryptVerifiable(committee, env, shares)
	if err != nil {
		t.Fatalf("AggregateDecryptVerifiable: %v", err)
	}
	if len(rejected) != 1 || rejected[0] != 2 {
		t.Fatalf("expected node 2 rejected, got %v", rejected)
	}
	if string(recovered) != string(plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", recovered, plaintext)
	}
}

func TestMPCitHVE_SurvivesSingleRepGrinding(t *testing.T) {
	nodes, committee := setupTestCommittee(t)
	plaintext := []byte("5 honest nodes must decrypt even if rep 0 is corrupted for all of them")

	env, err := EncryptVerifiable(committee, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}

	// Simulate a malicious sender who ground 64 Fiat-Shamir hashes to corrupt rep 0
	// for all 5 honest nodes while leaving reps 1..21 intact.
	var shares []VerifiableDecryptionShare
	for _, idx := range []int{0, 2, 4, 5, 6} {
		ds, err := nodes[idx].PartialDecryptVerifiable(env)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable node %d: %v", idx+1, err)
		}
		ds.Shares[0][0] ^= 0x01 // rep 0 fails Commit for every honest node
		shares = append(shares, *ds)
	}

	recovered, rejected, err := AggregateDecryptVerifiable(committee, env, shares)
	if err != nil {
		t.Fatalf("AggregateDecryptVerifiable should recover via rep 1: %v", err)
	}
	if len(rejected) != 0 {
		t.Fatalf("expected no honest nodes falsely rejected, got %v", rejected)
	}
	if string(recovered) != string(plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", recovered, plaintext)
	}
}
