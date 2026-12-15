package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/crypto/sha3"
)

const (
	DefaultThreshold  = 5
	DefaultTotal      = 7
	DefaultModuleRank = 3 // NIST Level 3 rank (>=3 defends against rank-exponential lattice attacks)
	MaxPayloadBytes   = 128 * 1024
	AESKeySize        = 32
	SaltSize          = 16
	SignContext       = "pqc-tpke-v1"
)

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// NodePublicIdentity bundles a node's decoupled KEM/MLWE (encryption) and DSA (signing) public keys.
type NodePublicIdentity struct {
	ID     int
	KEMPK  [mlkem768.PublicKeySize]byte
	MLWEPK []byte // Optional 1664-byte Module-LWE(k=4, d=256, q=7681) public key for Plonky3 sidecar
	DSAPK  [mldsa44.PublicKeySize]byte
}

// Fingerprint returns the 32-byte SHA3-256 identity hash of the node's composite public key.
func (n NodePublicIdentity) Fingerprint() [32]byte {
	h := sha3.New256()
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], uint32(n.ID))
	h.Write([]byte("node-id-v1"))
	h.Write(idBuf[:])
	h.Write(n.KEMPK[:])
	h.Write(n.DSAPK[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Node represents a committee member holding a single 32-byte master seed
// from which isolated encryption and ML-DSA-44 signing keypairs are deterministically derived.
type Node struct {
	ID         int
	MasterSeed [32]byte
	kemSeed    [mlkem768.KeySeedSize]byte
	kemPK      *mlkem768.PublicKey
	kemSK      *mlkem768.PrivateKey
	dsaPK      *mldsa44.PublicKey
	dsaSK      *mldsa44.PrivateKey
}

// NewNodeFromSeed deterministically derives isolated encryption and ML-DSA-44 signing keypairs
// from a single 32-byte master seed using domain-separated SHAKE256.
func NewNodeFromSeed(id int, masterSeed [32]byte) (*Node, error) {
	if id < 1 || id > 255 {
		return nil, fmt.Errorf("node ID must be in 1..255, got %d", id)
	}

	var kemSeed [mlkem768.KeySeedSize]byte
	xof1 := sha3.NewShake256()
	_, _ = xof1.Write([]byte("pqc-tpke/mlwe-kem-seed-v1"))
	_, _ = xof1.Write(masterSeed[:])
	_, _ = xof1.Read(kemSeed[:])
	kemPK, kemSK := mlkem768.NewKeyFromSeed(kemSeed[:])

	var dsaSeed [mldsa44.SeedSize]byte
	xof2 := sha3.NewShake256()
	_, _ = xof2.Write([]byte("pqc-tpke/mldsa44-seed-v1"))
	_, _ = xof2.Write(masterSeed[:])
	_, _ = xof2.Read(dsaSeed[:])
	dsaPK, dsaSK := mldsa44.NewKeyFromSeed(&dsaSeed)

	return &Node{
		ID:         id,
		MasterSeed: masterSeed,
		kemSeed:    kemSeed,
		kemPK:      kemPK,
		kemSK:      kemSK,
		dsaPK:      dsaPK,
		dsaSK:      dsaSK,
	}, nil
}

// KEMSeed returns only the domain-separated decryption seed, keeping the ML-DSA signing seed isolated.
func (n *Node) KEMSeed() [mlkem768.KeySeedSize]byte {
	return n.kemSeed
}

// GenerateRandomNode creates a committee member with a fresh random 32-byte master seed.
func GenerateRandomNode(id int) (*Node, error) {
	var seed [32]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, err
	}
	return NewNodeFromSeed(id, seed)
}

// PublicIdentity exports the node's public keys.
func (n *Node) PublicIdentity() NodePublicIdentity {
	var pub NodePublicIdentity
	pub.ID = n.ID
	n.kemPK.Pack(pub.KEMPK[:])
	n.dsaPK.Pack(&pub.DSAPK)
	return pub
}

// CommitteePublicKey holds the committee parameters, high-rank Module-LWE setting, and member keys.
type CommitteePublicKey struct {
	Threshold  int
	Total      int
	ModuleRank int
	Nodes      []NodePublicIdentity
}

// NewCommitteePublicKey builds and validates a committee public key bundle with DefaultModuleRank.
func NewCommitteePublicKey(threshold int, nodes []NodePublicIdentity) (*CommitteePublicKey, error) {
	return NewCommitteePublicKeyWithRank(threshold, DefaultModuleRank, nodes)
}

// NewCommitteePublicKeyWithRank validates threshold (2 <= t <= n <= 255), sequential node IDs (1..n),
// high ModuleRank (>= 3 to defend against rank-exponential structured lattice attacks), and public keys.
func NewCommitteePublicKeyWithRank(threshold, moduleRank int, nodes []NodePublicIdentity) (*CommitteePublicKey, error) {
	total := len(nodes)
	if threshold < 2 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid threshold (%d, %d)", threshold, total)
	}
	if moduleRank < 3 {
		return nil, fmt.Errorf("module rank must be >= 3 for high-rank Module-LWE protection, got %d", moduleRank)
	}

	sorted := make([]NodePublicIdentity, total)
	copy(sorted, nodes)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	for i, node := range sorted {
		if node.ID != i+1 {
			return nil, fmt.Errorf("expected sequential node ID %d, got %d", i+1, node.ID)
		}
		var kemPK mlkem768.PublicKey
		if err := kemPK.Unpack(node.KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid KEM/MLWE public key for node %d: %w", node.ID, err)
		}
		var dsaPK mldsa44.PublicKey
		if err := dsaPK.UnmarshalBinary(node.DSAPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-DSA public key for node %d: %w", node.ID, err)
		}
	}

	return &CommitteePublicKey{
		Threshold:  threshold,
		Total:      total,
		ModuleRank: moduleRank,
		Nodes:      sorted,
	}, nil
}

// CommitteeID returns a 32-byte digest uniquely identifying the committee, threshold, and ModuleRank.
func (c *CommitteePublicKey) CommitteeID() [32]byte {
	h := sha3.New256()
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(c.Threshold))
	binary.BigEndian.PutUint32(buf[4:8], uint32(c.Total))
	binary.BigEndian.PutUint32(buf[8:12], uint32(c.ModuleRank))
	h.Write([]byte("committee-id-v1"))
	h.Write(buf[:])
	for _, n := range c.Nodes {
		fp := n.Fingerprint()
		h.Write(fp[:])
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// KEMKeyBundleBytes returns the total byte size of all member KEM/MLWE public keys.
func (c *CommitteePublicKey) KEMKeyBundleBytes() int {
	if len(c.Nodes) > 0 && len(c.Nodes[0].MLWEPK) > 0 {
		total := 0
		for _, n := range c.Nodes {
			total += len(n.MLWEPK)
		}
		return total
	}
	return len(c.Nodes) * mlkem768.PublicKeySize
}

// DSAKeyBundleBytes returns the total byte size of all ML-DSA-44 public keys.
func (c *CommitteePublicKey) DSAKeyBundleBytes() int {
	return len(c.Nodes) * mldsa44.PublicKeySize
}

// NodeCipherPackage contains one node's encrypted F_65537 Shamir share package and commitment.
type NodeCipherPackage struct {
	NodeID        int
	KEMCiphertext []byte
	MaskedShare   []byte
	ShareCommit   [32]byte
}

// EncryptedEnvelope stores 1 AES-256-GCM ciphertext, n encapsulated share packages,
// and the Fiat-Shamir bound NIZK proof (pi) verifying share consistency prior to decryption.
type EncryptedEnvelope struct {
	CommitteeID [32]byte
	ModuleRank  int
	Nonce       [12]byte
	Ciphertext  []byte
	KeyPackages []NodeCipherPackage
	ZKProof     []byte
}

// HeaderSizeBytes returns the total size of the threshold key-encapsulation and proof header.
func (e *EncryptedEnvelope) HeaderSizeBytes() int {
	size := 32 + 4 + len(e.Nonce) + len(e.ZKProof)
	for _, p := range e.KeyPackages {
		size += 4 + len(p.KEMCiphertext) + len(p.MaskedShare) + len(p.ShareCommit)
	}
	return size
}

// DecryptionShare holds one node's decrypted F_65537 share elements and commitment opening.
type DecryptionShare struct {
	NodeID   int
	Elements []uint32
	Opening  []byte
}

// ComputeCiphertextDigest binds CommitteeID, Nonce, and AES-256-GCM Ciphertext into the
// NIZK Fiat-Shamir transcript so ciphertext swapping or IND-CPA malleability is prevented.
func ComputeCiphertextDigest(committeeID [32]byte, nonce [12]byte, ciphertext []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("pqc-tpke/aes-ct-v1"))
	h.Write(committeeID[:])
	h.Write(nonce[:])
	h.Write(ciphertext)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func newGCM(aesKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt generates a 32-byte AES-256 key, encrypts plaintext once with AES-256-GCM,
// splits the AES key over F_65537 via (t, n) Shamir, and invokes backend.SealAndProve
// with Fiat-Shamir binding over the AES ciphertext digest.
func Encrypt(backend VerifiableKEMBackend, committee *CommitteePublicKey, plaintext []byte) (*EncryptedEnvelope, error) {
	if backend == nil {
		return nil, errors.New("nil verifiable KEM backend")
	}
	if committee == nil {
		return nil, errors.New("nil committee public key")
	}
	if len(plaintext) > MaxPayloadBytes {
		return nil, fmt.Errorf("plaintext size %d exceeds max allowed %d bytes", len(plaintext), MaxPayloadBytes)
	}

	var aesKey [AESKeySize]byte
	defer zeroBytes(aesKey[:])
	if _, err := io.ReadFull(rand.Reader, aesKey[:]); err != nil {
		return nil, err
	}

	committeeID := committee.CommitteeID()

	gcm, err := newGCM(aesKey[:])
	if err != nil {
		return nil, err
	}

	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce[:], plaintext, committeeID[:])

	shares, err := SplitShamirFp(aesKey[:], committee.Threshold, committee.Total)
	if err != nil {
		return nil, err
	}

	ctDigest := ComputeCiphertextDigest(committeeID, nonce, ciphertext)
	pkgs, proof, err := backend.SealAndProve(committee, shares, ctDigest)
	if err != nil {
		return nil, fmt.Errorf("verifiable seal failed: %w", err)
	}

	return &EncryptedEnvelope{
		CommitteeID: committeeID,
		ModuleRank:  committee.ModuleRank,
		Nonce:       nonce,
		Ciphertext:  ciphertext,
		KeyPackages: pkgs,
		ZKProof:     proof,
	}, nil
}

func validateEnvelopeStructure(committee *CommitteePublicKey, env *EncryptedEnvelope) (map[int]NodeCipherPackage, error) {
	if committee == nil {
		return nil, errors.New("nil committee public key")
	}
	if env == nil {
		return nil, errors.New("nil encrypted envelope")
	}
	if committee.CommitteeID() != env.CommitteeID {
		return nil, errors.New("committee ID mismatch")
	}
	if env.ModuleRank != committee.ModuleRank {
		return nil, fmt.Errorf("module rank mismatch: got %d, want %d", env.ModuleRank, committee.ModuleRank)
	}
	if len(env.ZKProof) == 0 {
		return nil, errors.New("missing NIZK proof")
	}
	if len(env.KeyPackages) != committee.Total {
		return nil, fmt.Errorf("invalid key package count: got %d, want %d", len(env.KeyPackages), committee.Total)
	}

	pkgByID := make(map[int]NodeCipherPackage, committee.Total)
	for i, p := range env.KeyPackages {
		expectedID := committee.Nodes[i].ID
		if p.NodeID != expectedID {
			return nil, fmt.Errorf("malformed key package at index %d: got node ID %d, want %d", i, p.NodeID, expectedID)
		}
		pkgByID[p.NodeID] = p
	}
	return pkgByID, nil
}

func verifyEnvelopeAndIndex(backend VerifiableKEMBackend, committee *CommitteePublicKey, env *EncryptedEnvelope) (map[int]NodeCipherPackage, error) {
	if backend == nil {
		return nil, errors.New("nil verifiable KEM backend")
	}
	pkgByID, err := validateEnvelopeStructure(committee, env)
	if err != nil {
		return nil, err
	}
	ctDigest := ComputeCiphertextDigest(env.CommitteeID, env.Nonce, env.Ciphertext)
	if err := backend.VerifyProof(committee, env.KeyPackages, env.ZKProof, ctDigest); err != nil {
		return nil, err
	}
	return pkgByID, nil
}

// VerifyEnvelope performs public pre-decryption verification (no private keys required).
// It checks structural integrity, recomputes the AES ciphertext transcript digest, and
// verifies the NIZK proof so split-view or tampered envelopes are rejected before decryption.
func VerifyEnvelope(backend VerifiableKEMBackend, committee *CommitteePublicKey, env *EncryptedEnvelope) error {
	_, err := verifyEnvelopeAndIndex(backend, committee, env)
	return err
}

// PartialDecrypt runs locally on a single committee node.
// It refuses to touch the node's private key unless VerifyEnvelope passes first,
// and locally validates the recovered share opening before broadcasting.
func (n *Node) PartialDecrypt(backend VerifiableKEMBackend, committee *CommitteePublicKey, env *EncryptedEnvelope) (*DecryptionShare, error) {
	pkgByID, err := verifyEnvelopeAndIndex(backend, committee, env)
	if err != nil {
		return nil, fmt.Errorf("pre-decryption verification failed: %w", err)
	}

	pkg, ok := pkgByID[n.ID]
	if !ok {
		return nil, fmt.Errorf("no cipher package found for node %d", n.ID)
	}

	ds, err := backend.PartialDecrypt(n, committee, pkg)
	if err != nil {
		return nil, err
	}
	if err := backend.VerifyShareOpening(committee, pkg, *ds); err != nil {
		return nil, fmt.Errorf("local share commitment check failed: %w", err)
	}
	return ds, nil
}

// AggregateDecrypt runs public envelope verification first, validates partial decryption shares
// against their algebraic/hash commitments to reject cheaters in O(1), reconstructs the
// 32-byte AES key via F_65537 Shamir interpolation, and decrypts the AES-256-GCM payload.
func AggregateDecrypt(backend VerifiableKEMBackend, committee *CommitteePublicKey, env *EncryptedEnvelope, resp []DecryptionShare) ([]byte, []int, error) {
	pkgByID, err := verifyEnvelopeAndIndex(backend, committee, env)
	if err != nil {
		return nil, nil, fmt.Errorf("envelope verification failed: %w", err)
	}

	seen := make(map[int]bool, len(resp))
	var validShares []ShareFp
	var rejected []int

	for _, ds := range resp {
		if seen[ds.NodeID] {
			continue
		}
		seen[ds.NodeID] = true

		pkg, ok := pkgByID[ds.NodeID]
		if !ok {
			rejected = append(rejected, ds.NodeID)
			continue
		}

		if err := backend.VerifyShareOpening(committee, pkg, ds); err != nil {
			rejected = append(rejected, ds.NodeID)
			continue
		}

		elemsCopy := make([]uint32, len(ds.Elements))
		copy(elemsCopy, ds.Elements)
		validShares = append(validShares, ShareFp{
			X: uint32(ds.NodeID),
			Y: elemsCopy,
		})
	}

	if len(validShares) < committee.Threshold {
		return nil, rejected, fmt.Errorf("not enough valid decryption shares: got %d, need %d", len(validShares), committee.Threshold)
	}

	plaintext, err := tryDecryptWithSubsetFallback(env, committee.Threshold, validShares, &rejected)
	if err != nil {
		return nil, rejected, err
	}
	return plaintext, rejected, nil
}

func tryDecryptWithSubsetFallback(env *EncryptedEnvelope, threshold int, validShares []ShareFp, rejected *[]int) ([]byte, error) {
	trySubset := func(subset []ShareFp) ([]byte, error) {
		aesKey, err := CombineShamirFp(subset, threshold, AESKeySize)
		if err != nil {
			return nil, err
		}
		defer zeroBytes(aesKey)

		gcm, err := newGCM(aesKey)
		if err != nil {
			return nil, err
		}
		return gcm.Open(nil, env.Nonce[:], env.Ciphertext, env.CommitteeID[:])
	}

	if plaintext, err := trySubset(validShares); err == nil {
		return plaintext, nil
	} else if len(validShares) <= threshold {
		return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
	}

	// Byzantine decryptor fallback: search C(m, threshold) subsets using AES-256-GCM tag authentication.
	n := len(validShares)
	indices := make([]int, threshold)
	subset := make([]ShareFp, threshold)
	var winningSubset []ShareFp
	var winningPlaintext []byte

	var search func(start, depth int) bool
	search = func(start, depth int) bool {
		if depth == threshold {
			for i, idx := range indices {
				subset[i] = validShares[idx]
			}
			pt, err := trySubset(subset)
			if err == nil {
				winningPlaintext = pt
				winningSubset = append([]ShareFp(nil), subset...)
				return true
			}
			return false
		}
		for i := start; i <= n-(threshold-depth); i++ {
			indices[depth] = i
			if search(i+1, depth+1) {
				return true
			}
		}
		return false
	}

	if !search(0, 0) {
		return nil, errors.New("AES-GCM authentication failed across all threshold share subsets")
	}

	// Identify which shares outside winningSubset conflict with the authenticated degree-(t-1) polynomial.
	winSet := make(map[uint32]bool, len(winningSubset))
	for _, s := range winningSubset {
		winSet[s.X] = true
	}
	for _, candidate := range validShares {
		if winSet[candidate.X] {
			continue
		}
		check := make([]ShareFp, 0, len(winningSubset)+1)
		check = append(check, winningSubset...)
		check = append(check, candidate)
		if err := VerifySharesConsistentFp(check, threshold); err != nil {
			*rejected = append(*rejected, int(candidate.X))
		}
	}
	return winningPlaintext, nil
}

// CorePayloadHash is an optional application-layer helper that computes a Witness-Separated
// digest over business data only (not embedded in SignPayload or ThresholdSignature).
// Different 5/7 signing subsets will never alter this hash.
func CorePayloadHash(payload []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("core-payload-v1"))
	h.Write(payload)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// NodeSignature holds one member's deterministic ML-DSA-44 signature.
type NodeSignature struct {
	NodeID    int
	Signature [mldsa44.SignatureSize]byte
}

// ThresholdSignature is a canonical, witness-separated threshold signature bundle.
type ThresholdSignature struct {
	CommitteeID [32]byte
	Signatures  []NodeSignature
}

// Bytes returns the deterministic canonical encoding of the threshold signature.
func (ts *ThresholdSignature) Bytes() []byte {
	buf := make([]byte, 32+4+len(ts.Signatures)*(4+mldsa44.SignatureSize))
	copy(buf[:32], ts.CommitteeID[:])
	binary.BigEndian.PutUint32(buf[32:36], uint32(len(ts.Signatures)))
	off := 36
	for _, s := range ts.Signatures {
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(s.NodeID))
		copy(buf[off+4:off+4+mldsa44.SignatureSize], s.Signature[:])
		off += 4 + mldsa44.SignatureSize
	}
	return buf
}

// SignPayload produces a deterministic (non-randomized) ML-DSA-44 signature on payload.
func (n *Node) SignPayload(payload []byte) (*NodeSignature, error) {
	var sig NodeSignature
	sig.NodeID = n.ID
	if err := mldsa44.SignTo(n.dsaSK, payload, []byte(SignContext), false, sig.Signature[:]); err != nil {
		return nil, err
	}
	return &sig, nil
}

func unpackCommitteeDSAPublicKeys(committee *CommitteePublicKey) (map[int]*mldsa44.PublicKey, error) {
	if committee == nil {
		return nil, errors.New("nil committee public key")
	}
	pkByID := make(map[int]*mldsa44.PublicKey, len(committee.Nodes))
	for _, nodePub := range committee.Nodes {
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(nodePub.DSAPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-DSA public key for node %d: %w", nodePub.ID, err)
		}
		pkByID[nodePub.ID] = &pk
	}
	return pkByID, nil
}

// AggregateSignatures verifies incoming node signatures, filters invalid/duplicate ones,
// sorts valid signatures canonically by NodeID ascending, and keeps strictly the lowest
// Threshold signatures so the resulting ThresholdSignature has a canonical fixed size.
func AggregateSignatures(committee *CommitteePublicKey, payload []byte, sigs []NodeSignature) (*ThresholdSignature, []int, error) {
	pkByID, err := unpackCommitteeDSAPublicKeys(committee)
	if err != nil {
		return nil, nil, err
	}

	seen := make(map[int]bool, len(sigs))
	var valid []NodeSignature
	var rejected []int

	for _, s := range sigs {
		if seen[s.NodeID] {
			continue
		}
		seen[s.NodeID] = true

		pk, ok := pkByID[s.NodeID]
		if !ok || !mldsa44.Verify(pk, payload, []byte(SignContext), s.Signature[:]) {
			rejected = append(rejected, s.NodeID)
			continue
		}
		valid = append(valid, s)
	}

	if len(valid) < committee.Threshold {
		return nil, rejected, fmt.Errorf("insufficient valid signatures: got %d, need %d", len(valid), committee.Threshold)
	}

	sort.Slice(valid, func(i, j int) bool { return valid[i].NodeID < valid[j].NodeID })
	valid = valid[:committee.Threshold]

	return &ThresholdSignature{
		CommitteeID: committee.CommitteeID(),
		Signatures:  valid,
	}, rejected, nil
}

// VerifyThresholdSignature enforces committee match, canonical ascending NodeIDs (no duplicates),
// exact threshold count == t, and ML-DSA-44 signature verification for each signer.
func VerifyThresholdSignature(committee *CommitteePublicKey, payload []byte, ts *ThresholdSignature) error {
	if committee == nil || ts == nil {
		return errors.New("nil committee or threshold signature")
	}
	if committee.CommitteeID() != ts.CommitteeID {
		return errors.New("committee ID mismatch")
	}
	if len(ts.Signatures) != committee.Threshold {
		return fmt.Errorf("invalid signature count: got %d, want %d", len(ts.Signatures), committee.Threshold)
	}

	pkByID, err := unpackCommitteeDSAPublicKeys(committee)
	if err != nil {
		return err
	}

	prevID := 0
	for _, s := range ts.Signatures {
		if s.NodeID <= prevID {
			return fmt.Errorf("signatures not canonically ordered or duplicate node ID %d", s.NodeID)
		}
		prevID = s.NodeID

		pk, ok := pkByID[s.NodeID]
		if !ok {
			return fmt.Errorf("unknown committee node ID %d", s.NodeID)
		}
		if !mldsa44.Verify(pk, payload, []byte(SignContext), s.Signature[:]) {
			return fmt.Errorf("invalid ML-DSA-44 signature from node %d", s.NodeID)
		}
	}
	return nil
}

// VerifyDeterministicWitnessEqual checks byte-level equality of two canonical threshold signatures.
func VerifyDeterministicWitnessEqual(a, b *ThresholdSignature) bool {
	return bytes.Equal(a.Bytes(), b.Bytes())
}
