package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/crypto/sha3"
)

const (
	DefaultThreshold = 5
	DefaultTotal     = 7
	AESKeySize             = 32
	SaltSize               = 16
	SignContext            = "pqc-tpke-v1"
	nodeCipherPackageBytes = mlkem512.CiphertextSize + AESKeySize + SaltSize + 32
)

// NodePublicIdentity bundles a node's decoupled KEM (encryption) and DSA (signing) public keys.
type NodePublicIdentity struct {
	ID    int
	KEMPK [mlkem512.PublicKeySize]byte
	DSAPK [mldsa44.PublicKeySize]byte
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
// from which isolated ML-KEM-512 and ML-DSA-44 keypairs are deterministically derived.
type Node struct {
	ID         int
	MasterSeed [32]byte
	kemPK      *mlkem512.PublicKey
	kemSK      *mlkem512.PrivateKey
	dsaPK      *mldsa44.PublicKey
	dsaSK      *mldsa44.PrivateKey
}

// NewNodeFromSeed deterministically derives both ML-KEM-512 and ML-DSA-44 keypairs
// from a single 32-byte master seed using domain-separated SHAKE256.
func NewNodeFromSeed(id int, masterSeed [32]byte) (*Node, error) {
	if id < 1 || id > 255 {
		return nil, fmt.Errorf("node ID must be in 1..255, got %d", id)
	}

	var kemSeed [mlkem512.KeySeedSize]byte
	xof1 := sha3.NewShake256()
	_, _ = xof1.Write([]byte("pqc-tpke/mlkem512-seed"))
	_, _ = xof1.Write(masterSeed[:])
	_, _ = xof1.Read(kemSeed[:])
	kemPK, kemSK := mlkem512.NewKeyFromSeed(kemSeed[:])

	var dsaSeed [mldsa44.SeedSize]byte
	xof2 := sha3.NewShake256()
	_, _ = xof2.Write([]byte("pqc-tpke/mldsa44-seed"))
	_, _ = xof2.Write(masterSeed[:])
	_, _ = xof2.Read(dsaSeed[:])
	dsaPK, dsaSK := mldsa44.NewKeyFromSeed(&dsaSeed)

	return &Node{
		ID:         id,
		MasterSeed: masterSeed,
		kemPK:      kemPK,
		kemSK:      kemSK,
		dsaPK:      dsaPK,
		dsaSK:      dsaSK,
	}, nil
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

// CommitteePublicKey holds the committee parameters and all member public keys.
type CommitteePublicKey struct {
	Threshold int
	Total     int
	Nodes     []NodePublicIdentity
}

// NewCommitteePublicKey builds and validates a committee public key bundle,
// including sequential node IDs and ML-KEM / ML-DSA public key encodings.
func NewCommitteePublicKey(threshold int, nodes []NodePublicIdentity) (*CommitteePublicKey, error) {
	total := len(nodes)
	if threshold < 2 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid threshold (%d, %d)", threshold, total)
	}
	sorted := make([]NodePublicIdentity, total)
	copy(sorted, nodes)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	for i, node := range sorted {
		if node.ID != i+1 {
			return nil, fmt.Errorf("expected sequential node ID %d, got %d", i+1, node.ID)
		}
		var kemPK mlkem512.PublicKey
		if err := kemPK.Unpack(node.KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-KEM public key for node %d: %w", node.ID, err)
		}
		var dsaPK mldsa44.PublicKey
		if err := dsaPK.UnmarshalBinary(node.DSAPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-DSA public key for node %d: %w", node.ID, err)
		}
	}
	return &CommitteePublicKey{
		Threshold: threshold,
		Total:     total,
		Nodes:     sorted,
	}, nil
}

// CommitteeID returns a 32-byte digest uniquely identifying the committee and threshold.
func (c *CommitteePublicKey) CommitteeID() [32]byte {
	h := sha3.New256()
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(c.Threshold))
	binary.BigEndian.PutUint32(buf[4:8], uint32(c.Total))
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

// KEMKeyBundleBytes returns the total byte size of all ML-KEM-512 public keys.
func (c *CommitteePublicKey) KEMKeyBundleBytes() int {
	return len(c.Nodes) * mlkem512.PublicKeySize
}

// DSAKeyBundleBytes returns the total byte size of all ML-DSA-44 public keys.
func (c *CommitteePublicKey) DSAKeyBundleBytes() int {
	return len(c.Nodes) * mldsa44.PublicKeySize
}

// NodeCipherPackage contains one node's ML-KEM ciphertext, masked Shamir share, and commitment.
type NodeCipherPackage struct {
	NodeID      int
	KEMCT       [mlkem512.CiphertextSize]byte
	MaskedShare [AESKeySize + SaltSize]byte
	Commit      [32]byte
}

// EncryptedEnvelope stores 1 AES-256-GCM ciphertext plus n encapsulated key-share packages.
type EncryptedEnvelope struct {
	CommitteeID [32]byte
	Nonce       [12]byte
	Ciphertext  []byte
	KeyPackages []NodeCipherPackage
}

// HeaderSizeBytes returns the total size of the threshold key-encapsulation header.
func (e *EncryptedEnvelope) HeaderSizeBytes() int {
	return 32 + len(e.Nonce) + len(e.KeyPackages)*nodeCipherPackageBytes
}

// DecryptionShare is produced non-interactively by a single committee node.
type DecryptionShare struct {
	NodeID int
	Share  [AESKeySize]byte
	Salt   [SaltSize]byte
}

func computeShareCommit(nodeID int, share []byte, salt []byte) [32]byte {
	h := sha3.New256()
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], uint32(nodeID))
	h.Write([]byte("share-commit-v1"))
	h.Write(idBuf[:])
	h.Write(share)
	h.Write(salt)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computeShareMask(ss []byte) [AESKeySize + SaltSize]byte {
	var mask [AESKeySize + SaltSize]byte
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("share-mask-v1"))
	_, _ = xof.Write(ss)
	_, _ = xof.Read(mask[:])
	return mask
}

func computePolyAAD(committeeID [32]byte, allShares []Share) [32]byte {
	h := sha3.New256()
	h.Write([]byte("poly-aad-v1"))
	h.Write(committeeID[:])
	for _, s := range allShares {
		h.Write([]byte{s.X})
		h.Write(s.Y)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Encrypt generates an AES-256 key, encrypts plaintext once with AES-256-GCM,
// splits the AES key via (t, n) Shamir, and encapsulates each share with ML-KEM-512.
func Encrypt(committee *CommitteePublicKey, plaintext []byte) (*EncryptedEnvelope, error) {
	if committee == nil {
		return nil, errors.New("nil committee public key")
	}
	var aesKey [AESKeySize]byte
	if _, err := io.ReadFull(rand.Reader, aesKey[:]); err != nil {
		return nil, err
	}

	shares, err := SplitShamir(aesKey[:], committee.Threshold, committee.Total)
	if err != nil {
		return nil, err
	}

	committeeID := committee.CommitteeID()
	aad := computePolyAAD(committeeID, shares)

	block, err := aes.NewCipher(aesKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce[:], plaintext, aad[:])

	pkgs := make([]NodeCipherPackage, committee.Total)
	for i, nodePub := range committee.Nodes {
		var pk mlkem512.PublicKey
		if err := pk.Unpack(nodePub.KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-KEM public key for node %d: %w", nodePub.ID, err)
		}

		var ss [mlkem512.SharedKeySize]byte
		pk.EncapsulateTo(pkgs[i].KEMCT[:], ss[:], nil)

		var salt [SaltSize]byte
		if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
			return nil, err
		}

		pkgs[i].NodeID = nodePub.ID
		pkgs[i].Commit = computeShareCommit(nodePub.ID, shares[i].Y, salt[:])

		mask := computeShareMask(ss[:])
		for b := 0; b < AESKeySize; b++ {
			pkgs[i].MaskedShare[b] = shares[i].Y[b] ^ mask[b]
		}
		for b := 0; b < SaltSize; b++ {
			pkgs[i].MaskedShare[AESKeySize+b] = salt[b] ^ mask[AESKeySize+b]
		}
	}

	return &EncryptedEnvelope{
		CommitteeID: committeeID,
		Nonce:       nonce,
		Ciphertext:  ciphertext,
		KeyPackages: pkgs,
	}, nil
}

func unmaskNodePackage(kemSK *mlkem512.PrivateKey, pkg *NodeCipherPackage) (share [AESKeySize]byte, salt [SaltSize]byte) {
	var ss [mlkem512.SharedKeySize]byte
	kemSK.DecapsulateTo(ss[:], pkg.KEMCT[:])
	mask := computeShareMask(ss[:])
	for b := 0; b < AESKeySize; b++ {
		share[b] = pkg.MaskedShare[b] ^ mask[b]
	}
	for b := 0; b < SaltSize; b++ {
		salt[b] = pkg.MaskedShare[AESKeySize+b] ^ mask[AESKeySize+b]
	}
	return share, salt
}

// PartialDecrypt runs locally on a single committee node without any inter-node communication.
func (n *Node) PartialDecrypt(env *EncryptedEnvelope) (*DecryptionShare, error) {
	if env == nil {
		return nil, errors.New("nil encrypted envelope")
	}
	var pkg *NodeCipherPackage
	for i := range env.KeyPackages {
		if env.KeyPackages[i].NodeID == n.ID {
			if pkg != nil {
				return nil, fmt.Errorf("duplicate cipher package for node %d", n.ID)
			}
			pkg = &env.KeyPackages[i]
		}
	}
	if pkg == nil {
		return nil, fmt.Errorf("no cipher package found for node %d", n.ID)
	}

	share, salt := unmaskNodePackage(n.kemSK, pkg)
	return &DecryptionShare{
		NodeID: n.ID,
		Share:  share,
		Salt:   salt,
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

func openThresholdGCM(committee *CommitteePublicKey, committeeID [32]byte, nonce [12]byte, ciphertext []byte, validShares []Share) ([]byte, error) {
	aesKey, err := CombineShamir(validShares, committee.Threshold)
	if err != nil {
		return nil, err
	}

	// Recompute all n evaluations from the recovered degree-(t-1) polynomial to verify
	// polynomial consistency against the AES-GCM AAD.
	allShares := make([]Share, committee.Total)
	for i := 0; i < committee.Total; i++ {
		nodeID := byte(committee.Nodes[i].ID)
		y, err := InterpolateAt(validShares, committee.Threshold, nodeID)
		if err != nil {
			return nil, err
		}
		allShares[i] = Share{X: nodeID, Y: y}
	}
	aad := computePolyAAD(committeeID, allShares)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
	}
	return plaintext, nil
}

// AggregateDecrypt verifies envelope structure and partial decryption shares against the header
// commitments, rejects any forged shares, reconstructs the AES key from >= t valid shares, and decrypts.
// Returns the plaintext and the list of node IDs whose shares were rejected.
func AggregateDecrypt(committee *CommitteePublicKey, env *EncryptedEnvelope, resp []DecryptionShare) ([]byte, []int, error) {
	pkgByID, err := validateEnvelopeStructure(committee, env)
	if err != nil {
		return nil, nil, err
	}

	seen := make(map[int]bool, len(resp))
	var validShares []Share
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

		expectedCommit := computeShareCommit(ds.NodeID, ds.Share[:], ds.Salt[:])
		if subtle.ConstantTimeCompare(expectedCommit[:], pkg.Commit[:]) != 1 {
			rejected = append(rejected, ds.NodeID)
			continue
		}

		shareCopy := make([]byte, AESKeySize)
		copy(shareCopy, ds.Share[:])
		validShares = append(validShares, Share{
			X: byte(ds.NodeID),
			Y: shareCopy,
		})
	}

	if len(validShares) < committee.Threshold {
		return nil, rejected, fmt.Errorf("not enough valid decryption shares: got %d, need %d", len(validShares), committee.Threshold)
	}

	plaintext, err := openThresholdGCM(committee, env.CommitteeID, env.Nonce, env.Ciphertext, validShares)
	if err != nil {
		return nil, rejected, err
	}
	return plaintext, rejected, nil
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
// sorts valid signatures canonically by NodeID ascending, and keeps exactly the lowest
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

	// Canonical ordering by NodeID ascending, keeping strictly the lowest Threshold signatures.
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

// VerifyDeterministicWitnessEqual verifies helper invariant for tests/demo.
func VerifyDeterministicWitnessEqual(a, b *ThresholdSignature) bool {
	return bytes.Equal(a.Bytes(), b.Bytes())
}
