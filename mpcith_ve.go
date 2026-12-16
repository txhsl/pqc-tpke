package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"sync"

	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"golang.org/x/crypto/sha3"
)

const (
	// MPCitH-VE parameters (Takahashi & Zaverucha, CiC 2024):
	// N = 64 MPC parties (log2(N) = 6), tau = 22 parallel repetitions -> (1/64)^22 = 2^-132 soundness.
	MPCParties                   = 64
	MPCLogParties                = 6
	MPCRepetitions               = 22
	MPCSeedSize                  = 16
	MaxVerifiableCiphertextBytes = 1024 * 1024
)

// VerifiableRepProof holds the MPCitH-VE opening and unopened ML-KEM-512 packages for one repetition.
type VerifiableRepProof struct {
	HiddenParty      uint8
	SeedOpening      [MPCLogParties][MPCSeedSize]byte
	HasDelta         bool
	DeltaPoly        []byte                // AESKeySize * Threshold bytes when HiddenParty != 0
	UnopenedPackages []NodeCipherPackage   // n packages for HiddenParty
}

// VerifiableEnvelope stores 1 AES-256-GCM ciphertext plus an MPCitH-VE proof and unopened packages.
type VerifiableEnvelope struct {
	CommitteeID [32]byte
	Nonce       [12]byte
	Ciphertext  []byte
	RepProofs   [MPCRepetitions]VerifiableRepProof
}

// VerifiableDecryptionShare is produced non-interactively by a single committee node.
type VerifiableDecryptionShare struct {
	NodeID int
	Shares [MPCRepetitions][AESKeySize]byte
	Salts  [MPCRepetitions][SaltSize]byte
}

// ProofAndCiphertextBytes returns the total size of the MPCitH-VE proof and unopened ciphertexts.
func (e *VerifiableEnvelope) ProofAndCiphertextBytes() int {
	total := 32 + len(e.Nonce) + len(e.Ciphertext)
	for j := range e.RepProofs {
		total += 1 + MPCLogParties*MPCSeedSize + 1 + len(e.RepProofs[j].DeltaPoly) + len(e.RepProofs[j].UnopenedPackages)*nodeCipherPackageBytes
	}
	return total
}

func computeMPCShareCommit(rep, party, nodeID int, share, salt []byte) [32]byte {
	h := sha3.New256()
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(rep))
	binary.BigEndian.PutUint32(buf[4:8], uint32(party))
	binary.BigEndian.PutUint32(buf[8:12], uint32(nodeID))
	h.Write([]byte("mpc-share-com-v1"))
	h.Write(buf[:])
	h.Write(share)
	h.Write(salt)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func expandSeedTreeNode(seed [MPCSeedSize]byte, nodeIdx int) ([MPCSeedSize]byte, [MPCSeedSize]byte) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(nodeIdx))
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("mpcith-seed-tree-v1"))
	_, _ = xof.Write(buf[:])
	_, _ = xof.Write(seed[:])
	var raw [2 * MPCSeedSize]byte
	_, _ = xof.Read(raw[:])
	var left, right [MPCSeedSize]byte
	copy(left[:], raw[:MPCSeedSize])
	copy(right[:], raw[MPCSeedSize:])
	return left, right
}

func buildSeedTree(root [MPCSeedSize]byte) [2 * MPCParties][MPCSeedSize]byte {
	var tree [2 * MPCParties][MPCSeedSize]byte
	tree[1] = root
	for idx := 1; idx < MPCParties; idx++ {
		left, right := expandSeedTreeNode(tree[idx], idx)
		tree[2*idx] = left
		tree[2*idx+1] = right
	}
	return tree
}

func openSeedTree(tree *[2 * MPCParties][MPCSeedSize]byte, hiddenParty int) [MPCLogParties][MPCSeedSize]byte {
	var opening [MPCLogParties][MPCSeedSize]byte
	curr := MPCParties + hiddenParty
	for level := 0; level < MPCLogParties; level++ {
		opening[level] = tree[curr^1]
		curr >>= 1
	}
	return opening
}

func reconstructSeedTree(opening *[MPCLogParties][MPCSeedSize]byte, hiddenParty int) ([MPCParties][MPCSeedSize]byte, [MPCParties]bool) {
	var tree [2 * MPCParties][MPCSeedSize]byte
	var known [2 * MPCParties]bool

	curr := MPCParties + hiddenParty
	for level := 0; level < MPCLogParties; level++ {
		sib := curr ^ 1
		tree[sib] = opening[level]
		known[sib] = true
		curr >>= 1
	}

	for idx := 1; idx < MPCParties; idx++ {
		if known[idx] {
			left, right := expandSeedTreeNode(tree[idx], idx)
			tree[2*idx] = left
			tree[2*idx+1] = right
			known[2*idx] = true
			known[2*idx+1] = true
		}
	}

	var partySeeds [MPCParties][MPCSeedSize]byte
	var partyKnown [MPCParties]bool
	for p := 0; p < MPCParties; p++ {
		partySeeds[p] = tree[MPCParties+p]
		partyKnown[p] = known[MPCParties+p]
	}
	return partySeeds, partyKnown
}

func derivePartyTape(rep, party, threshold, total int, seed [MPCSeedSize]byte) (randPoly []byte, salts [][SaltSize]byte, kemSeeds [][mlkem512.EncapsulationSeedSize]byte) {
	polyLen := AESKeySize * threshold
	totalBytes := polyLen + total*SaltSize + total*mlkem512.EncapsulationSeedSize
	buf := make([]byte, totalBytes)

	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(rep))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(party))

	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("mpcith-party-v1"))
	_, _ = xof.Write(hdr[:])
	_, _ = xof.Write(seed[:])
	_, _ = xof.Read(buf)

	off := 0
	randPoly = buf[off : off+polyLen]
	off += polyLen

	salts = make([][SaltSize]byte, total)
	for i := 0; i < total; i++ {
		copy(salts[i][:], buf[off:off+SaltSize])
		off += SaltSize
	}

	kemSeeds = make([][mlkem512.EncapsulationSeedSize]byte, total)
	for i := 0; i < total; i++ {
		copy(kemSeeds[i][:], buf[off:off+mlkem512.EncapsulationSeedSize])
		off += mlkem512.EncapsulationSeedSize
	}
	return randPoly, salts, kemSeeds
}

func evalShamirPoly(coeffs []byte, threshold int, x byte) []byte {
	out := make([]byte, AESKeySize)
	for b := 0; b < AESKeySize; b++ {
		base := b * threshold
		val := byte(0)
		for d := threshold - 1; d >= 0; d-- {
			val = gfAdd(gfMul(val, x), coeffs[base+d])
		}
		out[b] = val
	}
	return out
}

func newRepHasher(committeeID [32]byte, rep int) hash.Hash {
	h := sha3.New256()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(rep))
	h.Write([]byte("mpc-rep-v1"))
	h.Write(committeeID[:])
	h.Write(buf[:])
	return h
}

func writePartyPackagesHash(h hash.Hash, pkgs []NodeCipherPackage) {
	var buf [4]byte
	for i := range pkgs {
		binary.BigEndian.PutUint32(buf[:], uint32(pkgs[i].NodeID))
		h.Write(buf[:])
		h.Write(pkgs[i].KEMCT[:])
		h.Write(pkgs[i].MaskedShare[:])
		h.Write(pkgs[i].Commit[:])
	}
}

func parallelReps(fn func(j int) error) error {
	workers := runtime.NumCPU()
	if workers > MPCRepetitions {
		workers = MPCRepetitions
	}
	repCh := make(chan int, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		repCh <- j
	}
	close(repCh)

	var firstErr error
	var errMu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range repCh {
				if err := fn(j); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func deriveFSChallenges(committeeID [32]byte, nonce [12]byte, ciphertext []byte, repHashes [][32]byte) [MPCRepetitions]uint8 {
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("mpcith-ve-fs-v1"))
	_, _ = xof.Write(committeeID[:])
	_, _ = xof.Write(nonce[:])
	var ctLen [4]byte
	binary.BigEndian.PutUint32(ctLen[:], uint32(len(ciphertext)))
	_, _ = xof.Write(ctLen[:])
	_, _ = xof.Write(ciphertext)
	for j := range repHashes {
		_, _ = xof.Write(repHashes[j][:])
	}
	var raw [MPCRepetitions]byte
	_, _ = xof.Read(raw[:])
	var ch [MPCRepetitions]uint8
	for j := 0; j < MPCRepetitions; j++ {
		ch[j] = raw[j] & (MPCParties - 1)
	}
	return ch
}

func unpackCommitteeKEMKeys(committee *CommitteePublicKey) ([]mlkem512.PublicKey, error) {
	if committee == nil {
		return nil, errors.New("nil committee public key")
	}
	pks := make([]mlkem512.PublicKey, committee.Total)
	for i, nodePub := range committee.Nodes {
		if err := pks[i].Unpack(nodePub.KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-KEM public key for node %d: %w", nodePub.ID, err)
		}
	}
	return pks, nil
}

func sealPartyPackage(pk *mlkem512.PublicKey, rep, party, nodeID int, share, salt, kemSeed []byte) NodeCipherPackage {
	var pkg NodeCipherPackage
	pkg.NodeID = nodeID

	var ss [mlkem512.SharedKeySize]byte
	pk.EncapsulateTo(pkg.KEMCT[:], ss[:], kemSeed)

	mask := computeShareMask(ss[:])
	for b := 0; b < AESKeySize; b++ {
		pkg.MaskedShare[b] = share[b] ^ mask[b]
	}
	for b := 0; b < SaltSize; b++ {
		pkg.MaskedShare[AESKeySize+b] = salt[b] ^ mask[AESKeySize+b]
	}
	pkg.Commit = computeMPCShareCommit(rep, party, nodeID, share, salt)
	return pkg
}

// EncryptVerifiable encrypts plaintext with AES-256-GCM and produces an MPCitH-VE proof
// proving all n committee packages encrypt shares on a single degree-(t-1) Shamir polynomial.
func EncryptVerifiable(committee *CommitteePublicKey, plaintext []byte) (*VerifiableEnvelope, error) {
	pks, err := unpackCommitteeKEMKeys(committee)
	if err != nil {
		return nil, err
	}

	var aesKey [AESKeySize]byte
	if _, err := io.ReadFull(rand.Reader, aesKey[:]); err != nil {
		return nil, err
	}
	defer func() {
		for i := range aesKey {
			aesKey[i] = 0
		}
	}()

	// Build degree-(t-1) Shamir polynomial coefficients over GF(2^8).
	polyLen := AESKeySize * committee.Threshold
	coeffs := make([]byte, polyLen)
	defer func() {
		for i := range coeffs {
			coeffs[i] = 0
		}
	}()
	for b := 0; b < AESKeySize; b++ {
		coeffs[b*committee.Threshold] = aesKey[b]
		if _, err := io.ReadFull(rand.Reader, coeffs[b*committee.Threshold+1:(b+1)*committee.Threshold]); err != nil {
			return nil, err
		}
	}

	shares := make([]Share, committee.Total)
	for i, nodePub := range committee.Nodes {
		shares[i] = Share{
			X: byte(nodePub.ID),
			Y: evalShamirPoly(coeffs, committee.Threshold, byte(nodePub.ID)),
		}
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

	type repState struct {
		tree      [2 * MPCParties][MPCSeedSize]byte
		deltaPoly []byte
		pkgs      [][]NodeCipherPackage
		hash      [32]byte
	}

	states := make([]repState, MPCRepetitions)
	rootSeeds := make([][MPCSeedSize]byte, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		if _, err := io.ReadFull(rand.Reader, rootSeeds[j][:]); err != nil {
			return nil, err
		}
	}

	_ = parallelReps(func(j int) error {
		tree := buildSeedTree(rootSeeds[j])
		randPolys := make([][]byte, MPCParties)
		salts := make([][][SaltSize]byte, MPCParties)
		kemSeeds := make([][][mlkem512.EncapsulationSeedSize]byte, MPCParties)

		deltaPoly := make([]byte, polyLen)
		copy(deltaPoly, coeffs)
		for p := 0; p < MPCParties; p++ {
			randPolys[p], salts[p], kemSeeds[p] = derivePartyTape(j, p, committee.Threshold, committee.Total, tree[MPCParties+p])
			for k := 0; k < polyLen; k++ {
				deltaPoly[k] ^= randPolys[p][k]
			}
		}

		pkgs := make([][]NodeCipherPackage, MPCParties)
		h := newRepHasher(committeeID, j)
		for p := 0; p < MPCParties; p++ {
			effPoly := randPolys[p]
			if p == 0 {
				effPoly = make([]byte, polyLen)
				for k := 0; k < polyLen; k++ {
					effPoly[k] = randPolys[0][k] ^ deltaPoly[k]
				}
			}
			pkgs[p] = make([]NodeCipherPackage, committee.Total)
			for i, nodePub := range committee.Nodes {
				sh := evalShamirPoly(effPoly, committee.Threshold, byte(nodePub.ID))
				pkgs[p][i] = sealPartyPackage(&pks[i], j, p, nodePub.ID, sh, salts[p][i][:], kemSeeds[p][i][:])
			}
			writePartyPackagesHash(h, pkgs[p])
		}

		var repHash [32]byte
		h.Sum(repHash[:0])
		states[j] = repState{
			tree:      tree,
			deltaPoly: deltaPoly,
			pkgs:      pkgs,
			hash:      repHash,
		}
		return nil
	})

	repHashes := make([][32]byte, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		repHashes[j] = states[j].hash
	}
	challenges := deriveFSChallenges(committeeID, nonce, ciphertext, repHashes)

	env := &VerifiableEnvelope{
		CommitteeID: committeeID,
		Nonce:       nonce,
		Ciphertext:  ciphertext,
	}
	for j := 0; j < MPCRepetitions; j++ {
		hidden := int(challenges[j])
		rp := VerifiableRepProof{
			HiddenParty:      uint8(hidden),
			SeedOpening:      openSeedTree(&states[j].tree, hidden),
			UnopenedPackages: states[j].pkgs[hidden],
		}
		if hidden != 0 {
			rp.HasDelta = true
			rp.DeltaPoly = states[j].deltaPoly
		}
		env.RepProofs[j] = rp
	}

	return env, nil
}

// VerifyEnvelopeProof verifies the MPCitH-VE proof without any secret keys,
// enabling early rejection of malformed or inconsistent ciphertexts before decryption.
// Returns the per-repetition opened share XORs (for reconstructing full shares after decryption).
func VerifyEnvelopeProof(committee *CommitteePublicKey, env *VerifiableEnvelope) ([][][]byte, error) {
	if committee == nil || env == nil {
		return nil, errors.New("nil committee or verifiable envelope")
	}
	if len(env.Ciphertext) > MaxVerifiableCiphertextBytes {
		return nil, fmt.Errorf("ciphertext too large: got %d, max %d", len(env.Ciphertext), MaxVerifiableCiphertextBytes)
	}
	if committee.CommitteeID() != env.CommitteeID {
		return nil, errors.New("committee ID mismatch")
	}
	pks, err := unpackCommitteeKEMKeys(committee)
	if err != nil {
		return nil, err
	}

	polyLen := AESKeySize * committee.Threshold
	for j := 0; j < MPCRepetitions; j++ {
		rp := &env.RepProofs[j]
		if int(rp.HiddenParty) >= MPCParties {
			return nil, fmt.Errorf("rep %d invalid hidden party %d", j, rp.HiddenParty)
		}
		if rp.HiddenParty == 0 {
			if rp.HasDelta || len(rp.DeltaPoly) != 0 {
				return nil, fmt.Errorf("rep %d unexpected deltaPoly when hidden party is 0", j)
			}
		} else {
			if !rp.HasDelta || len(rp.DeltaPoly) != polyLen {
				return nil, fmt.Errorf("rep %d invalid deltaPoly length", j)
			}
		}
		if len(rp.UnopenedPackages) != committee.Total {
			return nil, fmt.Errorf("rep %d invalid unopened package count: got %d, want %d", j, len(rp.UnopenedPackages), committee.Total)
		}
		for i, pkg := range rp.UnopenedPackages {
			if pkg.NodeID != committee.Nodes[i].ID {
				return nil, fmt.Errorf("rep %d package %d node ID mismatch: got %d, want %d", j, i, pkg.NodeID, committee.Nodes[i].ID)
			}
		}
	}

	repHashes := make([][32]byte, MPCRepetitions)
	openedXORs := make([][][]byte, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		openedXORs[j] = make([][]byte, committee.Total)
		for i := 0; i < committee.Total; i++ {
			openedXORs[j][i] = make([]byte, AESKeySize)
		}
	}

	if err := parallelReps(func(j int) error {
		rp := &env.RepProofs[j]
		hidden := int(rp.HiddenParty)
		partySeeds, partyKnown := reconstructSeedTree(&rp.SeedOpening, hidden)
		h := newRepHasher(env.CommitteeID, j)
		partyPkgs := make([]NodeCipherPackage, committee.Total)

		for p := 0; p < MPCParties; p++ {
			if p == hidden {
				writePartyPackagesHash(h, rp.UnopenedPackages)
				continue
			}
			if !partyKnown[p] {
				return fmt.Errorf("rep %d missing party %d seed", j, p)
			}
			randPoly, salts, kemSeeds := derivePartyTape(j, p, committee.Threshold, committee.Total, partySeeds[p])
			effPoly := randPoly
			if p == 0 {
				effPoly = make([]byte, polyLen)
				for k := 0; k < polyLen; k++ {
					effPoly[k] = randPoly[k] ^ rp.DeltaPoly[k]
				}
			}
			for i, nodePub := range committee.Nodes {
				sh := evalShamirPoly(effPoly, committee.Threshold, byte(nodePub.ID))
				for b := 0; b < AESKeySize; b++ {
					openedXORs[j][i][b] ^= sh[b]
				}
				partyPkgs[i] = sealPartyPackage(&pks[i], j, p, nodePub.ID, sh, salts[i][:], kemSeeds[i][:])
			}
			writePartyPackagesHash(h, partyPkgs)
		}
		h.Sum(repHashes[j][:0])
		return nil
	}); err != nil {
		return nil, err
	}

	expectedChallenges := deriveFSChallenges(env.CommitteeID, env.Nonce, env.Ciphertext, repHashes)
	for j := 0; j < MPCRepetitions; j++ {
		if env.RepProofs[j].HiddenParty != expectedChallenges[j] {
			return nil, fmt.Errorf("MPCitH-VE Fiat-Shamir verification failed at repetition %d", j)
		}
	}

	return openedXORs, nil
}

// PartialDecryptVerifiable decrypts a single node's unopened ML-KEM-512 packages across all repetitions.
func (n *Node) PartialDecryptVerifiable(env *VerifiableEnvelope) (*VerifiableDecryptionShare, error) {
	if env == nil {
		return nil, errors.New("nil verifiable envelope")
	}
	out := &VerifiableDecryptionShare{NodeID: n.ID}
	for j := 0; j < MPCRepetitions; j++ {
		rp := &env.RepProofs[j]
		var pkg *NodeCipherPackage
		for i := range rp.UnopenedPackages {
			if rp.UnopenedPackages[i].NodeID == n.ID {
				if pkg != nil {
					return nil, fmt.Errorf("rep %d duplicate cipher package for node %d", j, n.ID)
				}
				pkg = &rp.UnopenedPackages[i]
			}
		}
		if pkg == nil {
			return nil, fmt.Errorf("rep %d no cipher package for node %d", j, n.ID)
		}

		out.Shares[j], out.Salts[j] = unmaskNodePackage(n.kemSK, pkg)
	}
	return out, nil
}

// AggregateDecryptVerifiable verifies the envelope ZK proof and checks submitted shares
// per repetition so that single-repetition Fiat-Shamir grinding by a malicious sender
// cannot prevent >= t honest nodes from decrypting.
func AggregateDecryptVerifiable(committee *CommitteePublicKey, env *VerifiableEnvelope, resp []VerifiableDecryptionShare) ([]byte, []int, error) {
	openedXORs, err := VerifyEnvelopeProof(committee, env)
	if err != nil {
		return nil, nil, fmt.Errorf("envelope ZK proof invalid: %w", err)
	}

	nodeIdxByID := make(map[int]int, committee.Total)
	for i, n := range committee.Nodes {
		nodeIdxByID[n.ID] = i
	}

	seen := make(map[int]bool, len(resp))
	var dedupResp []VerifiableDecryptionShare
	var rejected []int

	for _, ds := range resp {
		if seen[ds.NodeID] {
			continue
		}
		seen[ds.NodeID] = true
		if _, ok := nodeIdxByID[ds.NodeID]; !ok {
			rejected = append(rejected, ds.NodeID)
			continue
		}
		dedupResp = append(dedupResp, ds)
	}

	failCounts := make([]int, len(dedupResp))
	pass := make([][]bool, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		pass[j] = make([]bool, len(dedupResp))
		rp := &env.RepProofs[j]
		for k, ds := range dedupResp {
			idx := nodeIdxByID[ds.NodeID]
			pkg := &rp.UnopenedPackages[idx]
			expectedCom := computeMPCShareCommit(j, int(rp.HiddenParty), ds.NodeID, ds.Shares[j][:], ds.Salts[j][:])
			if subtle.ConstantTimeCompare(expectedCom[:], pkg.Commit[:]) == 1 {
				pass[j][k] = true
			} else {
				failCounts[k]++
			}
		}
	}

	for k, ds := range dedupResp {
		if failCounts[k] > MPCRepetitions/2 {
			rejected = append(rejected, ds.NodeID)
		}
	}

	var lastErr error
	for j := 0; j < MPCRepetitions; j++ {
		var repShares []Share
		for k, ds := range dedupResp {
			if !pass[j][k] {
				continue
			}
			idx := nodeIdxByID[ds.NodeID]
			fullY := make([]byte, AESKeySize)
			for b := 0; b < AESKeySize; b++ {
				fullY[b] = ds.Shares[j][b] ^ openedXORs[j][idx][b]
			}
			repShares = append(repShares, Share{X: byte(ds.NodeID), Y: fullY})
		}

		if len(repShares) < committee.Threshold {
			lastErr = fmt.Errorf("rep %d: only %d valid shares, need %d", j, len(repShares), committee.Threshold)
			continue
		}

		plaintext, err := openThresholdGCM(committee, env.CommitteeID, env.Nonce, env.Ciphertext, repShares)
		if err != nil {
			lastErr = err
			continue
		}
		return plaintext, rejected, nil
	}

	return nil, rejected, fmt.Errorf("decryption failed across all repetitions: %v", lastErr)
}
