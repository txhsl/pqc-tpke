package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/sha3"
)

const (
	mockProofPrefix    = "MOCK-NONZK-v1:"
	fpShareElementCnt  = AESKeySize / 2 // 16 elements of F_65537 for 32-byte AES key
	mockMaskedShareLen = fpShareElementCnt*4 + SaltSize
)

// InsecureMockBackend is a LOCAL TEST DOUBLE ONLY for running Go tests/demos without
// starting the Plonky3 ZK-STARK sidecar.
//
// WARNING: While it uses real ML-KEM-768 transport, real F_65537 Shamir shares, real SHA3-256
// share commitments, and real Fiat-Shamir transcript digest binding (so tampering any envelope
// field is caught in tests), its proof is a deterministic transcript tag — NOT a real zero-knowledge
// proof against a malicious encryptor. Production deployments MUST use SidecarBackend.
type InsecureMockBackend struct{}

func (m *InsecureMockBackend) Name() string {
	return "InsecureMockBackend (NON-ZK TEST DOUBLE — requires SidecarBackend for prod)"
}

func (m *InsecureMockBackend) IsProductionSafe() bool {
	return false
}

func computeMockShareMask(ss []byte, outLen int) []byte {
	mask := make([]byte, outLen)
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqc-tpke/mock-share-mask-v1"))
	_, _ = xof.Write(ss)
	_, _ = xof.Read(mask)
	return mask
}

func xorMask(data, mask []byte) []byte {
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ mask[i]
	}
	return out
}

func computeMockShareCommit(nodeID int, elems []uint32, salt []byte) [32]byte {
	h := sha3.New256()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(nodeID))
	h.Write([]byte("pqc-tpke/mock-share-commit-v1"))
	h.Write(buf[:])
	for _, e := range elems {
		binary.BigEndian.PutUint32(buf[:], e)
		h.Write(buf[:])
	}
	h.Write(salt)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computeMockTranscriptTag(committee *CommitteePublicKey, pkgs []NodeCipherPackage, transcriptDigest [32]byte) []byte {
	cid := committee.CommitteeID()
	h := sha3.New256()
	h.Write([]byte("pqc-tpke/mock-nizk-tag-v1"))
	h.Write(cid[:])
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(committee.ModuleRank))
	h.Write(buf[:])
	h.Write(transcriptDigest[:])
	for _, p := range pkgs {
		binary.BigEndian.PutUint32(buf[:], uint32(p.NodeID))
		h.Write(buf[:])
		h.Write(p.KEMCiphertext)
		h.Write(p.MaskedShare)
		h.Write(p.ShareCommit[:])
	}
	var digest [32]byte
	h.Sum(digest[:0])
	proof := make([]byte, len(mockProofPrefix)+32)
	copy(proof, mockProofPrefix)
	copy(proof[len(mockProofPrefix):], digest[:])
	return proof
}

func (m *InsecureMockBackend) SealAndProve(committee *CommitteePublicKey, shares []ShareFp, transcriptDigest [32]byte) ([]NodeCipherPackage, []byte, error) {
	if len(shares) != committee.Total {
		return nil, nil, fmt.Errorf("share count %d != committee total %d", len(shares), committee.Total)
	}
	if err := VerifySharesConsistentFp(shares, committee.Threshold); err != nil {
		return nil, nil, fmt.Errorf("refusing to seal inconsistent Shamir shares: %w", err)
	}

	pkgs := make([]NodeCipherPackage, committee.Total)
	for i, nodePub := range committee.Nodes {
		if len(shares[i].Y) != fpShareElementCnt {
			return nil, nil, fmt.Errorf("expected %d F_65537 elements, got %d", fpShareElementCnt, len(shares[i].Y))
		}
		var pk mlkem768.PublicKey
		if err := pk.Unpack(nodePub.KEMPK[:]); err != nil {
			return nil, nil, fmt.Errorf("invalid ML-KEM public key for node %d: %w", nodePub.ID, err)
		}

		ct := make([]byte, mlkem768.CiphertextSize)
		var ss [mlkem768.SharedKeySize]byte
		pk.EncapsulateTo(ct, ss[:], nil)

		var salt [SaltSize]byte
		if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
			return nil, nil, err
		}

		plain := make([]byte, mockMaskedShareLen)
		for idx, elem := range shares[i].Y {
			binary.BigEndian.PutUint32(plain[idx*4:idx*4+4], elem)
		}
		copy(plain[fpShareElementCnt*4:], salt[:])

		mask := computeMockShareMask(ss[:], len(plain))
		pkgs[i] = NodeCipherPackage{
			NodeID:        nodePub.ID,
			KEMCiphertext: ct,
			MaskedShare:   xorMask(plain, mask),
			ShareCommit:   computeMockShareCommit(nodePub.ID, shares[i].Y, salt[:]),
		}
	}

	proof := computeMockTranscriptTag(committee, pkgs, transcriptDigest)
	return pkgs, proof, nil
}

func (m *InsecureMockBackend) VerifyProof(committee *CommitteePublicKey, pkgs []NodeCipherPackage, proof []byte, transcriptDigest [32]byte) error {
	expected := computeMockTranscriptTag(committee, pkgs, transcriptDigest)
	if len(proof) != len(expected) || subtle.ConstantTimeCompare(proof, expected) != 1 {
		return errors.New("mock transcript proof verification failed (envelope or ciphertext binding tampered)")
	}
	return nil
}

func (m *InsecureMockBackend) PartialDecrypt(node *Node, _ *CommitteePublicKey, pkg NodeCipherPackage) (*DecryptionShare, error) {
	if len(pkg.KEMCiphertext) != mlkem768.CiphertextSize {
		return nil, fmt.Errorf("invalid KEM ciphertext size %d for node %d", len(pkg.KEMCiphertext), node.ID)
	}
	if len(pkg.MaskedShare) != mockMaskedShareLen {
		return nil, fmt.Errorf("invalid masked share size %d for node %d", len(pkg.MaskedShare), node.ID)
	}

	var ss [mlkem768.SharedKeySize]byte
	node.kemSK.DecapsulateTo(ss[:], pkg.KEMCiphertext)

	mask := computeMockShareMask(ss[:], len(pkg.MaskedShare))
	plain := xorMask(pkg.MaskedShare, mask)

	elems := make([]uint32, fpShareElementCnt)
	for i := range elems {
		elems[i] = binary.BigEndian.Uint32(plain[i*4 : i*4+4])
		if elems[i] >= ShamirPrime {
			return nil, fmt.Errorf("decrypted element %d out of F_65537 range", i)
		}
	}
	salt := make([]byte, SaltSize)
	copy(salt, plain[fpShareElementCnt*4:])

	return &DecryptionShare{
		NodeID:   node.ID,
		Elements: elems,
		Opening:  salt,
	}, nil
}

func (m *InsecureMockBackend) VerifyShareOpening(_ *CommitteePublicKey, pkg NodeCipherPackage, share DecryptionShare) error {
	if len(share.Elements) != fpShareElementCnt || len(share.Opening) != SaltSize {
		return fmt.Errorf("malformed share opening from node %d", share.NodeID)
	}
	expected := computeMockShareCommit(share.NodeID, share.Elements, share.Opening)
	if subtle.ConstantTimeCompare(expected[:], pkg.ShareCommit[:]) != 1 {
		return fmt.Errorf("share commitment mismatch for node %d", share.NodeID)
	}
	return nil
}
