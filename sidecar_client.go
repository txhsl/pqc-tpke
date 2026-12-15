package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// SidecarHealth describes the runtime status reported by the Plonky3 ZK-STARK sidecar.
type SidecarHealth struct {
	Status  string `json:"status"`
	Engine  string `json:"engine"`
	Ready   bool   `json:"ready"`
	Message string `json:"message,omitempty"`
}

// SidecarBackend calls the cross-platform Rust Plonky3 ZK-STARK HTTP+JSON sidecar.
type SidecarBackend struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewSidecarBackend constructs a SidecarBackend targeting baseURL (e.g. "http://127.0.0.1:8090").
func NewSidecarBackend(baseURL string) (*SidecarBackend, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, errors.New("sidecar base URL cannot be empty")
	}
	return &SidecarBackend{
		BaseURL: trimmed,
		HTTPClient: &http.Client{
			Timeout: 120 * time.Second,
		},
	}, nil
}

func (s *SidecarBackend) Name() string {
	return "Plonky3-Sidecar (Module-LWE k=4 d=256 q=7681 + ZK-STARK)"
}

func (s *SidecarBackend) IsProductionSafe() bool {
	return true
}

// Health queries the sidecar /health endpoint to verify sidecar readiness.
func (s *SidecarBackend) Health() (*SidecarHealth, error) {
	resp, err := s.HTTPClient.Get(s.BaseURL + "/health")
	if err != nil {
		return nil, fmt.Errorf("sidecar health request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sidecar health status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out SidecarHealth
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode sidecar health: %w", err)
	}
	return &out, nil
}

type sidecarNodePub struct {
	ID     int    `json:"id"`
	MLWEPK string `json:"mlwe_pk_b64"`
}

type sidecarShare struct {
	X uint32   `json:"x"`
	Y []uint32 `json:"y"`
}

type sidecarCipherPkg struct {
	NodeID        int    `json:"node_id"`
	KEMCiphertext string `json:"kem_ciphertext_b64"`
	MaskedShare   string `json:"masked_share_b64"`
	ShareCommit   string `json:"share_commit_hex"`
}

type sidecarCommitteeMeta struct {
	Threshold      int              `json:"threshold"`
	Total          int              `json:"total"`
	ModuleRank     int              `json:"module_rank"`
	ShamirPrime    uint32           `json:"shamir_prime"`
	CommitteeIDHex string           `json:"committee_id_hex"`
	TranscriptHex  string           `json:"transcript_digest_hex"`
	Nodes          []sidecarNodePub `json:"nodes"`
}

type sealAndProveRequest struct {
	sidecarCommitteeMeta
	Shares []sidecarShare `json:"shares"`
}

type sealAndProveResponse struct {
	KeyPackages []sidecarCipherPkg `json:"key_packages"`
	ZKProofB64  string             `json:"zk_proof_b64"`
}

type verifyProofRequest struct {
	sidecarCommitteeMeta
	KeyPackages []sidecarCipherPkg `json:"key_packages"`
	ZKProofB64  string             `json:"zk_proof_b64"`
}

type verifyProofResponse struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason,omitempty"`
}

type partialDecryptRequest struct {
	NodeID         int              `json:"node_id"`
	ModuleRank     int              `json:"module_rank"`
	CommitteeIDHex string           `json:"committee_id_hex"`
	KEMSeedB64     string           `json:"kem_seed_b64"`
	KeyPackage     sidecarCipherPkg `json:"key_package"`
}

type partialDecryptResponse struct {
	NodeID     int      `json:"node_id"`
	Elements   []uint32 `json:"elements"`
	OpeningB64 string   `json:"opening_b64"`
}

type verifyShareRequest struct {
	CommitteeIDHex string           `json:"committee_id_hex"`
	KeyPackage     sidecarCipherPkg `json:"key_package"`
	Share          partialDecryptResponse `json:"share"`
}

func committeeIDHex(committee *CommitteePublicKey) string {
	cid := committee.CommitteeID()
	return hex.EncodeToString(cid[:])
}

func newSidecarMeta(committee *CommitteePublicKey, transcriptDigest [32]byte) sidecarCommitteeMeta {
	nodes := make([]sidecarNodePub, len(committee.Nodes))
	for i, n := range committee.Nodes {
		pkBytes := n.KEMPK[:]
		if len(n.MLWEPK) > 0 {
			pkBytes = n.MLWEPK
		}
		nodes[i] = sidecarNodePub{
			ID:     n.ID,
			MLWEPK: base64.StdEncoding.EncodeToString(pkBytes),
		}
	}
	return sidecarCommitteeMeta{
		Threshold:      committee.Threshold,
		Total:          committee.Total,
		ModuleRank:     committee.ModuleRank,
		ShamirPrime:    ShamirPrime,
		CommitteeIDHex: committeeIDHex(committee),
		TranscriptHex:  hex.EncodeToString(transcriptDigest[:]),
		Nodes:          nodes,
	}
}

func toSidecarPackage(p NodeCipherPackage) sidecarCipherPkg {
	return sidecarCipherPkg{
		NodeID:        p.NodeID,
		KEMCiphertext: base64.StdEncoding.EncodeToString(p.KEMCiphertext),
		MaskedShare:   base64.StdEncoding.EncodeToString(p.MaskedShare),
		ShareCommit:   hex.EncodeToString(p.ShareCommit[:]),
	}
}

func toSidecarPackages(pkgs []NodeCipherPackage) []sidecarCipherPkg {
	out := make([]sidecarCipherPkg, len(pkgs))
	for i, p := range pkgs {
		out[i] = toSidecarPackage(p)
	}
	return out
}

func fromSidecarPackage(p sidecarCipherPkg) (NodeCipherPackage, error) {
	ct, err := base64.StdEncoding.DecodeString(p.KEMCiphertext)
	if err != nil {
		return NodeCipherPackage{}, fmt.Errorf("decode kem_ciphertext: %w", err)
	}
	ms, err := base64.StdEncoding.DecodeString(p.MaskedShare)
	if err != nil {
		return NodeCipherPackage{}, fmt.Errorf("decode masked_share: %w", err)
	}
	commitBytes, err := hex.DecodeString(p.ShareCommit)
	if err != nil || len(commitBytes) != 32 {
		return NodeCipherPackage{}, fmt.Errorf("invalid share_commit_hex for node %d", p.NodeID)
	}
	var out NodeCipherPackage
	out.NodeID = p.NodeID
	out.KEMCiphertext = ct
	out.MaskedShare = ms
	copy(out.ShareCommit[:], commitBytes)
	return out, nil
}

func (s *SidecarBackend) postJSON(path string, reqBody any, respBody any) error {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	resp, err := s.HTTPClient.Post(s.BaseURL+path, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("sidecar POST %s failed: %w", path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sidecar %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respBody != nil {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return nil
}

type derivePubkeyRequest struct {
	CommitteeIDHex string `json:"committee_id_hex"`
	KEMSeedB64     string `json:"kem_seed_b64"`
}

type derivePubkeyResponse struct {
	MLWEPKB64 string `json:"mlwe_pk_b64"`
}

// DerivePubkey asks the sidecar to derive a node's deterministic Module-LWE public key
// bound to committeeID and kemSeed.
func (s *SidecarBackend) DerivePubkey(committeeID [32]byte, kemSeed []byte) ([]byte, error) {
	req := derivePubkeyRequest{
		CommitteeIDHex: hex.EncodeToString(committeeID[:]),
		KEMSeedB64:     base64.StdEncoding.EncodeToString(kemSeed),
	}
	var resp derivePubkeyResponse
	if err := s.postJSON("/v1/derive_pubkey", req, &resp); err != nil {
		return nil, err
	}
	pk, err := base64.StdEncoding.DecodeString(resp.MLWEPKB64)
	if err != nil {
		return nil, fmt.Errorf("decode mlwe_pk_b64: %w", err)
	}
	return pk, nil
}

// ProvisionCommitteeKeys populates each member's 1664-byte Module-LWE public key
// on the committee public bundle via the sidecar.
func (s *SidecarBackend) ProvisionCommitteeKeys(committee *CommitteePublicKey, nodes []*Node) error {
	if committee == nil || len(nodes) != len(committee.Nodes) {
		return errors.New("committee and nodes count mismatch")
	}
	cid := committee.CommitteeID()
	for i, n := range nodes {
		if n.ID != committee.Nodes[i].ID {
			return fmt.Errorf("node ID mismatch at index %d: got %d, want %d", i, n.ID, committee.Nodes[i].ID)
		}
		seed := n.KEMSeed()
		pk, err := s.DerivePubkey(cid, seed[:])
		zeroBytes(seed[:])
		if err != nil {
			return fmt.Errorf("derive Module-LWE pubkey for node %d: %w", n.ID, err)
		}
		committee.Nodes[i].MLWEPK = pk
	}
	return nil
}

func (s *SidecarBackend) SealAndProve(committee *CommitteePublicKey, shares []ShareFp, transcriptDigest [32]byte) ([]NodeCipherPackage, []byte, error) {
	scShares := make([]sidecarShare, len(shares))
	for i, sh := range shares {
		scShares[i] = sidecarShare{X: sh.X, Y: sh.Y}
	}
	req := sealAndProveRequest{
		sidecarCommitteeMeta: newSidecarMeta(committee, transcriptDigest),
		Shares:               scShares,
	}
	var resp sealAndProveResponse
	if err := s.postJSON("/v1/seal_and_prove", req, &resp); err != nil {
		return nil, nil, err
	}
	pkgs := make([]NodeCipherPackage, len(resp.KeyPackages))
	for i, p := range resp.KeyPackages {
		decoded, err := fromSidecarPackage(p)
		if err != nil {
			return nil, nil, err
		}
		pkgs[i] = decoded
	}
	proof, err := base64.StdEncoding.DecodeString(resp.ZKProofB64)
	if err != nil {
		return nil, nil, fmt.Errorf("decode zk_proof_b64: %w", err)
	}
	return pkgs, proof, nil
}

func (s *SidecarBackend) postVerify(path, rejectPrefix string, req any) error {
	var resp verifyProofResponse
	if err := s.postJSON(path, req, &resp); err != nil {
		return err
	}
	if !resp.Valid {
		if resp.Reason == "" {
			return errors.New(rejectPrefix)
		}
		return fmt.Errorf("%s: %s", rejectPrefix, resp.Reason)
	}
	return nil
}

func (s *SidecarBackend) VerifyProof(committee *CommitteePublicKey, pkgs []NodeCipherPackage, proof []byte, transcriptDigest [32]byte) error {
	req := verifyProofRequest{
		sidecarCommitteeMeta: newSidecarMeta(committee, transcriptDigest),
		KeyPackages:          toSidecarPackages(pkgs),
		ZKProofB64:           base64.StdEncoding.EncodeToString(proof),
	}
	return s.postVerify("/v1/verify_proof", "sidecar rejected NIZK proof", req)
}

func (s *SidecarBackend) PartialDecrypt(node *Node, committee *CommitteePublicKey, pkg NodeCipherPackage) (*DecryptionShare, error) {
	kemSeed := node.KEMSeed()
	defer zeroBytes(kemSeed[:])
	req := partialDecryptRequest{
		NodeID:         node.ID,
		ModuleRank:     committee.ModuleRank,
		CommitteeIDHex: committeeIDHex(committee),
		KEMSeedB64:     base64.StdEncoding.EncodeToString(kemSeed[:]),
		KeyPackage:     toSidecarPackage(pkg),
	}
	var resp partialDecryptResponse
	if err := s.postJSON("/v1/partial_decrypt", req, &resp); err != nil {
		return nil, err
	}
	opening, err := base64.StdEncoding.DecodeString(resp.OpeningB64)
	if err != nil {
		return nil, fmt.Errorf("decode opening_b64: %w", err)
	}
	return &DecryptionShare{
		NodeID:   resp.NodeID,
		Elements: resp.Elements,
		Opening:  opening,
	}, nil
}

func (s *SidecarBackend) VerifyShareOpening(committee *CommitteePublicKey, pkg NodeCipherPackage, share DecryptionShare) error {
	req := verifyShareRequest{
		CommitteeIDHex: committeeIDHex(committee),
		KeyPackage:     toSidecarPackage(pkg),
		Share: partialDecryptResponse{
			NodeID:     share.NodeID,
			Elements:   share.Elements,
			OpeningB64: base64.StdEncoding.EncodeToString(share.Opening),
		},
	}
	return s.postVerify("/v1/verify_share", fmt.Sprintf("sidecar rejected share opening for node %d", share.NodeID), req)
}
