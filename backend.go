package main

// VerifiableKEMBackend abstracts the verifiable Module-LWE + ZK-STARK engine.
//
// In production deployments, SidecarBackend delegates sealing, Plonky3 ZK-STARK proving,
// public verification, and local share opening to the cross-platform Rust sidecar.
// For fast local protocol/unit testing without running the sidecar, InsecureMockBackend
// provides a clearly marked test double preserving Fiat-Shamir transcript binding and
// ML-KEM-768 transport without real ZK soundness.
type VerifiableKEMBackend interface {
	Name() string
	IsProductionSafe() bool
	SealAndProve(committee *CommitteePublicKey, shares []ShareFp, transcriptDigest [32]byte) ([]NodeCipherPackage, []byte, error)
	VerifyProof(committee *CommitteePublicKey, pkgs []NodeCipherPackage, proof []byte, transcriptDigest [32]byte) error
	PartialDecrypt(node *Node, committee *CommitteePublicKey, pkg NodeCipherPackage) (*DecryptionShare, error)
	VerifyShareOpening(committee *CommitteePublicKey, pkg NodeCipherPackage, share DecryptionShare) error
}
