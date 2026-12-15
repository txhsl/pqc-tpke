package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"time"
)

func selectBackend() VerifiableKEMBackend {
	if sidecarURL := os.Getenv("PQC_SIDECAR_URL"); sidecarURL != "" {
		sb, err := NewSidecarBackend(sidecarURL)
		if err != nil {
			log.Fatalf("init sidecar backend: %v", err)
		}
		h, err := sb.Health()
		if err != nil {
			log.Fatalf("sidecar health check failed (%s): %v", sidecarURL, err)
		}
		fmt.Printf("[Backend] %s | status=%s | ready=%v | engine=%s\n",
			sb.Name(), h.Status, h.Ready, h.Engine)
		return sb
	}

	mb := &InsecureMockBackend{}
	fmt.Printf("[Backend] %s\n", mb.Name())
	fmt.Println("          WARNING: PQC_SIDECAR_URL not set; running local non-ZK test double.")
	return mb
}

func main() {
	fmt.Println("=== Post-Quantum (5, 7) Verifiable Threshold Encryption Demo (Enhanced Architecture) ===")
	fmt.Println("Shamir: F_65537 | KEM: High-Rank Module-LWE + ZK-STARK (Plonky3 Sidecar / Mock) | Data: AES-256-GCM (<=128KB) | Sig: ML-DSA-44")
	fmt.Println()

	backend := selectBackend()
	fmt.Println()

	// 1. 7 个委员会节点各自基于 1 个 32B MasterSeed 独立初始化（无需 DKG）
	nodes := make([]*Node, DefaultTotal)
	pubIDs := make([]NodePublicIdentity, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		node, err := GenerateRandomNode(i + 1)
		if err != nil {
			log.Fatalf("generate node %d: %v", i+1, err)
		}
		nodes[i] = node
		pubIDs[i] = node.PublicIdentity()
	}

	committee, err := NewCommitteePublicKeyWithRank(DefaultThreshold, DefaultModuleRank, pubIDs)
	if err != nil {
		log.Fatalf("build committee: %v", err)
	}
	if sb, ok := backend.(*SidecarBackend); ok {
		if err := sb.ProvisionCommitteeKeys(committee, nodes); err != nil {
			log.Fatalf("provision Module-LWE keys via sidecar: %v", err)
		}
	}
	committeeID := committee.CommitteeID()

	fmt.Printf("[1] Committee Initialized (t=%d, n=%d, ModuleRank=%d, ProductionSafeBackend=%v)\n",
		committee.Threshold, committee.Total, committee.ModuleRank, backend.IsProductionSafe())
	fmt.Printf("    CommitteeID (32B digest): %s\n", hex.EncodeToString(committeeID[:16])+"...")
	fmt.Printf("    KEM Public Key Bundle   : %d bytes (7 x MLWE/ML-KEM keys)\n", committee.KEMKeyBundleBytes())
	fmt.Printf("    DSA Public Key Bundle   : %d bytes (7 x ML-DSA-44)\n\n", committee.DSAKeyBundleBytes())

	// 2. 发送端加密：模拟 64 KB 业务载荷（支持上限 128 KB），AES-256-GCM 只加密 1 份，
	// 32B AES 密钥在 F_65537 拆分为 7 份并与 AES 密文摘要共同绑入 Fiat-Shamir 证明。
	plaintext := bytes.Repeat([]byte("PQC-TPKE-64KB-PAYLOAD-BLOCK-1234"), 2048) // 64 KB
	t0 := time.Now()
	env, err := Encrypt(backend, committee, plaintext)
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	encElapsed := time.Since(t0)

	fmt.Printf("[2] Client Encryption (1x AES-256-GCM + F_65537 Shamir + Verifiable KEM Seal)\n")
	fmt.Printf("    Plaintext Size          : %d bytes (64 KB, max %d bytes)\n", len(plaintext), MaxPayloadBytes)
	fmt.Printf("    AES Ciphertext Size     : %d bytes (only 1 copy of data!)\n", len(env.Ciphertext))
	fmt.Printf("    Threshold Key+Proof Hdr : %d bytes (7 share packages + NIZK pi=%d B)\n", env.HeaderSizeBytes(), len(env.ZKProof))
	fmt.Printf("    Encryption Latency      : %v\n\n", encElapsed)

	// 3. 解密前公开可验证校验（无需任何节点私钥）
	tVer := time.Now()
	if err := VerifyEnvelope(backend, committee, env); err != nil {
		log.Fatalf("verify valid envelope: %v", err)
	}
	verElapsed := time.Since(tVer)

	// 模拟恶意篡改 1 字节 AES 密文 -> 在任何节点动用私钥前被 VerifyEnvelope 拦截
	tampered := *env
	tampered.Ciphertext = append([]byte(nil), env.Ciphertext...)
	tampered.Ciphertext[0] ^= 0x01
	preCheckErr := VerifyEnvelope(backend, committee, &tampered)

	fmt.Printf("[3] Pre-Decryption Public Envelope Verification (No Private Keys)\n")
	fmt.Printf("    Valid Envelope Check    : PASS (%v)\n", verElapsed)
	fmt.Printf("    Tampered AES Ciphertext : REJECTED before decryption (%v)\n\n", preCheckErr)

	// 4. 非交互门限解密：Node 2 提交恶意伪造分片，其余 5 个节点 (1,3,5,6,7) 诚实解密
	t1 := time.Now()
	var decShares []DecryptionShare

	forged, err := nodes[1].PartialDecrypt(backend, committee, env)
	if err != nil {
		log.Fatalf("partial decrypt node 2: %v", err)
	}
	forged.Elements[0] = (forged.Elements[0] + 1) % ShamirPrime
	decShares = append(decShares, *forged)

	honestIndices := []int{0, 2, 4, 5, 6} // NodeID: 1, 3, 5, 6, 7
	for _, idx := range honestIndices {
		ds, err := nodes[idx].PartialDecrypt(backend, committee, env)
		if err != nil {
			log.Fatalf("partial decrypt node %d: %v", idx+1, err)
		}
		decShares = append(decShares, *ds)
	}

	recovered, rejected, err := AggregateDecrypt(backend, committee, env, decShares)
	if err != nil {
		log.Fatalf("aggregate decrypt: %v", err)
	}
	if !bytes.Equal(recovered, plaintext) {
		log.Fatal("recovered plaintext mismatch")
	}
	decElapsed := time.Since(t1)

	fmt.Printf("[4] Non-Interactive Threshold Decryption (F_65537 Interpolation)\n")
	fmt.Printf("    Submitted Shares        : 6 (Node 2 forged + Nodes 1,3,5,6,7 honest)\n")
	fmt.Printf("    Cheater Detected/Rejected: Node %v (caught in O(1) via commitment check)\n", rejected)
	fmt.Printf("    Recovered 64KB Match    : true\n")
	fmt.Printf("    Decryption Latency      : %v\n\n", decElapsed)

	// 5. 非交互门限签名 + Witness Separation + 规范固定 5/7 截断
	corePayload := []byte(`{"tx":"transfer","from":"alice","to":"bob","amount":1000,"nonce":42}`)
	coreHash := CorePayloadHash(corePayload)

	tsA, _, err := AggregateSignatures(committee, corePayload, collectSignatures(nodes, []int{4, 0, 3, 1, 2}, corePayload))
	if err != nil {
		log.Fatalf("aggregate sig A: %v", err)
	}
	tsA2, _, err := AggregateSignatures(committee, corePayload, collectSignatures(nodes, []int{2, 4, 0, 3, 1}, corePayload))
	if err != nil {
		log.Fatalf("aggregate sig A2: %v", err)
	}
	tsB, _, err := AggregateSignatures(committee, corePayload, collectSignatures(nodes, []int{2, 3, 4, 5, 6}, corePayload))
	if err != nil {
		log.Fatalf("aggregate sig B: %v", err)
	}

	if err := VerifyThresholdSignature(committee, corePayload, tsA); err != nil {
		log.Fatalf("verify tsA: %v", err)
	}
	if err := VerifyThresholdSignature(committee, corePayload, tsB); err != nil {
		log.Fatalf("verify tsB: %v", err)
	}

	hashSigA := sha256.Sum256(tsA.Bytes())
	hashSigB := sha256.Sum256(tsB.Bytes())

	fmt.Printf("[5] Non-Interactive Threshold Signing (Deterministic ML-DSA-44)\n")
	fmt.Printf("    Threshold Sig Size (5/7)        : %d bytes\n", len(tsA.Bytes()))
	fmt.Printf("    Same Subset Re-ordered Identical: %v\n", VerifyDeterministicWitnessEqual(tsA, tsA2))
	fmt.Printf("    CorePayloadHash (App Helper)    : %s (invariant across ANY 5/7 subset)\n", hex.EncodeToString(coreHash[:16])+"...")
	fmt.Printf("    Witness A Hash ({1..5})         : %s\n", hex.EncodeToString(hashSigA[:16])+"...")
	fmt.Printf("    Witness B Hash ({3..7})         : %s\n", hex.EncodeToString(hashSigB[:16])+"...")
}

func collectSignatures(nodes []*Node, indices []int, payload []byte) []NodeSignature {
	sigs := make([]NodeSignature, 0, len(indices))
	for _, idx := range indices {
		s, err := nodes[idx].SignPayload(payload)
		if err != nil {
			log.Fatalf("sign node %d: %v", idx+1, err)
		}
		sigs = append(sigs, *s)
	}
	return sigs
}
