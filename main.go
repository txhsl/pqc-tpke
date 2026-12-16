package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"time"
)

func main() {
	fmt.Println("=== Post-Quantum (5, 7) Non-Interactive Threshold Demo (No DKG) ===")
	fmt.Println("KEM: ML-KEM-512 (FIPS 203) | Sig: ML-DSA-44 (FIPS 204) | Data: AES-256-GCM")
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

	committee, err := NewCommitteePublicKey(DefaultThreshold, pubIDs)
	if err != nil {
		log.Fatalf("build committee: %v", err)
	}
	committeeID := committee.CommitteeID()

	fmt.Printf("[1] Committee Initialized (t=%d, n=%d)\n", committee.Threshold, committee.Total)
	fmt.Printf("    CommitteeID (32B digest): %s\n", hex.EncodeToString(committeeID[:16])+"...")
	fmt.Printf("    KEM Public Key Bundle   : %d bytes (7 x ML-KEM-512)\n", committee.KEMKeyBundleBytes())
	fmt.Printf("    DSA Public Key Bundle   : %d bytes (7 x ML-DSA-44)\n\n", committee.DSAKeyBundleBytes())

	// 2. 发送端加密：业务数据只用 AES-256-GCM 加密 1 份，32B AES 密钥拆成 7 份封装
	plaintext := []byte("Confidential payload protected against Harvest-Now-Decrypt-Later quantum attacks!")
	t0 := time.Now()
	env, err := Encrypt(committee, plaintext)
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	encElapsed := time.Since(t0)

	fmt.Printf("[2] Client Encryption (1x AES-256-GCM + 7x ML-KEM-512 Encaps)\n")
	fmt.Printf("    Plaintext Size          : %d bytes\n", len(plaintext))
	fmt.Printf("    AES Ciphertext Size     : %d bytes (only 1 copy of data!)\n", len(env.Ciphertext))
	fmt.Printf("    Threshold Key Header    : %d bytes (7 key shares + commits)\n", env.HeaderSizeBytes())
	fmt.Printf("    Encryption Latency      : %v\n\n", encElapsed)

	// 3. 非交互门限解密：模拟 Node 2 提交恶意伪造分片，其余 5 个节点 (1,3,5,6,7) 诚实解密
	t1 := time.Now()
	var decShares []DecryptionShare

	// 恶意节点 2 提交伪造分片
	forged, err := nodes[1].PartialDecrypt(env)
	if err != nil {
		log.Fatalf("partial decrypt node 2: %v", err)
	}
	forged.Share[0] ^= 0xff // 篡改 1 字节
	decShares = append(decShares, *forged)

	// 5 个诚实节点各自独立本地解密（零节点间交互）
	honestIndices := []int{0, 2, 4, 5, 6} // NodeID: 1, 3, 5, 6, 7
	for _, idx := range honestIndices {
		ds, err := nodes[idx].PartialDecrypt(env)
		if err != nil {
			log.Fatalf("partial decrypt node %d: %v", idx+1, err)
		}
		decShares = append(decShares, *ds)
	}

	recovered, rejected, err := AggregateDecrypt(committee, env, decShares)
	if err != nil {
		log.Fatalf("aggregate decrypt: %v", err)
	}
	decElapsed := time.Since(t1)

	fmt.Printf("[3] Non-Interactive Threshold Decryption\n")
	fmt.Printf("    Submitted Shares        : 6 (Node 2 forged + Nodes 1,3,5,6,7 honest)\n")
	fmt.Printf("    Cheater Detected/Rejected: Node %v (caught in O(1) via commit check)\n", rejected)
	fmt.Printf("    Recovered Plaintext     : %q\n", string(recovered))
	fmt.Printf("    Decryption Latency      : %v\n\n", decElapsed)

	// 4. 非交互门限签名 + Witness Separation（见证隔离）+ 规范排序
	corePayload := []byte(`{"tx":"transfer","from":"alice","to":"bob","amount":1000,"nonce":42}`)
	coreHash := CorePayloadHash(corePayload)

	// 乱序收集子集 A: {5, 1, 4, 2, 3}
	var sigsA []NodeSignature
	for _, idx := range []int{4, 0, 3, 1, 2} {
		s, err := nodes[idx].SignPayload(corePayload)
		if err != nil {
			log.Fatalf("sign node %d: %v", idx+1, err)
		}
		sigsA = append(sigsA, *s)
	}
	tsA, _, err := AggregateSignatures(committee, corePayload, sigsA)
	if err != nil {
		log.Fatalf("aggregate sig A: %v", err)
	}

	// 再由同一批节点 {1, 2, 3, 4, 5} 以不同顺序重新签名，验证确定性 ML-DSA + 规范排序的字节级一致
	var sigsA2 []NodeSignature
	for _, idx := range []int{2, 4, 0, 3, 1} {
		s, err := nodes[idx].SignPayload(corePayload)
		if err != nil {
			log.Fatalf("sign node %d: %v", idx+1, err)
		}
		sigsA2 = append(sigsA2, *s)
	}
	tsA2, _, err := AggregateSignatures(committee, corePayload, sigsA2)
	if err != nil {
		log.Fatalf("aggregate sig A2: %v", err)
	}

	// 子集 B: {3, 4, 5, 6, 7}
	var sigsB []NodeSignature
	for _, idx := range []int{2, 3, 4, 5, 6} {
		s, err := nodes[idx].SignPayload(corePayload)
		if err != nil {
			log.Fatalf("sign node %d: %v", idx+1, err)
		}
		sigsB = append(sigsB, *s)
	}
	tsB, _, err := AggregateSignatures(committee, corePayload, sigsB)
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

	fmt.Printf("[4] Non-Interactive Threshold Signing (Deterministic ML-DSA-44 + Witness Separation)\n")
	fmt.Printf("    Threshold Sig Size (5/7)       : %d bytes\n", len(tsA.Bytes()))
	fmt.Printf("    Same Subset Re-ordered Identical: %v\n", VerifyDeterministicWitnessEqual(tsA, tsA2))
	fmt.Printf("    CorePayloadHash (State ID)      : %s (invariant across ANY 5/7 subset)\n", hex.EncodeToString(coreHash[:16])+"...")
	fmt.Printf("    Witness A Hash ({1..5})         : %s\n", hex.EncodeToString(hashSigA[:16])+"...")
	fmt.Printf("    Witness B Hash ({3..7})         : %s\n\n", hex.EncodeToString(hashSigB[:16])+"...")

	// 5. MPCitH-VE 可验证加密：实现入块前拦截无效密文 + 解密端 O(1) 委员会防作恶
	t2 := time.Now()
	veEnv, err := EncryptVerifiable(committee, plaintext)
	if err != nil {
		log.Fatalf("encrypt verifiable: %v", err)
	}
	veEncElapsed := time.Since(t2)

	t3 := time.Now()
	if _, err := VerifyEnvelopeProof(committee, veEnv); err != nil {
		log.Fatalf("verify envelope proof: %v", err)
	}
	veVerifyElapsed := time.Since(t3)

	// 模拟恶意用户篡改其中 1 个节点的封装包，验证解密前提前拦截
	tampered := *veEnv
	tampered.RepProofs = veEnv.RepProofs
	tampered.RepProofs[0].UnopenedPackages = append([]NodeCipherPackage(nil), veEnv.RepProofs[0].UnopenedPackages...)
	tampered.RepProofs[0].UnopenedPackages[1].MaskedShare[0] ^= 0xff
	intercepted := false
	if _, err := VerifyEnvelopeProof(committee, &tampered); err != nil {
		intercepted = true
	}

	t4 := time.Now()
	var veShares []VerifiableDecryptionShare
	veForged, err := nodes[1].PartialDecryptVerifiable(veEnv)
	if err != nil {
		log.Fatalf("ve partial decrypt node 2: %v", err)
	}
	for j := range veForged.Shares {
		veForged.Shares[j][0] ^= 0xaa
	}
	veShares = append(veShares, *veForged)
	for _, idx := range honestIndices {
		ds, err := nodes[idx].PartialDecryptVerifiable(veEnv)
		if err != nil {
			log.Fatalf("ve partial decrypt node %d: %v", idx+1, err)
		}
		veShares = append(veShares, *ds)
	}
	veRecovered, veRejected, err := AggregateDecryptVerifiable(committee, veEnv, veShares)
	if err != nil {
		log.Fatalf("ve aggregate decrypt: %v", err)
	}
	veDecElapsed := time.Since(t4)

	fmt.Printf("[5] MPCitH-VE Verifiable Encryption (N=%d, tau=%d, ML-KEM-512 ECOM)\n", MPCParties, MPCRepetitions)
	fmt.Printf("    Proof + Ciphertext Size : %d bytes (%.1f KB)\n", veEnv.ProofAndCiphertextBytes(), float64(veEnv.ProofAndCiphertextBytes())/1024.0)
	fmt.Printf("    Prove / Verify Latency  : %v / %v\n", veEncElapsed, veVerifyElapsed)
	fmt.Printf("    Bad Ciphertext Intercept: %v (caught before decryption!)\n", intercepted)
	fmt.Printf("    Cheater Rejected        : Node %v\n", veRejected)
	fmt.Printf("    Decrypt Latency         : %v | Recovered: %q\n", veDecElapsed, string(veRecovered))
}
