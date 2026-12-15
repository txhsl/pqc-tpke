package main

import (
	"crypto/rand"
	"io"
	"testing"
)

func setupBenchCommittee(b *testing.B) ([]*Node, *CommitteePublicKey, VerifiableKEMBackend) {
	b.Helper()
	nodes := make([]*Node, DefaultTotal)
	pubs := make([]NodePublicIdentity, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		n, err := GenerateRandomNode(i + 1)
		if err != nil {
			b.Fatalf("GenerateRandomNode(%d): %v", i+1, err)
		}
		nodes[i] = n
		pubs[i] = n.PublicIdentity()
	}
	committee, err := NewCommitteePublicKeyWithRank(DefaultThreshold, DefaultModuleRank, pubs)
	if err != nil {
		b.Fatalf("NewCommitteePublicKeyWithRank: %v", err)
	}
	return nodes, committee, &InsecureMockBackend{}
}

func makeBenchPayload(b *testing.B, size int) []byte {
	b.Helper()
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		b.Fatal(err)
	}
	return buf
}

func BenchmarkShamirFpSplit_5of7(b *testing.B) {
	secret := makeBenchPayload(b, AESKeySize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SplitShamirFp(secret, DefaultThreshold, DefaultTotal); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkShamirFpCombine_5of7(b *testing.B) {
	secret := makeBenchPayload(b, AESKeySize)
	shares, err := SplitShamirFp(secret, DefaultThreshold, DefaultTotal)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := CombineShamirFp(shares[:DefaultThreshold], DefaultThreshold, AESKeySize); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkEncryptSize(b *testing.B, size int) {
	_, committee, backend := setupBenchCommittee(b)
	payload := makeBenchPayload(b, size)
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Encrypt(backend, committee, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncrypt_1KB(b *testing.B)   { benchmarkEncryptSize(b, 1024) }
func BenchmarkEncrypt_64KB(b *testing.B)  { benchmarkEncryptSize(b, 64*1024) }
func BenchmarkEncrypt_128KB(b *testing.B) { benchmarkEncryptSize(b, 128*1024) }

func benchmarkVerifyEnvelopeSize(b *testing.B, size int) {
	_, committee, backend := setupBenchCommittee(b)
	payload := makeBenchPayload(b, size)
	env, err := Encrypt(backend, committee, payload)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyEnvelope(backend, committee, env); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyEnvelope_1KB(b *testing.B)   { benchmarkVerifyEnvelopeSize(b, 1024) }
func BenchmarkVerifyEnvelope_128KB(b *testing.B) { benchmarkVerifyEnvelopeSize(b, 128*1024) }

func BenchmarkPartialDecrypt_Node(b *testing.B) {
	nodes, committee, backend := setupBenchCommittee(b)
	payload := makeBenchPayload(b, 128*1024)
	env, err := Encrypt(backend, committee, payload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := nodes[0].PartialDecrypt(backend, committee, env); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkAggregateDecryptSize(b *testing.B, size int) {
	nodes, committee, backend := setupBenchCommittee(b)
	payload := makeBenchPayload(b, size)
	env, err := Encrypt(backend, committee, payload)
	if err != nil {
		b.Fatal(err)
	}
	shares := make([]DecryptionShare, DefaultThreshold)
	for i := 0; i < DefaultThreshold; i++ {
		ds, err := nodes[i].PartialDecrypt(backend, committee, env)
		if err != nil {
			b.Fatal(err)
		}
		shares[i] = *ds
	}
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := AggregateDecrypt(backend, committee, env, shares); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAggregateDecrypt_1KB(b *testing.B)   { benchmarkAggregateDecryptSize(b, 1024) }
func BenchmarkAggregateDecrypt_64KB(b *testing.B)  { benchmarkAggregateDecryptSize(b, 64*1024) }
func BenchmarkAggregateDecrypt_128KB(b *testing.B) { benchmarkAggregateDecryptSize(b, 128*1024) }

func BenchmarkSignPayload_MLDSA44(b *testing.B) {
	nodes, _, _ := setupBenchCommittee(b)
	payload := makeBenchPayload(b, 256)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := nodes[0].SignPayload(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAggregateSignatures_5of7(b *testing.B) {
	nodes, committee, _ := setupBenchCommittee(b)
	payload := makeBenchPayload(b, 256)
	sigs := make([]NodeSignature, DefaultThreshold)
	for i := 0; i < DefaultThreshold; i++ {
		s, err := nodes[i].SignPayload(payload)
		if err != nil {
			b.Fatal(err)
		}
		sigs[i] = *s
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := AggregateSignatures(committee, payload, sigs); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyThresholdSignature_5of7(b *testing.B) {
	nodes, committee, _ := setupBenchCommittee(b)
	payload := makeBenchPayload(b, 256)
	sigs := make([]NodeSignature, DefaultThreshold)
	for i := 0; i < DefaultThreshold; i++ {
		s, err := nodes[i].SignPayload(payload)
		if err != nil {
			b.Fatal(err)
		}
		sigs[i] = *s
	}
	ts, _, err := AggregateSignatures(committee, payload, sigs)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyThresholdSignature(committee, payload, ts); err != nil {
			b.Fatal(err)
		}
	}
}
