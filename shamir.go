package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ShamirPrime is the Fermat prime F_4 = 65537 (2^16 + 1), which allows lossless
// packing of 2 secret bytes per field element and clean linear parity checks in ZK-STARK AIR.
const ShamirPrime uint32 = 65537

// ShareFp represents one Shamir secret share over F_65537 (X in 1..255).
type ShareFp struct {
	X uint32
	Y []uint32
}

func fpAdd(a, b uint32) uint32 {
	s := a + b
	if s >= ShamirPrime {
		s -= ShamirPrime
	}
	return s
}

func fpSub(a, b uint32) uint32 {
	if a >= b {
		return a - b
	}
	return a + ShamirPrime - b
}

func fpMul(a, b uint32) uint32 {
	return uint32((uint64(a) * uint64(b)) % uint64(ShamirPrime))
}

func fpPow(a, exp uint32) uint32 {
	res := uint32(1)
	base := a % ShamirPrime
	for exp > 0 {
		if exp&1 != 0 {
			res = fpMul(res, base)
		}
		base = fpMul(base, base)
		exp >>= 1
	}
	return res
}

func fpInv(a uint32) uint32 {
	if a%ShamirPrime == 0 {
		panic("division by zero in F_65537")
	}
	return fpPow(a, ShamirPrime-2)
}

func fpDiv(a, b uint32) uint32 {
	return fpMul(a, fpInv(b))
}

func randomFpElement() (uint32, error) {
	var buf [4]byte
	for {
		if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
			return 0, err
		}
		// Sample uniformly in [0, 2^17) and reject >= 65537 (~50% acceptance, zero heap allocs).
		v := binary.BigEndian.Uint32(buf[:]) & 0x1ffff
		if v < ShamirPrime {
			return v, nil
		}
	}
}

// EncodeBytesToFp losslessly encodes an even-length byte slice into F_65537 elements (2 bytes per element).
func EncodeBytesToFp(secret []byte) ([]uint32, error) {
	if len(secret) == 0 || len(secret)%2 != 0 {
		return nil, fmt.Errorf("secret length must be non-empty and even, got %d", len(secret))
	}
	elems := make([]uint32, len(secret)/2)
	for i := range elems {
		elems[i] = uint32(binary.BigEndian.Uint16(secret[i*2 : i*2+2]))
	}
	return elems, nil
}

// DecodeFpToBytes decodes F_65537 elements back into bytes of expected length.
func DecodeFpToBytes(elems []uint32, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen%2 != 0 || len(elems) != outLen/2 {
		return nil, fmt.Errorf("invalid decode length: %d elements for %d bytes", len(elems), outLen)
	}
	out := make([]byte, outLen)
	for i, v := range elems {
		if v >= 65536 {
			return nil, fmt.Errorf("decoded element %d (%d) exceeds 16-bit byte range", i, v)
		}
		binary.BigEndian.PutUint16(out[i*2:i*2+2], uint16(v))
	}
	return out, nil
}

// SplitShamirFp splits an even-length secret into total shares with threshold t over F_65537.
// Evaluation points are X = 1..total.
func SplitShamirFp(secret []byte, threshold, total int) ([]ShareFp, error) {
	if threshold < 2 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid threshold parameters (%d, %d)", threshold, total)
	}
	elems, err := EncodeBytesToFp(secret)
	if err != nil {
		return nil, err
	}

	shares := make([]ShareFp, total)
	for i := 0; i < total; i++ {
		shares[i] = ShareFp{
			X: uint32(i + 1),
			Y: make([]uint32, len(elems)),
		}
	}

	coeffs := make([]uint32, threshold)
	for pos, sElem := range elems {
		coeffs[0] = sElem
		for d := 1; d < threshold; d++ {
			r, err := randomFpElement()
			if err != nil {
				return nil, fmt.Errorf("random field read failed: %w", err)
			}
			coeffs[d] = r
		}
		for i := 0; i < total; i++ {
			x := shares[i].X
			// Horner's method over F_65537.
			val := uint32(0)
			for d := threshold - 1; d >= 0; d-- {
				val = fpAdd(fpMul(val, x), coeffs[d])
			}
			shares[i].Y[pos] = val
		}
	}

	return shares, nil
}

// InterpolateAtFp evaluates the unique degree < threshold polynomial over F_65537
// passing through the first threshold shares at targetX.
func InterpolateAtFp(shares []ShareFp, threshold int, targetX uint32) ([]uint32, error) {
	if threshold < 2 {
		return nil, fmt.Errorf("invalid threshold %d", threshold)
	}
	if len(shares) < threshold {
		return nil, fmt.Errorf("insufficient shares: got %d, need %d", len(shares), threshold)
	}
	pts := shares[:threshold]
	elemLen := len(pts[0].Y)
	if elemLen == 0 {
		return nil, errors.New("empty share payload")
	}

	seen := make(map[uint32]bool, threshold)
	for _, s := range pts {
		if s.X == 0 || s.X >= ShamirPrime {
			return nil, fmt.Errorf("invalid share X=%d", s.X)
		}
		if seen[s.X] {
			return nil, fmt.Errorf("duplicate share X=%d", s.X)
		}
		if len(s.Y) != elemLen {
			return nil, errors.New("inconsistent share length")
		}
		for _, v := range s.Y {
			if v >= ShamirPrime {
				return nil, fmt.Errorf("share element %d out of F_65537 range", v)
			}
		}
		seen[s.X] = true
	}

	lagrange := make([]uint32, threshold)
	for i := 0; i < threshold; i++ {
		num := uint32(1)
		den := uint32(1)
		xi := pts[i].X
		for j := 0; j < threshold; j++ {
			if i == j {
				continue
			}
			xj := pts[j].X
			num = fpMul(num, fpSub(targetX, xj))
			den = fpMul(den, fpSub(xi, xj))
		}
		lagrange[i] = fpDiv(num, den)
	}

	out := make([]uint32, elemLen)
	for pos := 0; pos < elemLen; pos++ {
		var acc uint32
		for i := 0; i < threshold; i++ {
			acc = fpAdd(acc, fpMul(pts[i].Y[pos], lagrange[i]))
		}
		out[pos] = acc
	}
	return out, nil
}

// CombineShamirFp recovers the original secret bytes at X=0 from at least threshold shares.
func CombineShamirFp(shares []ShareFp, threshold, secretLen int) ([]byte, error) {
	elems, err := InterpolateAtFp(shares, threshold, 0)
	if err != nil {
		return nil, err
	}
	return DecodeFpToBytes(elems, secretLen)
}

// VerifySharesConsistentFp verifies that all provided shares are well-formed and lie on
// the exact same degree < threshold polynomial over F_65537.
func VerifySharesConsistentFp(shares []ShareFp, threshold int) error {
	if len(shares) < threshold {
		return fmt.Errorf("insufficient shares to verify consistency: got %d, need %d", len(shares), threshold)
	}
	if _, err := InterpolateAtFp(shares[:threshold], threshold, 0); err != nil {
		return err
	}
	for i := threshold; i < len(shares); i++ {
		expected, err := InterpolateAtFp(shares[:threshold], threshold, shares[i].X)
		if err != nil {
			return err
		}
		if len(expected) != len(shares[i].Y) {
			return errors.New("inconsistent share element count")
		}
		for j := range expected {
			if expected[j] != shares[i].Y[j] {
				return fmt.Errorf("share X=%d violates degree-%d Shamir polynomial at element %d", shares[i].X, threshold-1, j)
			}
		}
	}
	return nil
}
