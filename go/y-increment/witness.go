package yincrement

import (
	"fmt"
	"math/big"

	grumpkinfp "github.com/consensys/gnark-crypto/ecc/grumpkin/fp"
	p256fp "github.com/consensys/gnark-crypto/ecc/secp256r1/fp"
	"github.com/consensys/gnark/std/math/emulated"
	pp254 "github.com/yelhousni/fp2-cbrt/fp/pp254"
	pp377 "github.com/yelhousni/fp2-cbrt/fp/pp377"

	"map-to-curve/go/internal/grumpkin"
	"map-to-curve/go/internal/p256"
)

// buildNativeBN254Witness searches k in [0,T) for a valid y = m*T+k on BN254
// (y²=x³+3 over BN254 Fp = Grumpkin scalar field) where x = cbrt(y²-3).
func buildNativeBN254Witness(m int64) (*NativeCircuit, error) {
	var b3 pp254.Element
	b3.SetInt64(3)
	for k := int64(0); k < T; k++ {
		var y, x, rhs pp254.Element
		y.SetInt64(m*T + k)
		rhs.Mul(&y, &y)
		rhs.Sub(&rhs, &b3)
		if x.Cbrt(&rhs) == nil {
			continue
		}
		var xBig, yBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		return &NativeCircuit{M: m, X: &xBig, Y: &yBig, K: k, B: 3}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildNativeBLS12377Witness searches k in [0,T) for a valid y = m*T+k on BLS12-377
// (y²=x³+1 over BLS12-377 Fp) where x = cbrt(y²-1).
func buildNativeBLS12377Witness(m int64) (*NativeCircuit, error) {
	var b1 pp377.Element
	b1.SetUint64(1)
	for k := int64(0); k < T; k++ {
		var y, x, rhs pp377.Element
		y.SetInt64(m*T + k)
		rhs.Mul(&y, &y)
		rhs.Sub(&rhs, &b1)
		if x.Cbrt(&rhs) == nil {
			continue
		}
		var xBig, yBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		return &NativeCircuit{M: m, X: &xBig, Y: &yBig, K: k, B: 1}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildNativeGrumpkinWitness searches k in [0,T) for a valid y = m*T+k on Grumpkin
// (y²=x³-17 over Grumpkin Fp = BN254 Fr) where x = cbrt(y²+17).
func buildNativeGrumpkinWitness(m int64) (*NativeCircuit, error) {
	var b17 grumpkinfp.Element
	b17.SetInt64(17)
	for k := int64(0); k < T; k++ {
		var y, rhs grumpkinfp.Element
		y.SetInt64(m*T + k)
		rhs.Square(&y)
		rhs.Add(&rhs, &b17)

		x := grumpkin.Cbrt(&rhs)
		if x == nil {
			continue
		}

		var xBig, yBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		return &NativeCircuit{M: m, X: &xBig, Y: &yBig, K: k, B: -17}, nil
	}
	return nil, fmt.Errorf("no valid k found for Grumpkin m=%d", m)
}

// buildEmulatedBN254Witness searches k in [0,T) for a valid y = m*T+k on BN254
// (y²=x³+3 over BN254 Fp) where x = cbrt(y²-3).
func buildEmulatedBN254Witness(m int64) (*EmulatedCircuit[emulated.BN254Fp], error) {
	var b3 pp254.Element
	b3.SetInt64(3)
	for k := int64(0); k < T; k++ {
		var y, x, rhs pp254.Element
		y.SetInt64(m*T + k)
		rhs.Mul(&y, &y)
		rhs.Sub(&rhs, &b3)
		if x.Cbrt(&rhs) == nil {
			continue
		}
		var xBig, yBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		return &EmulatedCircuit[emulated.BN254Fp]{
			M: emulated.ValueOf[emulated.BN254Fp](new(big.Int).SetInt64(m)),
			X: emulated.ValueOf[emulated.BN254Fp](&xBig),
			Y: emulated.ValueOf[emulated.BN254Fp](&yBig),
			K: k,
		}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildEmulatedBLS12377Witness searches k in [0,T) for a valid y = m*T+k on BLS12-377
// (y²=x³+1 over BLS12-377 Fp) where x = cbrt(y²-1).
func buildEmulatedBLS12377Witness(m int64) (*EmulatedCircuit[emulated.BLS12377Fp], error) {
	var b1 pp377.Element
	b1.SetUint64(1)
	for k := int64(0); k < T; k++ {
		var y, x, rhs pp377.Element
		y.SetInt64(m*T + k)
		rhs.Mul(&y, &y)
		rhs.Sub(&rhs, &b1)
		if x.Cbrt(&rhs) == nil {
			continue
		}
		var xBig, yBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		return &EmulatedCircuit[emulated.BLS12377Fp]{
			M: emulated.ValueOf[emulated.BLS12377Fp](new(big.Int).SetInt64(m)),
			X: emulated.ValueOf[emulated.BLS12377Fp](&xBig),
			Y: emulated.ValueOf[emulated.BLS12377Fp](&yBig),
			K: k,
		}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildEmulatedP256Witness searches k in [0,T_P256) for a valid y = m*T_P256+k on P-256
// (y²=x³-3x+b over P-256 Fp) using CardanoRootsP256 to recover x from each candidate y.
func buildEmulatedP256Witness(m int64) (*EmulatedCircuit[emulated.P256Fp], error) {
	_, bInt := curveCoefficients[emulated.P256Fp]()
	var bElem p256fp.Element
	bElem.SetBigInt(bInt)
	for k := int64(0); k < T; k++ {
		var y, y2, c p256fp.Element
		y.SetInt64(m*T + k)
		y2.Square(&y)
		c.Sub(&bElem, &y2) // c = b - y²  (so x³-3x+c = 0 via y²=x³-3x+b → c=b-y²)
		roots := p256.CardanoRootsP256(c)
		if len(roots) == 0 {
			continue
		}
		var xBig, yBig big.Int
		roots[0].BigInt(&xBig)
		y.BigInt(&yBig)
		return &EmulatedCircuit[emulated.P256Fp]{
			M: emulated.ValueOf[emulated.P256Fp](new(big.Int).SetInt64(m)),
			X: emulated.ValueOf[emulated.P256Fp](&xBig),
			Y: emulated.ValueOf[emulated.P256Fp](&yBig),
			K: k,
		}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}
