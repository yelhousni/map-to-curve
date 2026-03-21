package xincrement

import (
	"fmt"
	"math/big"

	bls12377fp "github.com/consensys/gnark-crypto/ecc/bls12-377/fp"
	bn254fp "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr" // = grumpkin/fp; used here for P-256 native witness over BN254 Fr
	grumpkinfp "github.com/consensys/gnark-crypto/ecc/grumpkin/fp"
	p256fp "github.com/consensys/gnark-crypto/ecc/secp256r1/fp"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
	pp377 "github.com/yelhousni/fp2-cbrt/fp/pp377"
	"map-to-curve/go/internal/grumpkin"
)

// p256Coefficients reads a, b for P-256 from sw_emulated (via crypto/elliptic).
func p256Coefficients() (a, b *big.Int) {
	p := sw_emulated.GetP256Params()
	return p.A, p.B
}

// buildNativeBN254Witness searches k in [0,T) for a valid x = m*T+k on BN254
// (y²=x³+3 over BN254 Fp, compile over GRUMPKIN) with z = sqrt(y).
func buildNativeBN254Witness(m int64) (*NativeCircuit, error) {
	var b3 bn254fp.Element
	b3.SetInt64(3)
	for k := int64(0); k < T; k++ {
		var x, y, z, rhs bn254fp.Element
		x.SetInt64(m*T + k)
		rhs.Square(&x)
		rhs.Mul(&rhs, &x)
		rhs.Add(&rhs, &b3)
		if y.Sqrt(&rhs) == nil {
			continue
		}
		if z.Sqrt(&y) == nil {
			y.Neg(&y)
			if z.Sqrt(&y) == nil {
				continue
			}
		}
		var xBig, yBig, zBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &NativeCircuit{M: m, X: &xBig, Y: &yBig, K: k, Z: &zBig, B: 3, S: 1}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildNativeBLS12377Witness builds a NativeCircuit{B:1,S:46} witness using the
// reverse approach: pick r, compute y = r^{2^46}, find x = cbrt(y²-1), then
// compute z by applying sqrt 46 times to y (so z^{2^46} = y).
// S=46 makes forward k-iteration infeasible (1/2^46 success rate per trial).
func buildNativeBLS12377Witness() (*NativeCircuit, error) {
	var b1 bls12377fp.Element
	b1.SetUint64(1)
	for seed := int64(1); seed <= 10000; seed++ {
		var r, y bls12377fp.Element
		r.SetInt64(seed*31337 + 7)
		y = r
		for i := 0; i < 46; i++ {
			y.Square(&y)
		}
		var y2, rhs bls12377fp.Element
		y2.Square(&y)
		rhs.Sub(&y2, &b1)
		var rhsBig big.Int
		rhs.BigInt(&rhsBig)
		var xpp pp377.Element
		xpp.SetBigInt(&rhsBig)
		var xCbrt pp377.Element
		if xCbrt.Cbrt(&xpp) == nil {
			continue
		}
		var xBig big.Int
		xCbrt.BigInt(&xBig)
		kBig := new(big.Int).Mod(&xBig, big.NewInt(T))
		if kBig.Sign() < 0 || kBig.Cmp(big.NewInt(T)) >= 0 {
			continue
		}
		mBig := new(big.Int).Sub(&xBig, kBig)
		mBig.Div(mBig, big.NewInt(T))
		if mBig.Sign() < 0 {
			continue
		}
		z := y
		valid := true
		for i := 0; i < 46; i++ {
			var tmp bls12377fp.Element
			if tmp.Sqrt(&z) == nil {
				valid = false
				break
			}
			z = tmp
		}
		if !valid {
			continue
		}
		var yBig, zBig big.Int
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &NativeCircuit{M: mBig, X: &xBig, Y: &yBig, K: kBig, Z: &zBig, B: 1, S: 46}, nil
	}
	return nil, fmt.Errorf("no valid witness found for BLS12-377")
}

// buildNativeGrumpkinWitness builds a NativeCircuit{B:-17,S:28} witness using the
// reverse approach: pick r, compute y = r^{2^28}, find x = cbrt(y²+17),
// then derive m, k from x and z from y via repeated sqrt.
// Arithmetic is over Grumpkin Fp (= BN254 Fr).
func buildNativeGrumpkinWitness() (*NativeCircuit, error) {
	var b17 grumpkinfp.Element
	b17.SetInt64(17)
	for seed := int64(1); seed <= 100000; seed++ {
		var r, y grumpkinfp.Element
		r.SetInt64(seed*31337 + 7)
		y = r
		for i := 0; i < 28; i++ {
			y.Square(&y)
		}
		// x³ = y² + 17 (since curve is y²=x³-17)
		var y2, rhs grumpkinfp.Element
		y2.Square(&y)
		rhs.Add(&y2, &b17)

		x := grumpkin.Cbrt(&rhs)
		if x == nil {
			continue
		}

		var xBig big.Int
		x.BigInt(&xBig)
		kBig := new(big.Int).Mod(&xBig, big.NewInt(T))
		mBig := new(big.Int).Sub(&xBig, kBig)
		mBig.Div(mBig, big.NewInt(T))
		if mBig.Sign() < 0 {
			continue
		}

		// compute z by taking sqrt 28 times from y
		z := y
		valid := true
		for i := 0; i < 28; i++ {
			var tmp grumpkinfp.Element
			if tmp.Sqrt(&z) == nil {
				valid = false
				break
			}
			z = tmp
		}
		if !valid {
			continue
		}

		var yBig, zBig big.Int
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &NativeCircuit{M: mBig, X: &xBig, Y: &yBig, K: kBig, Z: &zBig, B: -17, S: 28}, nil
	}
	return nil, fmt.Errorf("no valid witness found for Grumpkin")
}

// buildNativeP256Witness searches k in [0,T) for a valid x = m*T+k where
// y²=x³-3x+1 holds over BN254 Fr (the native compilation field for ecc.BN254),
// used to test NativeCircuit{A:-3,B:1,S:1}.
func buildNativeP256Witness(m int64) (*NativeCircuit, error) {
	var b1 bn254fr.Element
	b1.SetUint64(1)
	for k := int64(0); k < T; k++ {
		var x, y, z, rhs, ax bn254fr.Element
		x.SetInt64(m*T + k)
		rhs.Square(&x)
		rhs.Mul(&rhs, &x)
		ax.SetInt64(-3)
		ax.Mul(&ax, &x)
		rhs.Add(&rhs, &ax)
		rhs.Add(&rhs, &b1)
		if y.Sqrt(&rhs) == nil {
			continue
		}
		if z.Sqrt(&y) == nil {
			y.Neg(&y)
			if z.Sqrt(&y) == nil {
				continue
			}
		}
		var xBig, yBig, zBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &NativeCircuit{M: m, X: &xBig, Y: &yBig, K: k, Z: &zBig, A: -3, B: 1, S: 1}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildEmulatedBN254Witness searches k in [0,T) for a valid x = m*T+k on BN254
// (y²=x³+3 over BN254 Fp) and returns a complete EmulatedCircuit[BN254Fp] assignment.
func buildEmulatedBN254Witness(m int64) (*EmulatedCircuit[emulated.BN254Fp], error) {
	var b3 bn254fp.Element
	b3.SetInt64(3)
	for k := int64(0); k < T; k++ {
		var x, y, z, rhs bn254fp.Element
		x.SetInt64(m*T + k)
		rhs.Square(&x)
		rhs.Mul(&rhs, &x)
		rhs.Add(&rhs, &b3)
		if y.Sqrt(&rhs) == nil {
			continue
		}
		if z.Sqrt(&y) == nil {
			y.Neg(&y)
			if z.Sqrt(&y) == nil {
				continue
			}
		}
		var xBig, yBig, zBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &EmulatedCircuit[emulated.BN254Fp]{
			M: emulated.ValueOf[emulated.BN254Fp](new(big.Int).SetInt64(m)),
			X: emulated.ValueOf[emulated.BN254Fp](&xBig),
			Y: emulated.ValueOf[emulated.BN254Fp](&yBig),
			K: k,
			Z: emulated.ValueOf[emulated.BN254Fp](&zBig),
			S: 1,
		}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}

// buildEmulatedBLS12377Witness builds an EmulatedCircuit[BLS12377Fp]{B:1,S:46} witness
// using the reverse approach: pick r, compute y = r^{2^46}, find x = cbrt(y²-1).
// S=46 makes forward k-iteration infeasible (1/2^46 success rate per trial).
func buildEmulatedBLS12377Witness() (*EmulatedCircuit[emulated.BLS12377Fp], error) {
	var b1 bls12377fp.Element
	b1.SetUint64(1)
	for seed := int64(1); seed <= 10000; seed++ {
		var r, y bls12377fp.Element
		r.SetInt64(seed*31337 + 7)
		y = r
		for i := 0; i < 46; i++ {
			y.Square(&y)
		}
		var y2, rhs bls12377fp.Element
		y2.Square(&y)
		rhs.Sub(&y2, &b1)
		var rhsBig big.Int
		rhs.BigInt(&rhsBig)
		var xpp pp377.Element
		xpp.SetBigInt(&rhsBig)
		var xCbrt pp377.Element
		if xCbrt.Cbrt(&xpp) == nil {
			continue
		}
		var xBig big.Int
		xCbrt.BigInt(&xBig)
		kBig := new(big.Int).Mod(&xBig, big.NewInt(T))
		if kBig.Sign() < 0 || kBig.Cmp(big.NewInt(T)) >= 0 {
			continue
		}
		mBig := new(big.Int).Sub(&xBig, kBig)
		mBig.Div(mBig, big.NewInt(T))
		if mBig.Sign() < 0 {
			continue
		}
		z := y
		valid := true
		for i := 0; i < 46; i++ {
			var tmp bls12377fp.Element
			if tmp.Sqrt(&z) == nil {
				valid = false
				break
			}
			z = tmp
		}
		if !valid {
			continue
		}
		var yBig, zBig big.Int
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &EmulatedCircuit[emulated.BLS12377Fp]{
			M: emulated.ValueOf[emulated.BLS12377Fp](mBig),
			X: emulated.ValueOf[emulated.BLS12377Fp](&xBig),
			Y: emulated.ValueOf[emulated.BLS12377Fp](&yBig),
			K: kBig,
			Z: emulated.ValueOf[emulated.BLS12377Fp](&zBig),
			S: 46,
		}, nil
	}
	return nil, fmt.Errorf("no valid witness found for BLS12-377 emulated")
}

// buildP256EmulatedWitness searches k in [0,T) for a valid x = m*T+k where
// y²=x³+a·x+b holds over P-256 Fp (secp256r1), with a, b the actual P-256 coefficients.
func buildP256EmulatedWitness(m int64) (*EmulatedCircuit[emulated.P256Fp], error) {
	aInt, bInt := p256Coefficients()
	var bElem p256fp.Element
	bElem.SetBigInt(bInt)
	// a = p-3 (positive representative of -3 mod p); convert to int64 for SetInt64(-3)
	for k := int64(0); k < T; k++ {
		var x, y, z, rhs, ax p256fp.Element
		x.SetInt64(m*T + k)
		rhs.Square(&x)
		rhs.Mul(&rhs, &x)
		ax.SetBigInt(aInt)
		ax.Mul(&ax, &x)
		rhs.Add(&rhs, &ax)
		rhs.Add(&rhs, &bElem) // x³ + a·x + b
		if y.Sqrt(&rhs) == nil {
			continue
		}
		if z.Sqrt(&y) == nil {
			y.Neg(&y)
			if z.Sqrt(&y) == nil {
				continue
			}
		}
		var xBig, yBig, zBig big.Int
		x.BigInt(&xBig)
		y.BigInt(&yBig)
		z.BigInt(&zBig)
		return &EmulatedCircuit[emulated.P256Fp]{
			M: emulated.ValueOf[emulated.P256Fp](new(big.Int).SetInt64(m)),
			X: emulated.ValueOf[emulated.P256Fp](&xBig),
			Y: emulated.ValueOf[emulated.P256Fp](&yBig),
			K: k,
			Z: emulated.ValueOf[emulated.P256Fp](&zBig),
			S: 1,
		}, nil
	}
	return nil, fmt.Errorf("no valid k found for m=%d", m)
}
