package xincrement

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/rangecheck"
)

// curveCoefficients returns the short Weierstrass coefficients (a, b) for the
// curve over field F, reading them from sw_emulated.GetCurveParams where
// registered. BLS12-377 (y²=x³+1) is handled explicitly since it is not in
// the emulated registry.
func curveCoefficients[F emulated.FieldParams]() (a, b *big.Int) {
	var t F
	if t.Modulus().Cmp(emulated.BLS12377Fp{}.Modulus()) == 0 {
		return big.NewInt(0), big.NewInt(1)
	}
	p := sw_emulated.GetCurveParams[F]()
	return p.A, p.B
}

const T = 256 // x-increment window: 2^{-256} failure rate with T=256

// NativeCircuit verifies R_x natively over any short Weierstrass curve y²=x³+A·x+B.
// A and B are curve coefficients; S is the 2-adicity v₂(q-1), controlling the
// inverse-exclusion witness chain Z^{2^S} = Y (S squarings).
//
// Instantiate as:
//
//	&NativeCircuit{A: 0, B: 3, S: 1}   — BN254/Grumpkin      (j = 0, compile over GRUMPKIN)
//	&NativeCircuit{A: 0, B: 1, S: 46}  — BLS12-377/BW6-761   (j = 0, compile over BW6_761)
//	&NativeCircuit{A: -3, B: 1, S: 1}  — j≠0 synthetic       (compile over BN254)
type NativeCircuit struct {
	M frontend.Variable
	X frontend.Variable
	Y frontend.Variable
	K frontend.Variable
	Z frontend.Variable
	A int64 `gnark:"-"` // curve coefficient a (0 for j=0 curves)
	B int64 `gnark:"-"` // curve coefficient b
	S int   `gnark:"-"` // 2-adicity exponent for inverse exclusion
}

func (c *NativeCircuit) Define(api frontend.API) error {
	// (1) Curve equation: Y² = X³ + A·X + B
	lhs := api.Mul(c.Y, c.Y)
	rhs := api.Mul(c.X, c.X)
	rhs = api.Mul(rhs, c.X)
	rhs = api.Add(rhs, api.Mul(c.A, c.X))
	rhs = api.Add(rhs, c.B)
	api.AssertIsEqual(lhs, rhs)

	// (2) Encoding: X = M*T + K
	api.AssertIsEqual(c.X, api.Add(api.Mul(c.M, T), c.K))

	// (3) Range: 0 ≤ K < T = 256 (K fits in 8 bits)
	rangecheck.New(api).Check(c.K, 8)

	// (4) 2^S-th power witness: Z^{2^S} = Y (S squarings)
	w := c.Z
	for i := 0; i < c.S; i++ {
		w = api.Mul(w, w)
	}
	api.AssertIsEqual(w, c.Y)

	return nil
}

// EmulatedCircuit verifies R_x via emulated arithmetic over any curve y²=x³+a·x+b.
// Curve coefficients (a, b) are read from the field type F via curveCoefficients[F].
// S is v₂(q-1), the 2-adicity exponent for the inverse-exclusion witness chain.
//
// Instantiate as:
//
//	&EmulatedCircuit[emulated.BN254Fp]{S: 1}     — BN254      (compile over BN254)
//	&EmulatedCircuit[emulated.BLS12377Fp]{S: 46} — BLS12-377  (compile over BN254)
//	&EmulatedCircuit[emulated.P256Fp]{S: 1}      — P-256      (compile over BN254)
type EmulatedCircuit[F emulated.FieldParams] struct {
	M emulated.Element[F]
	X emulated.Element[F]
	Y emulated.Element[F]
	K frontend.Variable
	Z emulated.Element[F]
	S int `gnark:"-"` // 2-adicity exponent v₂(q-1) for inverse exclusion
}

func (c *EmulatedCircuit[F]) Define(api frontend.API) error {
	fp, err := emulated.NewField[F](api)
	if err != nil {
		return err
	}

	// (1) Curve equation: Y² = X³ + a·X + b
	// a and b are read from the field type F; a is stored as its positive
	// representative mod q (e.g. q-3 for P-256), so fp.NewElement handles it correctly.
	a, b := curveCoefficients[F]()
	lhs := fp.Mul(&c.Y, &c.Y)
	x2 := fp.Mul(&c.X, &c.X)
	rhs := fp.Mul(x2, &c.X)
	if a.Sign() != 0 {
		aVal := fp.NewElement(a)
		rhs = fp.Add(rhs, fp.Mul(aVal, &c.X))
	}
	bVal := fp.NewElement(b)
	rhs = fp.Add(rhs, bVal)
	fp.AssertIsEqual(lhs, rhs)

	// (2) Encoding: X = M*T + K
	Tconst := fp.NewElement(big.NewInt(T))
	// K is a native variable fitting in one 64-bit limb; fp.NewElement handles it field-agnostically.
	var fparams F
	nbLimbs := int(fparams.NbLimbs())
	limbsK := make([]frontend.Variable, nbLimbs)
	limbsK[0] = c.K
	for i := 1; i < nbLimbs; i++ {
		limbsK[i] = 0
	}
	kEmulated := fp.NewElement(limbsK)
	fp.AssertIsEqual(&c.X, fp.Add(fp.Mul(&c.M, Tconst), kEmulated))

	// (3) Range: 0 ≤ K < T = 256 (K fits in 8 bits)
	rangecheck.New(api).Check(c.K, 8)

	// (4) 2^S-th power witness: Z^{2^S} = Y (S squarings)
	w := &c.Z
	for i := 0; i < c.S; i++ {
		w = fp.Mul(w, w)
	}
	fp.AssertIsEqual(w, &c.Y)

	return nil
}
