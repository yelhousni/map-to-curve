package yincrement

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/rangecheck"
)

const T = 256 // y-increment window: 2^{-128} failure rate with T=256

// NativeCircuit verifies R_y natively over any short Weierstrass curve y²=x³+A·x+B.
// A and B are curve coefficients. No Z witness needed.
// A·X is a constant-coefficient linear term: zero extra R1CS constraints vs A=0.
//
// Instantiate as:
//
//	&NativeCircuit{A: 0, B: 3}  — BN254/Grumpkin    (compile over GRUMPKIN)
//	&NativeCircuit{A: 0, B: 1}  — BLS12-377/BW6-761 (compile over BW6_761)
type NativeCircuit struct {
	M frontend.Variable
	X frontend.Variable
	Y frontend.Variable
	K frontend.Variable
	A int64 `gnark:"-"` // curve coefficient a (0 for j=0 curves)
	B int64 `gnark:"-"` // curve coefficient b
}

func (c *NativeCircuit) Define(api frontend.API) error {
	// (1) Y² = X³ + A·X + B
	lhs := api.Mul(c.Y, c.Y)
	rhs := api.Mul(c.X, c.X)
	rhs = api.Mul(rhs, c.X)
	rhs = api.Add(rhs, api.Mul(c.A, c.X))
	rhs = api.Add(rhs, c.B)
	api.AssertIsEqual(lhs, rhs)

	// (2) Encoding: Y = M*T + K
	api.AssertIsEqual(c.Y, api.Add(api.Mul(c.M, T), c.K))

	// (3) Range: 0 ≤ K < T = 256 (K fits in 8 bits)
	rangecheck.New(api).Check(c.K, 8)

	return nil
}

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

// EmulatedCircuit verifies R_y via emulated arithmetic over any curve y²=x³+a·x+b.
// Curve coefficients (a, b) are derived from the field type F
// via curveCoefficients[F].
//
// Instantiate as:
//
//	&EmulatedCircuit[emulated.BN254Fp]{}    — BN254      (compile over BN254)
//	&EmulatedCircuit[emulated.BLS12377Fp]{} — BLS12-377  (compile over BN254)
//	&EmulatedCircuit[emulated.P256Fp]{}     — P-256      (compile over BN254)
type EmulatedCircuit[F emulated.FieldParams] struct {
	M emulated.Element[F]
	X emulated.Element[F]
	Y emulated.Element[F]
	K frontend.Variable
}

func (c *EmulatedCircuit[F]) Define(api frontend.API) error {
	fp, err := emulated.NewField[F](api)
	if err != nil {
		return err
	}

	a, b := curveCoefficients[F]()

	// (1) Curve equation: Y² = X³ + a·X + b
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

	// (2) Encoding: Y = M*T + K
	Tconst := fp.NewElement(big.NewInt(T))
	var fparams F
	nbLimbs := int(fparams.NbLimbs())
	limbsK := make([]frontend.Variable, nbLimbs)
	limbsK[0] = c.K
	for i := 1; i < nbLimbs; i++ {
		limbsK[i] = 0
	}
	kEmulated := fp.NewElement(limbsK)
	fp.AssertIsEqual(&c.Y, fp.Add(fp.Mul(&c.M, Tconst), kEmulated))

	// (3) Range: 0 ≤ K < T
	rangecheck.New(api).Check(c.K, 8)

	return nil
}
