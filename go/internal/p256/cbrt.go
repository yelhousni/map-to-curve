package p256

import (
	"math/big"

	fp "github.com/consensys/gnark-crypto/ecc/secp256r1/fp"
)

// lucasExponent is e = 3⁻¹ mod (q+1) as little-endian uint64 limbs.
// e = 0x5555555500000000555555555555555555555555aaaaaaaaaaaaaaaaaaaaaaab
var lucasExponent = [4]uint64{
	12297829382473034411, // limb 0 (bits   0–63)
	6148914692668172970,  // limb 1 (bits  64–127)
	6148914691236517205,  // limb 2 (bits 128–191)
	6148914689804861440,  // limb 3 (bits 192–255)
}

// omegaFq is a precomputed primitive cube root of unity in Fp (g^{(q−1)/3} ≠ 1).
var omegaFq fp.Element

func init() {
	q := fp.Modulus()

	// Primitive cube root of unity in Fp: smallest g ≥ 2 with g^{(q−1)/3} ≠ 1.
	exp := new(big.Int).Sub(q, big.NewInt(1))
	exp.Div(exp, big.NewInt(3))
	var one fp.Element
	one.SetOne()
	for i := int64(2); ; i++ {
		var g, w fp.Element
		g.SetInt64(i)
		w.Exp(g, exp)
		if !w.Equal(&one) {
			omegaFq = w
			break
		}
	}
}

// FqCbrt sets z = ∛w in Fp (valid for q ≡ 4 mod 9).
// Returns z, or nil if w is not a cubic residue in Fp.
func FqCbrt(z, w *fp.Element) *fp.Element {
	// t = w^{(q−4)/9}, then m = t^8 · w^3 = w^{(8q−5)/9}
	var t, t2, t4, t8, w2, w3 fp.Element
	expByCbrtHelper(&t, w)
	t2.Square(&t)
	t4.Square(&t2)
	t8.Square(&t4)
	w2.Square(w)
	w3.Mul(&w2, w)
	z.Mul(&t8, &w3)
	// verify z³ = w
	var c fp.Element
	c.Square(z).Mul(&c, z)
	if !c.Equal(w) {
		return nil
	}
	return z
}

// Omega returns a primitive cube root of unity in Fp.
func Omega() fp.Element { return omegaFq }

// Cbrt sets z = ∛x in Fp2 using the algebraic torus T₂(Fp).
// For q ≡ 4 mod 9 and β = −1: v₃(q+1) = 0 ensures every element of T₂ has a unique
// cube root; v₃(q−1) = 1 ensures N(x) is a cube in Fp iff x is a cube in Fp2.
// Returns z, or nil if x is not a cubic residue in Fp2.
func (z *E2) Cbrt(x *E2) *E2 {
	// Special case: x ∈ Fp (A1 = 0)
	if x.A1.IsZero() {
		if FqCbrt(&z.A0, &x.A0) == nil {
			return nil
		}
		z.A1.SetZero()
		return z
	}

	// Special case: x = A1·u (A0 = 0)
	// If z = z1·u then z³ = z1³·u³ = −z1³·u, so z1³ = −A1.
	if x.A0.IsZero() {
		var negA1 fp.Element
		negA1.Neg(&x.A1)
		if FqCbrt(&z.A1, &negA1) == nil {
			return nil
		}
		z.A0.SetZero()
		return z.cbrtVerify(x)
	}

	// N = A0² + A1²  (norm of x for β = −1)
	var x0sq, x1sq, norm fp.Element
	x0sq.Square(&x.A0)
	x1sq.Square(&x.A1)
	norm.Add(&x0sq, &x1sq)

	// m = cbrt(N), normInv = 1/N
	m, normInv, ok := cbrtAndNormInverse(&norm)
	if !ok {
		return nil
	}

	// τ = 2·(A0² − A1²)/N  (trace of x^{q−1} on T₂; −β·A1² = +A1² for β = −1)
	var tau fp.Element
	tau.Sub(&x0sq, &x1sq)
	tau.Double(&tau)
	tau.Mul(&tau, &normInv)

	// σ = V_e(τ) where e = 3⁻¹ mod (q+1)
	sigma := lucasV(&tau)

	// Recovery: z₀ = A0/(m·(σ−1)), z₁ = A1/(m·(σ+1))
	var one, d0, d1, d0d1, d0d1Inv fp.Element
	one.SetOne()
	d0.Sub(&sigma, &one)
	d0.Mul(&m, &d0)
	d1.Add(&sigma, &one)
	d1.Mul(&m, &d1)

	d0d1.Mul(&d0, &d1)
	d0d1Inv.Inverse(&d0d1)

	z.A0.Mul(&d1, &d0d1Inv).Mul(&z.A0, &x.A0)
	z.A1.Mul(&d0, &d0d1Inv).Mul(&z.A1, &x.A1)

	return z.cbrtVerify(x)
}

// cbrtVerify checks z³ = x. Non-zero cubic residues have three roots because
// Fp contains primitive cube roots of unity; this implementation returns one.
func (z *E2) cbrtVerify(x *E2) *E2 {
	var c E2
	c.Square(z).Mul(&c, z)
	if !c.Equal(x) {
		return nil
	}
	return z
}

// cbrtAndNormInverse returns m = cbrt(N) and normInv = 1/N using helper t = N^{(q−4)/9}:
//
//	m       = t^8 · N^3  = N^{(8q−5)/9}  (cube root of N when N is a cube)
//	normInv = t^9 · N^2  = N^{q−2}       (= 1/N by Fermat's little theorem)
//
// Returns ok=false if N is not a cubic residue in Fp.
func cbrtAndNormInverse(norm *fp.Element) (m, normInv fp.Element, ok bool) {
	var t, t2, t4, t8, t9, n2, n3 fp.Element
	expByCbrtHelper(&t, norm)
	t2.Square(&t)
	t4.Square(&t2)
	t8.Square(&t4)
	t9.Mul(&t8, &t)
	n2.Square(norm)
	n3.Mul(&n2, norm)
	m.Mul(&t8, &n3)
	normInv.Mul(&t9, &n2)

	// Verify m³ = N; fails iff N is not a cube in Fp.
	var c fp.Element
	c.Square(&m).Mul(&c, &m)
	if !c.Equal(norm) {
		return m, normInv, false
	}
	return m, normInv, true
}

// lucasV computes V_e(alpha, 1) where e = 3⁻¹ mod (q+1), via the binary ladder.
// The Lucas V sequence: V_0 = alpha, V_1 = alpha²−2, V_{n+1} = alpha·V_n − V_{n−1}.
func lucasV(alpha *fp.Element) fp.Element {
	var v0, v1, two fp.Element
	two.SetUint64(2)
	v0.Set(alpha)
	v1.Square(alpha).Sub(&v1, &two)

	var prod fp.Element
	// e has 255 bits; the leading 1 is at bit 254 (encoded in the initialization).
	// Process bits 253 down to 1, then handle bit 0 separately.
	for i := 253; i >= 1; i-- {
		bit := (lucasExponent[i/64] >> uint(i%64)) & 1
		prod.Mul(&v0, &v1).Sub(&prod, alpha)
		if bit == 0 {
			v1.Set(&prod)
			v0.Square(&v0).Sub(&v0, &two)
		} else {
			v0.Set(&prod)
			v1.Square(&v1).Sub(&v1, &two)
		}
	}
	// Bit 0 is always 1.
	v0.Mul(&v0, &v1).Sub(&v0, alpha)
	return v0
}

// expByCbrtHelper sets z = x^{(q−4)/9} in Fp using a short addition chain.
// (q−4)/9 = 0x1c71c71c5555555571c71c71c71c71c71c71c71c8e38e38e38e38e38e38e38e3
// Addition chain generated by github.com/mmcloughlin/addchain (cost: 278 = 265 sq + 13 mul).
func expByCbrtHelper(z, x *fp.Element) {
	var (
		t0  fp.Element // _10       = x^2
		t1  fp.Element // _100      = x^4
		t2  fp.Element // _110      = x^6
		t3  fp.Element // _111      = x^7
		t4  fp.Element // _1011     = x^11
		t5  fp.Element // _10010    = x^18
		t6  fp.Element // _100100   = x^36
		t7  fp.Element // _110110   = x^54
		t8  fp.Element // _11011000 = x^216
		t9  fp.Element // _11011110 = x^222
		t10 fp.Element // _11100011 = x^227
		t11 fp.Element // i15
		t12 fp.Element // i17
		t13 fp.Element // i18
		t14 fp.Element // i19
		t15 fp.Element // i20
		t16 fp.Element // i23
		t17 fp.Element // i24
		t18 fp.Element // i25
		t19 fp.Element // i26
	)

	t0.Square(x)      // _10 = 2
	t1.Square(&t0)    // _100 = 4
	t2.Mul(&t0, &t1)  // _110 = 6
	t3.Mul(x, &t2)    // _111 = 7
	t4.Mul(&t1, &t3)  // _1011 = 11
	t5.Mul(&t3, &t4)  // _10010 = 18
	t6.Square(&t5)    // _100100 = 36
	t7.Mul(&t5, &t6)  // _110110 = 54
	t8.Square(&t7)    //
	t8.Square(&t8)    // _11011000 = 216  (54 << 2)
	t9.Mul(&t2, &t8)  // _11011110 = 222
	t10.Mul(&t4, &t8) // _11100011 = 227

	// i15 = 2*_11100011 + _11100011 + _11011110 = 3*227 + 222 = 903
	t11.Square(&t10)
	t11.Mul(&t11, &t10)
	t11.Mul(&t11, &t9)

	// i17 = 2*i15 + _10010
	t12.Square(&t11)
	t12.Mul(&t12, &t5)

	// i18 = i15 + i17
	t13.Mul(&t11, &t12)

	// i19 = i17 + i18
	t14.Mul(&t12, &t13)

	// i20 = i18 + i19
	t15.Mul(&t13, &t14)

	// i23 = 2*i20 + i20 + _1011
	t16.Square(&t15)
	t16.Mul(&t16, &t15)
	t16.Mul(&t16, &t4)

	// i24 = _10 + i23
	t17.Mul(&t0, &t16)

	// i25 = i20 + i24
	t18.Mul(&t15, &t17)

	// i26 = _10 + i25
	t19.Mul(&t0, &t18)

	// i78 = ((i26 << 18 + i25) << 16 + i23) << 16
	// Step: i26 << 18
	t8.Set(&t19)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	// + i25
	t8.Mul(&t8, &t18)
	// << 16
	for k := 0; k < 16; k++ {
		t8.Square(&t8)
	}
	// + i23
	t8.Mul(&t8, &t16)
	// << 16
	for k := 0; k < 16; k++ {
		t8.Square(&t8)
	}
	// t8 = i78

	// i117 = ((i24 + i78) << 18 + i26) << 18 + i26
	t8.Mul(&t17, &t8)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	// t8 = i117

	// i173 = ((i117 << 18 + i26) << 18 + i26) << 18
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	// t8 = i173

	// i209 = ((i26 + i173) << 15 + i19) << 18 + i26
	t8.Mul(&t19, &t8)
	for k := 0; k < 15; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t14)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	// t8 = i209

	// i265 = ((i209 << 18 + i26) << 18 + i26) << 18
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	t8.Mul(&t8, &t19)
	for k := 0; k < 18; k++ {
		t8.Square(&t8)
	}
	// t8 = i265

	// return (i26 + i265) << 11 + _11100011
	t8.Mul(&t19, &t8)
	for k := 0; k < 11; k++ {
		t8.Square(&t8)
	}
	z.Mul(&t8, &t10)
}
