package p256

import (
	fp "github.com/consensys/gnark-crypto/ecc/secp256r1/fp"
)

// CardanoRootsP256 returns all roots in Fp of x³ − 3x + c = 0
// over P-256's base field, using Cardano's formula.
// Requires q ≡ 3 mod 4 (Fp2 = Fp[u]/(u²+1)) and q ≡ 4 mod 9 (Fp cbrt formula).
func CardanoRootsP256(c fp.Element) []fp.Element {
	var a fp.Element
	a.SetInt64(-3)

	var zero fp.Element

	// Δ = −4a³ − 27c²
	var a3, neg4a3, k27c2, delta fp.Element
	a3.Square(&a).Mul(&a3, &a)
	neg4a3.Mul(&a3, new(fp.Element).SetInt64(4)).Neg(&neg4a3)
	k27c2.Square(&c).Mul(&k27c2, new(fp.Element).SetInt64(27))
	delta.Sub(&neg4a3, &k27c2)

	// disc_D = c²/4 + a³/27  (= −Δ/108)
	var inv4, inv27, discD fp.Element
	inv4.SetInt64(4)
	inv4.Inverse(&inv4)
	inv27.SetInt64(27)
	inv27.Inverse(&inv27)
	discD.Square(&c).Mul(&discD, &inv4)
	var a3over27 fp.Element
	a3over27.Mul(&a3, &inv27)
	discD.Add(&discD, &a3over27)

	// −c/2
	var inv2, negCHalf fp.Element
	inv2.SetInt64(2)
	inv2.Inverse(&inv2)
	negCHalf.Mul(&c, &inv2).Neg(&negCHalf)

	om := Omega()
	var om2 fp.Element
	om2.Square(&om)
	var one fp.Element
	one.SetOne()
	zetas := [3]fp.Element{one, om, om2}

	// Case 1: Δ = 0 (repeated root) → r₀ = 3c/a, r₁ = −3c/(2a)
	if delta.Equal(&zero) {
		var invA, r0, r1 fp.Element
		invA.Inverse(&a)
		r0.Mul(&c, &invA).Mul(&r0, new(fp.Element).SetInt64(3))
		var two_a fp.Element
		two_a.Double(&a)
		r1.Inverse(&two_a).Mul(&r1, &c).Mul(&r1, new(fp.Element).SetInt64(3)).Neg(&r1)
		return []fp.Element{r0, r1}
	}

	// Case 2: Δ non-square → one real root via Fp2
	if delta.Legendre() == -1 {
		// D = sqrt(disc_D) in Fp2 via Scott §6.3 (all ops in Fp, q ≡ 3 mod 4).
		// The algorithm returns a proper Fp2 element when disc_D is non-square in Fp.
		var discDE2, D E2
		discDE2.A0 = discD
		D.Sqrt(&discDE2)

		// w = −c/2 + D; if w = 0 use −c/2 − D
		w := E2{A0: negCHalf, A1: D.A1}
		if w.IsZero() {
			w.A1.Neg(&D.A1)
		}

		// u = ∛w in Fp2
		var u E2
		u.Cbrt(&w)

		// find ζ ∈ {1, ω, ω²} ⊂ Fp such that ζ·u has zero imaginary part
		for _, zeta := range zetas {
			var cand E2
			cand.MulByElement(&u, &zeta)
			// r = cand + cand⁻¹ (= cand − a/(3·cand) since for depressed cubic
			// the relationship is u + v = r with u·v = −a/3)
			var inv E2
			inv.Inverse(&cand)
			var rRe, rIm fp.Element
			rRe.Add(&cand.A0, &inv.A0)
			rIm.Add(&cand.A1, &inv.A1)
			if rIm.Equal(&zero) {
				return []fp.Element{rRe}
			}
		}
		panic("cardano: Fp2 case failed to find real root")
	}

	// Case 3: Δ square → 0 or 3 roots in Fp
	var DFq, wFq fp.Element
	DFq.Sqrt(&discD)
	wFq.Add(&negCHalf, &DFq)
	if wFq.Equal(&zero) {
		wFq.Sub(&negCHalf, &DFq)
	}

	// FqCbrt returns nil if wFq is not a cubic residue in Fp → 0 roots.
	var uFq fp.Element
	if FqCbrt(&uFq, &wFq) == nil {
		return []fp.Element{}
	}

	// The three roots are r_k = ζᵏ·u + ζ⁻ᵏ·u⁻¹  (k=0,1,2), since u·v=−a/3=1 ⟹ v=u⁻¹.
	// ζ=ω ⟹ ζ⁻¹=ω², and vice versa.
	var invU, r0, r1, r2, t1, t2 fp.Element
	invU.Inverse(&uFq)
	r0.Add(&uFq, &invU)
	t1.Mul(&om, &uFq)
	t2.Mul(&om2, &invU)
	r1.Add(&t1, &t2)
	t1.Mul(&om2, &uFq)
	t2.Mul(&om, &invU)
	r2.Add(&t1, &t2)
	return []fp.Element{r0, r1, r2}
}
