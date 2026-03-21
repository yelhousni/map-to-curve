package p256

import (
	"math/big"
	"testing"

	fp "github.com/consensys/gnark-crypto/ecc/secp256r1/fp"
)

// ---- E2 arithmetic ----

func TestE2AddSub(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, b, c E2
		a.setRandom(t)
		b.setRandom(t)
		c.Add(&a, &b).Sub(&c, &b)
		if !c.Equal(&a) {
			t.Fatalf("Add/Sub failed at iter %d", i)
		}
	}
}

func TestE2MulInverse(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, b, inv, c E2
		a.setRandom(t)
		b.setRandom(t)
		inv.Inverse(&b)
		c.Mul(&a, &b).Mul(&c, &inv)
		if !c.Equal(&a) {
			t.Fatalf("Mul/Inverse failed at iter %d", i)
		}
	}
}

func TestE2SquareVsMul(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, sq, mm E2
		a.setRandom(t)
		sq.Square(&a)
		mm.Mul(&a, &a)
		if !sq.Equal(&mm) {
			t.Fatalf("Square != Mul(a,a) at iter %d", i)
		}
	}
}

func TestE2ConjugateNorm(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, conj, prod E2
		a.setRandom(t)
		conj.Conjugate(&a)
		prod.Mul(&a, &conj)
		// a * ā = N(a), so A1 component should be zero
		if !prod.A1.IsZero() {
			t.Fatalf("a·conj(a) has non-zero imaginary part at iter %d", i)
		}
	}
}

// ---- E2 basic ops ----

func TestE2SetZero(t *testing.T) {
	var a, zero E2
	a.setRandom(t)
	a.SetZero()
	if !a.Equal(&zero) {
		t.Fatal("SetZero did not produce zero element")
	}
}

func TestE2Double(t *testing.T) {
	for i := 0; i < 20; i++ {
		var a, d, s E2
		a.setRandom(t)
		d.Double(&a)
		s.Add(&a, &a)
		if !d.Equal(&s) {
			t.Fatalf("Double != Add(a,a) at iter %d", i)
		}
	}
}

func TestE2ExpZero(t *testing.T) {
	var a, result, one E2
	a.setRandom(t)
	one.SetOne()
	result.Exp(a, big.NewInt(0))
	if !result.Equal(&one) {
		t.Fatal("a^0 != 1")
	}
}

func TestE2ExpNegative(t *testing.T) {
	for i := 0; i < 20; i++ {
		var a, pos, neg E2
		a.setRandom(t)
		k := big.NewInt(17)
		pos.Exp(a, k)
		neg.Exp(a, new(big.Int).Neg(k))
		// pos * neg should equal 1
		var prod, one E2
		one.SetOne()
		prod.Mul(&pos, &neg)
		if !prod.Equal(&one) {
			t.Fatalf("a^k * a^{-k} != 1 at iter %d", i)
		}
	}
}

// ---- E2 square root ----

func TestE2SqrtSquares(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, x, z E2
		a.setRandom(t)
		x.Square(&a) // a² is always a square
		z.Sqrt(&x)
		var check E2
		check.Square(&z)
		if !check.Equal(&x) {
			t.Fatalf("E2.Sqrt: z² != x at iter %d", i)
		}
	}
}

func TestE2SqrtBaseFieldSquare(t *testing.T) {
	// x ∈ Fp that is a square: result should land in Fp (A1=0).
	for i := 0; i < 20; i++ {
		var a fp.Element
		if _, err := a.SetRandom(); err != nil {
			t.Fatal(err)
		}
		var x E2
		x.A0.Square(&a)
		x.A1.SetZero()
		var z E2
		z.Sqrt(&x)
		if !z.A1.IsZero() {
			t.Fatalf("E2.Sqrt: result for Fp square has non-zero A1 at iter %d", i)
		}
		var check E2
		check.Square(&z)
		if !check.Equal(&x) {
			t.Fatalf("E2.Sqrt: z² != x for Fp square at iter %d", i)
		}
	}
}

func TestE2SqrtBaseFieldNonSquare(t *testing.T) {
	// x ∈ Fp that is a non-square: result should be a proper Fp2 element (A1 != 0).
	found := false
	for i := 0; i < 100; i++ {
		var a fp.Element
		if _, err := a.SetRandom(); err != nil {
			t.Fatal(err)
		}
		if a.Legendre() != -1 {
			continue
		}
		var x E2
		x.A0 = a
		x.A1.SetZero()
		var z E2
		z.Sqrt(&x)
		if z.A1.IsZero() {
			t.Fatalf("E2.Sqrt: result for Fp non-square has zero A1")
		}
		var check E2
		check.Square(&z)
		if !check.Equal(&x) {
			t.Fatalf("E2.Sqrt: z² != x for Fp non-square")
		}
		found = true
		break
	}
	if !found {
		t.Fatal("could not find a non-square in Fp in 100 trials")
	}
}

// ---- Fp cube root ----

func TestFqCbrtCubes(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, cube, result fp.Element
		if _, err := a.SetRandom(); err != nil {
			t.Fatal(err)
		}
		cube.Square(&a).Mul(&cube, &a) // a³
		if FqCbrt(&result, &cube) == nil {
			t.Fatalf("FqCbrt returned nil for a cube at iter %d", i)
		}
		var check fp.Element
		check.Square(&result).Mul(&check, &result)
		if !check.Equal(&cube) {
			t.Fatalf("FqCbrt: result³ != cube at iter %d", i)
		}
	}
}

func TestFqCbrtNonCube(t *testing.T) {
	// A non-cubic-residue should return nil.
	// Try random elements; most are non-cubes (2/3 of Fp*).
	found := false
	for i := 0; i < 100; i++ {
		var a, result fp.Element
		if _, err := a.SetRandom(); err != nil {
			t.Fatal(err)
		}
		if FqCbrt(&result, &a) == nil {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected FqCbrt to return nil for some non-cube in 100 trials")
	}
}

// ---- E2 cube root ----

func TestE2CbrtCubes(t *testing.T) {
	for i := 0; i < 50; i++ {
		var a, x, z E2
		a.setRandom(t)
		x.Square(&a).Mul(&x, &a) // a³
		if z.Cbrt(&x) == nil {
			t.Fatalf("E2.Cbrt returned nil for a cube at iter %d", i)
		}
		var check E2
		check.Square(&z).Mul(&check, &z)
		if !check.Equal(&x) {
			t.Fatalf("E2.Cbrt: z³ != x at iter %d", i)
		}
	}
}

func TestE2CbrtBaseField(t *testing.T) {
	// x ∈ Fp ⊂ Fp2 (A1 = 0) that is a cube
	for i := 0; i < 20; i++ {
		var a fp.Element
		if _, err := a.SetRandom(); err != nil {
			t.Fatal(err)
		}
		var x E2
		x.A0.Square(&a).Mul(&x.A0, &a)
		x.A1.SetZero()

		var z E2
		if z.Cbrt(&x) == nil {
			t.Fatalf("E2.Cbrt returned nil for base-field cube at iter %d", i)
		}
		var check E2
		check.Square(&z).Mul(&check, &z)
		if !check.Equal(&x) {
			t.Fatalf("E2.Cbrt: z³ != x for base-field element at iter %d", i)
		}
	}
}

func TestE2CbrtBaseFieldNonCube(t *testing.T) {
	// x ∈ Fp with x.A1=0 that is NOT a cube: Cbrt should return nil.
	for i := 0; i < 100; i++ {
		var a fp.Element
		if _, err := a.SetRandom(); err != nil {
			t.Fatal(err)
		}
		// verify a is not a cube
		var tmp fp.Element
		if FqCbrt(&tmp, &a) != nil {
			continue
		}
		var x, z E2
		x.A0 = a
		if z.Cbrt(&x) != nil {
			t.Fatal("E2.Cbrt should return nil for Fp non-cube")
		}
		return
	}
	t.Fatal("could not find a non-cube in Fp in 100 trials")
}

func TestE2CbrtNonCube(t *testing.T) {
	found := false
	for i := 0; i < 100; i++ {
		var a, z E2
		a.setRandom(t)
		if z.Cbrt(&a) == nil {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected E2.Cbrt to return nil for some non-cube in 100 trials")
	}
}

// ---- Cardano ----

// checkRoots verifies every returned root satisfies t³ − 3t + c = 0.
func checkRoots(t *testing.T, roots []fp.Element, c fp.Element) {
	t.Helper()
	var a, zero fp.Element
	a.SetInt64(-3)
	for _, r := range roots {
		var lhs, r3, ar fp.Element
		r3.Square(&r).Mul(&r3, &r)
		ar.Mul(&a, &r)
		lhs.Add(&r3, &ar).Add(&lhs, &c)
		if !lhs.Equal(&zero) {
			t.Fatalf("root does not satisfy t³−3t+c=0")
		}
	}
}

// deltaLegendre returns the Legendre symbol of Δ = −4a³−27c² for a=−3.
func deltaLegendre(c fp.Element) int {
	var a, a3, neg4a3, k27c2, delta fp.Element
	a.SetInt64(-3)
	a3.Square(&a).Mul(&a3, &a)
	neg4a3.Mul(&a3, new(fp.Element).SetInt64(4)).Neg(&neg4a3)
	k27c2.Square(&c).Mul(&k27c2, new(fp.Element).SetInt64(27))
	delta.Sub(&neg4a3, &k27c2)
	if delta.IsZero() {
		return 0
	}
	return delta.Legendre()
}

func TestCardanoCase1RepeatedRoot(t *testing.T) {
	// Force Δ = 0: Δ = −4a³−27c² = 0 ⟹ c² = −4a³/27.
	// For a=−3: −4(−3)³/27 = −4(−27)/27 = 4, so c = ±2.
	var a fp.Element
	a.SetInt64(-3)
	for _, cv := range []int64{2, -2} {
		var c fp.Element
		c.SetInt64(cv)
		if deltaLegendre(c) != 0 {
			t.Fatalf("c=%d: expected Δ=0", cv)
		}
		roots := CardanoRootsP256(c)
		if len(roots) != 2 {
			t.Fatalf("c=%d: expected 2 roots (repeated), got %d", cv, len(roots))
		}
		checkRoots(t, roots, c)
		// The two roots must be distinct (r₀ = 3c/a, r₁ = −3c/(2a))
		if roots[0].Equal(&roots[1]) {
			t.Fatalf("c=%d: repeated roots should be distinct values r₀≠r₁", cv)
		}
	}
}

func TestCardanoCase2OneRoot(t *testing.T) {
	// Δ non-square: one real root via Fp2.
	found := 0
	for i := 0; i < 200 && found < 20; i++ {
		var c fp.Element
		if _, err := c.SetRandom(); err != nil {
			t.Fatal(err)
		}
		if deltaLegendre(c) != -1 {
			continue
		}
		roots := CardanoRootsP256(c)
		if len(roots) != 1 {
			t.Fatalf("iter %d: Δ non-square, expected 1 root, got %d", i, len(roots))
		}
		checkRoots(t, roots, c)
		found++
	}
	if found == 0 {
		t.Fatal("could not find any c with Δ non-square")
	}
}

func TestCardanoCase3ThreeRoots(t *testing.T) {
	// Search for c values where the cubic has 3 roots (Δ non-zero square, w a cube).
	// Known small values: c=3,6,7,... work.  Also verify via random search.
	cases := []int64{3, 6, 7}
	for _, cv := range cases {
		var c fp.Element
		c.SetInt64(cv)
		if deltaLegendre(c) != 1 {
			t.Fatalf("c=%d: expected Δ to be a non-zero square", cv)
		}
		roots := CardanoRootsP256(c)
		if len(roots) != 3 {
			t.Fatalf("c=%d: expected 3 roots, got %d", cv, len(roots))
		}
		checkRoots(t, roots, c)
		// roots must be distinct
		if roots[0].Equal(&roots[1]) || roots[0].Equal(&roots[2]) || roots[1].Equal(&roots[2]) {
			t.Fatalf("c=%d: roots not distinct", cv)
		}
	}

	// Random search: build c = 3r0−r0³ from a random root r0, accept when Δ is a square.
	found := 0
	for i := 0; i < 10000 && found < 5; i++ {
		var r0, three, c fp.Element
		if _, err := r0.SetRandom(); err != nil {
			t.Fatal(err)
		}
		three.SetInt64(3)
		// c = 3r0 − r0³
		c.Square(&r0).Mul(&c, &r0).Neg(&c)
		c.Add(&c, new(fp.Element).Mul(&three, &r0))
		if deltaLegendre(c) != 1 {
			continue
		}
		roots := CardanoRootsP256(c)
		if len(roots) != 0 && len(roots) != 3 {
			t.Fatalf("iter %d: Δ square, expected 0 or 3 roots, got %d", i, len(roots))
		}
		checkRoots(t, roots, c)
		if len(roots) == 3 {
			// r0 must be among the roots
			r0Found := false
			for _, r := range roots {
				if r.Equal(&r0) {
					r0Found = true
				}
			}
			if !r0Found {
				t.Fatalf("iter %d: constructed root r0 not among returned roots", i)
			}
			found++
		}
	}
	if found == 0 {
		t.Fatal("random search: could not find any c giving 3 roots")
	}
}

func TestCardanoRootsP256(t *testing.T) {
	// Smoke test: random c values, verify all returned roots satisfy the equation.
	var bElem fp.Element
	bElem.SetString("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")

	for i := 0; i < 50; i++ {
		var y, y2, c fp.Element
		if _, err := y.SetRandom(); err != nil {
			t.Fatal(err)
		}
		y2.Square(&y)
		c.Sub(&bElem, &y2)
		checkRoots(t, CardanoRootsP256(c), c)
	}
}

func TestCardanoRootsP256OnCurve(t *testing.T) {
	// For a point on P-256 we should always recover x.
	// Use the standard base point G.
	var gx, gy fp.Element
	gx.SetString("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
	gy.SetString("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

	var y2, c, bElem fp.Element
	bElem.SetString("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")
	y2.Square(&gy)
	c.Sub(&bElem, &y2)

	roots := CardanoRootsP256(c)
	if len(roots) == 0 {
		t.Fatal("no roots found for base point")
	}
	found := false
	for _, r := range roots {
		if r.Equal(&gx) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("Gx not among recovered roots for base point")
	}
}

// ---- Benchmarks ----

func BenchmarkFqCbrt(b *testing.B) {
	var a, cube, result fp.Element
	a.SetRandom() //nolint
	cube.Square(&a).Mul(&cube, &a)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		FqCbrt(&result, &cube)
	}
}

func BenchmarkE2Cbrt(b *testing.B) {
	var a, x, z E2
	a.setRandom(b)
	x.Square(&a).Mul(&x, &a)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		z.Cbrt(&x)
	}
}

func BenchmarkCardanoRootsP256(b *testing.B) {
	var bElem, y, y2, c fp.Element
	bElem.SetString("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")
	y.SetInt64(42)
	y2.Square(&y)
	c.Sub(&bElem, &y2)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		CardanoRootsP256(c)
	}
}

// setRandom is a test helper that calls SetRandom and fails on error.
func (z *E2) setRandom(tb testing.TB) *E2 {
	tb.Helper()
	if _, err := z.A0.SetRandom(); err != nil {
		tb.Fatal(err)
	}
	if _, err := z.A1.SetRandom(); err != nil {
		tb.Fatal(err)
	}
	return z
}
