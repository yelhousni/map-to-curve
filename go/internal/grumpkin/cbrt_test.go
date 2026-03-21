package grumpkin

import (
	"math/big"
	"testing"

	grumpkinfp "github.com/consensys/gnark-crypto/ecc/grumpkin/fp"
)

func TestExpByCbrtExp(t *testing.T) {
	q, _ := new(big.Int).SetString("21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)
	exp := new(big.Int).Add(q, big.NewInt(8))
	exp.Div(exp, big.NewInt(27))

	for i := 0; i < 10; i++ {
		var x, got grumpkinfp.Element
		x.SetRandom()
		expByCbrtExp(&got, &x)

		xBig := new(big.Int)
		x.BigInt(xBig)
		wantBig := new(big.Int).Exp(xBig, exp, q)
		var want grumpkinfp.Element
		want.SetBigInt(wantBig)

		if !got.Equal(&want) {
			gotBig := new(big.Int)
			got.BigInt(gotBig)
			t.Fatalf("iter %d: expByCbrtExp mismatch\n  got  = %s\n  want = %s", i, gotBig.Text(16), wantBig.Text(16))
		}
	}
}

func TestCbrt(t *testing.T) {
	for i := 0; i < 100; i++ {
		var x, z grumpkinfp.Element
		if _, err := x.SetRandom(); err != nil {
			t.Fatal(err)
		}

		// z = x³
		z.Square(&x)
		z.Mul(&z, &x)

		got := Cbrt(&z)
		if got == nil {
			t.Fatalf("Cbrt returned nil for a perfect cube (iter %d)", i)
		}

		// verify got³ == z
		var check grumpkinfp.Element
		check.Square(got)
		check.Mul(&check, got)
		if !check.Equal(&z) {
			t.Fatalf("Cbrt(x³)³ != x³ at iter %d", i)
		}
	}

	// test zero
	var zero grumpkinfp.Element
	got := Cbrt(&zero)
	if got == nil || !got.IsZero() {
		t.Fatal("Cbrt(0) should be 0")
	}

	// test one
	var one grumpkinfp.Element
	one.SetOne()
	got = Cbrt(&one)
	if got == nil {
		t.Fatal("Cbrt(1) should not be nil")
	}
	var check grumpkinfp.Element
	check.Square(got)
	check.Mul(&check, got)
	if !check.Equal(&one) {
		t.Fatal("Cbrt(1)³ != 1")
	}

	// test that a non-cube returns nil
	q, _ := new(big.Int).SetString("21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)
	qm1 := new(big.Int).Sub(q, big.NewInt(1))
	// 2^{(q-1)/3} is a cube root of unity, so 2 itself is not a cube (if it were, 2^{(q-1)/3}=1)
	two := big.NewInt(2)
	test := new(big.Int).Div(qm1, big.NewInt(3))
	test.Exp(two, test, q)
	if test.Cmp(big.NewInt(1)) != 0 {
		// 2 is not a cube
		var nonCube grumpkinfp.Element
		nonCube.SetUint64(2)
		if Cbrt(&nonCube) != nil {
			t.Fatal("Cbrt(2) should be nil (2 is not a cube)")
		}
	}
}
