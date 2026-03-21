package yincrement

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
)

// TestNativeSolved checks NativeCircuit satisfiability for j=0 curves.
func TestNativeSolved(t *testing.T) {
	assert := test.NewAssert(t)

	t.Run("a=0,BN254", func(t *testing.T) {
		// BN254 curve (y²=x³+3) over Grumpkin scalar field = BN254 Fp
		witness, err := buildNativeBN254Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: 0, B: 3},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.GRUMPKIN),
		)
	})

	t.Run("a=0,Grumpkin", func(t *testing.T) {
		// Grumpkin curve (y²=x³-17) over BN254 scalar field = Grumpkin Fp
		witness, err := buildNativeGrumpkinWitness(0)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: 0, B: -17},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})

	t.Run("a=0,BLS12-377", func(t *testing.T) {
		// BLS12-377 curve (y²=x³+1) over BW6-761 scalar field = BLS12-377 Fp
		witness, err := buildNativeBLS12377Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: 0, B: 1},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BW6_761),
		)
	})
}

// TestEmulatedSolved checks EmulatedCircuit satisfiability for all three cases.
func TestEmulatedSolved(t *testing.T) {
	assert := test.NewAssert(t)

	t.Run("a=0,BN254", func(t *testing.T) {
		witness, err := buildEmulatedBN254Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&EmulatedCircuit[emulated.BN254Fp]{},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})

	t.Run("a=0,BLS12-377", func(t *testing.T) {
		witness, err := buildEmulatedBLS12377Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&EmulatedCircuit[emulated.BLS12377Fp]{},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})

	t.Run("a!=0,P256", func(t *testing.T) {
		witness, err := buildEmulatedP256Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&EmulatedCircuit[emulated.P256Fp]{},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})
}

// bench
func BenchmarkNative(b *testing.B) {
	b.Run("a=0,BN254/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.GRUMPKIN.ScalarField(), r1cs.NewBuilder, &NativeCircuit{B: 3})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,BN254/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.GRUMPKIN.ScalarField(), scs.NewBuilder, &NativeCircuit{B: 3})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,Grumpkin/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &NativeCircuit{B: -17})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,Grumpkin/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &NativeCircuit{B: -17})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,BLS12-377/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BW6_761.ScalarField(), r1cs.NewBuilder, &NativeCircuit{B: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,BLS12-377/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BW6_761.ScalarField(), scs.NewBuilder, &NativeCircuit{B: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,P256/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &NativeCircuit{A: -3, B: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,P256/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &NativeCircuit{A: -3, B: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
}

func BenchmarkEmulated(b *testing.B) {
	b.Run("a=0,BN254/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &EmulatedCircuit[emulated.BN254Fp]{})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,BN254/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &EmulatedCircuit[emulated.BN254Fp]{})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,BLS12-377/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &EmulatedCircuit[emulated.BLS12377Fp]{})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,BLS12-377/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &EmulatedCircuit[emulated.BLS12377Fp]{})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,P256/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &EmulatedCircuit[emulated.P256Fp]{})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,P256/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &EmulatedCircuit[emulated.P256Fp]{})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
}
