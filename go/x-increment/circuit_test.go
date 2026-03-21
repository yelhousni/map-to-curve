package xincrement

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
)

// TestNativeSolved checks NativeCircuit satisfiability for all three cases.
func TestNativeSolved(t *testing.T) {
	assert := test.NewAssert(t)

	t.Run("a=0,s=1", func(t *testing.T) {
		// BN254 curve (y²=x³+3) over Grumpkin scalar field = BN254 Fp
		witness, err := buildNativeBN254Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: 0, B: 3, S: 1},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.GRUMPKIN),
		)
	})

	t.Run("a=0,s=28", func(t *testing.T) {
		// Grumpkin curve (y²=x³-17) over BN254 scalar field = Grumpkin Fp
		witness, err := buildNativeGrumpkinWitness()
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: 0, B: -17, S: 28},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})

	t.Run("a=0,s=46", func(t *testing.T) {
		// BLS12-377 curve (y²=x³+1) over BW6-761 scalar field = BLS12-377 Fp
		witness, err := buildNativeBLS12377Witness()
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: 0, B: 1, S: 46},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BW6_761),
		)
	})

	t.Run("a!=0,s=1", func(t *testing.T) {
		// P-256-style curve (y²=x³-3x+1) over P-256 Fp
		witness, err := buildNativeP256Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&NativeCircuit{A: -3, B: 1, S: 1},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})
}

// TestEmulatedSolved checks EmulatedCircuit satisfiability for all three cases.
func TestEmulatedSolved(t *testing.T) {
	assert := test.NewAssert(t)

	t.Run("a=0,s=1", func(t *testing.T) {
		// BN254 emulated (y²=x³+3) over BN254
		witness, err := buildEmulatedBN254Witness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&EmulatedCircuit[emulated.BN254Fp]{S: 1},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})

	t.Run("a=0,s=46", func(t *testing.T) {
		// BLS12-377 emulated (y²=x³+1) over BN254
		witness, err := buildEmulatedBLS12377Witness()
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&EmulatedCircuit[emulated.BLS12377Fp]{S: 46},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})

	t.Run("a!=0,s=1", func(t *testing.T) {
		// j≠0 emulated (y²=x³-3x+1) over BN254 using P256Fp
		witness, err := buildP256EmulatedWitness(1)
		if err != nil {
			t.Fatal(err)
		}
		assert.CheckCircuit(
			&EmulatedCircuit[emulated.P256Fp]{S: 1},
			test.WithValidAssignment(witness),
			test.WithCurves(ecc.BN254),
		)
	})
}

// bench
func BenchmarkNative(b *testing.B) {
	b.Run("a=0,s=1/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.GRUMPKIN.ScalarField(), r1cs.NewBuilder, &NativeCircuit{B: 3, S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=1/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.GRUMPKIN.ScalarField(), scs.NewBuilder, &NativeCircuit{B: 3, S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=28/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &NativeCircuit{B: -17, S: 28})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=28/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &NativeCircuit{B: -17, S: 28})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=46/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BW6_761.ScalarField(), r1cs.NewBuilder, &NativeCircuit{B: 1, S: 46})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=46/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BW6_761.ScalarField(), scs.NewBuilder, &NativeCircuit{B: 1, S: 46})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,s=1/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &NativeCircuit{A: -3, B: 1, S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,s=1/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &NativeCircuit{A: -3, B: 1, S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
}

func BenchmarkEmulated(b *testing.B) {
	b.Run("a=0,s=1/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &EmulatedCircuit[emulated.BN254Fp]{S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=1/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &EmulatedCircuit[emulated.BN254Fp]{S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=46/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &EmulatedCircuit[emulated.BLS12377Fp]{S: 46})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a=0,s=46/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &EmulatedCircuit[emulated.BLS12377Fp]{S: 46})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,s=1/r1cs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &EmulatedCircuit[emulated.P256Fp]{S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
	b.Run("a!=0,s=1/scs", func(b *testing.B) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &EmulatedCircuit[emulated.P256Fp]{S: 1})
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("%d constraints", ccs.GetNbConstraints())
	})
}
