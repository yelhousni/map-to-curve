package yincrement

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test/unsafekzg"
)

// ──────────────────────────────────────────────────────────
// Native pipeline benchmarks
// ──────────────────────────────────────────────────────────

func BenchmarkPipelineNativeGrumpkin(b *testing.B) {
	circuit := &NativeCircuit{A: 0, B: -17}
	field := ecc.BN254.ScalarField()

	b.Run("Groth16", func(b *testing.B) {
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildNativeGrumpkinWitness(int64(i))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		assignment, err := buildNativeGrumpkinWitness(0)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := groth16.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := groth16.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := groth16.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("PLONK", func(b *testing.B) {
		ccs, err := frontend.Compile(field, scs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		srs, srsLagrange, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := plonk.Setup(ccs, srs, srsLagrange)
		if err != nil {
			b.Fatal(err)
		}
		assignment, err := buildNativeGrumpkinWitness(0)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildNativeGrumpkinWitness(int64(i))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := plonk.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := plonk.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := plonk.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}

func BenchmarkPipelineNativeBLS12377(b *testing.B) {
	circuit := &NativeCircuit{A: 0, B: 1}
	field := ecc.BW6_761.ScalarField()

	b.Run("Groth16", func(b *testing.B) {
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildNativeBLS12377Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		assignment, err := buildNativeBLS12377Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := groth16.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := groth16.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := groth16.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("PLONK", func(b *testing.B) {
		ccs, err := frontend.Compile(field, scs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		srs, srsLagrange, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := plonk.Setup(ccs, srs, srsLagrange)
		if err != nil {
			b.Fatal(err)
		}
		assignment, err := buildNativeBLS12377Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildNativeBLS12377Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := plonk.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := plonk.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := plonk.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}

// ──────────────────────────────────────────────────────────
// Emulated pipeline benchmarks
// ──────────────────────────────────────────────────────────

func BenchmarkPipelineEmulatedBN254(b *testing.B) {
	circuit := &EmulatedCircuit[emulated.BN254Fp]{}
	field := ecc.BN254.ScalarField()

	b.Run("Groth16", func(b *testing.B) {
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildEmulatedBN254Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		assignment, err := buildEmulatedBN254Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := groth16.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := groth16.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := groth16.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("PLONK", func(b *testing.B) {
		ccs, err := frontend.Compile(field, scs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		srs, srsLagrange, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := plonk.Setup(ccs, srs, srsLagrange)
		if err != nil {
			b.Fatal(err)
		}
		assignment, err := buildEmulatedBN254Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildEmulatedBN254Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := plonk.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := plonk.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := plonk.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}

func BenchmarkPipelineEmulatedBLS12377(b *testing.B) {
	circuit := &EmulatedCircuit[emulated.BLS12377Fp]{}
	field := ecc.BN254.ScalarField()

	b.Run("Groth16", func(b *testing.B) {
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildEmulatedBLS12377Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		assignment, err := buildEmulatedBLS12377Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := groth16.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := groth16.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := groth16.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("PLONK", func(b *testing.B) {
		ccs, err := frontend.Compile(field, scs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		srs, srsLagrange, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := plonk.Setup(ccs, srs, srsLagrange)
		if err != nil {
			b.Fatal(err)
		}
		assignment, err := buildEmulatedBLS12377Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildEmulatedBLS12377Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := plonk.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := plonk.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := plonk.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}

func BenchmarkPipelineEmulatedP256(b *testing.B) {
	circuit := &EmulatedCircuit[emulated.P256Fp]{}
	field := ecc.BN254.ScalarField()

	b.Run("Groth16", func(b *testing.B) {
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := groth16.Setup(ccs)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildEmulatedP256Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		assignment, err := buildEmulatedP256Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := groth16.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := groth16.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := groth16.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("PLONK", func(b *testing.B) {
		ccs, err := frontend.Compile(field, scs.NewBuilder, circuit)
		if err != nil {
			b.Fatal(err)
		}
		srs, srsLagrange, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			b.Fatal(err)
		}
		pk, vk, err := plonk.Setup(ccs, srs, srsLagrange)
		if err != nil {
			b.Fatal(err)
		}
		assignment, err := buildEmulatedP256Witness(1)
		if err != nil {
			b.Fatal(err)
		}
		fullWitness, err := frontend.NewWitness(assignment, field)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("witness", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := buildEmulatedP256Witness(int64(i + 1))
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prove", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := plonk.Prove(ccs, pk, fullWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		proof, err := plonk.Prove(ccs, pk, fullWitness)
		if err != nil {
			b.Fatal(err)
		}
		pubWitness, err := fullWitness.Public()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				err := plonk.Verify(proof, vk, pubWitness)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}
