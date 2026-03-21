# Map-to-Curve ZK Circuits

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![Go Report Card](https://goreportcard.com/badge/github.com/yelhousni/map-to-curve)](https://goreportcard.com/report/github.com/yelhousni/map-to-curve) [![Go Reference](https://pkg.go.dev/badge/github.com/yelhousni/map-to-curve.svg)](https://pkg.go.dev/github.com/yelhousni/map-to-curve)

gnark circuits for two hash-to-curve map constructions: **x-increment** and **y-increment**. Each construction is benchmarked across multiple elliptic curves in both native and emulated arithmetic modes, using Groth16 and PLONK (KZG) backends.

## Structure

```
go/
├── x-increment/        # x-increment map-to-curve circuit
│   ├── circuit.go              # NativeCircuit and EmulatedCircuit definitions
│   ├── witness.go              # witness builders for each curve
│   ├── circuit_test.go         # constraint-count and correctness tests
│   └── bench_pipeline_test.go  # full prove/verify pipeline benchmarks
├── y-increment/        # y-increment map-to-curve circuit
│   ├── circuit.go
│   ├── witness.go
│   ├── circuit_test.go
│   └── bench_pipeline_test.go
└── internal/
    ├── grumpkin/
    │   └── cbrt.go          # cube root over Grumpkin base field
    │   └── cbrt_test.go                                         
    └── p256/
        ├── cbrt.go          # cube root over P-256 base field
        ├── cardano.go       # Cardano solver for j!=0 y-increment
        ├── e2.go            # quadratic extension helpers
        └── p256_test.go
```

## Curves and Modes

| Curve | Native field | Compiled over | 2-adicity s |
|-------|-------------|---------------|-------------|
| BN254 | BN254 | Grumpkin (no proving backend) | 1 |
| Grumpkin | Grumpkin | BN254 | 28 |
| BLS12-377 | BLS12-377 | BW6-761 | 46 |
| P-256 | P-256 | emulated only | 1 |

- **Native**: circuit arithmetic matches the curve's base field (compiled over cycle partner)
- **Emulated**: non-native field arithmetic compiled over BN254

## Running Tests

```bash
# correctness + constraint counts
go test ./...

# full pipeline benchmarks (witness, prove, verify)
go test ./x-increment/... -bench=BenchmarkPipeline -run=^$ -benchtime=10x -count=3
go test ./y-increment/... -bench=BenchmarkPipeline -run=^$ -benchtime=10x -count=3
```
