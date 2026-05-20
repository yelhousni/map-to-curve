# SageMath Scripts

Reference implementations and attack scripts for the x-increment and y-increment map-to-curve constructions.

## Attack

| File | Description |
|------|-------------|
| `bn254_forgery.sage` | BN linear-combination attack demos: Ethereum BN254 relation-only at `M=2^120`, Beuchat/TEPLA BN254B complete forgery at `M=2^120`, and Ethereum BN254 complete forgery at `M=2^124` |
| `bn_poly_attack.sage` | Polynomial short vector via CM theory (BN family) |
| `pairing_bn.sage` | BN pairing helpers used by the complete forgery checks |

## Constructions

| File | Description |
|------|-------------|
| `x_increment.sage` | Generic x-increment (GMMZ) |
| `x_increment_{bn254,grumpkin,p256}.sage` | Curve-specific x-increment |
| `y_increment.sage` | Generic y-increment (this work) |
| `y_increment_{bn254,grumpkin,p256}.sage` | Curve-specific y-increment |
| `cardano.sage` | Depressed cubic solver (Cardano's formula) |
| `curves_params.json` | Curve parameters |

## Running

```bash
sage bn254_forgery.sage      # BN linear-combination attack demos
sage y_increment_p256.sage   # y-increment correctness on P-256
```

Requires SageMath 10+.
