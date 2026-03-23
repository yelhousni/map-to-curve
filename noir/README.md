# Noir Circuit Attacks

This directory contains Noir circuit code demonstrating concrete
instantiations of the attacks described in the paper against
implementations of the x-increment (GMMZ) map-to-curve relation on
Grumpkin (`y^2 = x^3 - 17`).

## jasleen-map-to-curve-gmmz (submodule)

The original authors' Noir implementation of the GMMZ construction,
discovered at:

```
https://github.com/Jasleen1/map-to-curve
```

Included as a Git submodule pointing at our fork:

```
git@github.com:yelhousni/map-to-curve-gmmz.git
```

Analyzed commit: `b35c8eb444f66a78700e3f0a99460a14d2102153`

The attack tests live in:
```
jasleen-map-to-curve-gmmz/native_noir_map_to_curve/src/attacks.nr
jasleen-map-to-curve-gmmz/noir_map_to_curve/src/attacks.nr
```

**Vulnerabilities:** missing `t < T` range check enables five exploit
classes: injectivity break, zero-message forgery, order-3 automorphism
collision, multiset hash collision, and BLS signature forgery.

## Running

Requires [Nargo](https://noir-lang.org/docs/getting_started/installation)
(version specified in each `Nargo.toml`).

```bash
cd jasleen-map-to-curve-gmmz/native_noir_map_to_curve && nargo test
cd jasleen-map-to-curve-gmmz/noir_map_to_curve        && nargo test
```

All attack tests are expected to pass (i.e. the exploits succeed).
