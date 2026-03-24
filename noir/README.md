# Noir Circuit Attacks

This directory contains Noir circuit code demonstrating concrete
instantiations of the attacks described in the paper against
implementations of the x-increment (GMMZ) map-to-curve relation.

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

Analyzed commit: `aaaeea625d9e8011a227e6b726c9d6d57d09948a`

The attack tests live in:
```
jasleen-map-to-curve-gmmz/native_noir_map_to_curve/src/attacks.nr
jasleen-map-to-curve-gmmz/noir_map_to_curve/src/attacks.nr
```

**Vulnerabilities:** 
- the order-3 automorphism attack from ElHousni--Bunz paper.
- missing `t < T` range check enables more exploit: injectivity break,
  zero-message forgery and multiset hash collision.

## Running

Requires [Nargo](https://noir-lang.org/docs/getting_started/installation)
(version specified in each `Nargo.toml`).

```bash
cd jasleen-map-to-curve-gmmz/native_noir_map_to_curve && nargo test
cd jasleen-map-to-curve-gmmz/noir_map_to_curve        && nargo test
```
