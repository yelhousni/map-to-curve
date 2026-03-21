# x-Increment construction — BN254 simulation
#
# Curve: BN254  y^2 = x^3 + 3  over F_q  (j = 0, prime-order group G)
# GMMZ BLS parameters (Section 5.4): T = 128, M ~ 2^120

load("x_increment.sage")

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["BN254"]

print("=" * 60)
print("x-Increment construction — BN254")
print("=" * 60)
print()

q = Integer(int(_params["q"], 16))
r = Integer(int(_params["r"], 16))

Fq = GF(q)
E  = EllipticCurve(Fq, [0, 3])   # y^2 = x^3 + 3

assert E.order() == r and is_prime(r)
assert q % 4 == 3, "Inverse exclusion requires q ≡ 3 mod 4"

# GMMZ BLS parameters (Section 5.4): T = 128, M ~ 2^120
T      = 128
M_bits = 120
M      = 2^M_bits
MT     = M * T    # 2^127 ~ sqrt(q)

print(f"q = {hex(q)}")
print(f"r = {hex(r)}")
print(f"T = {T},  M = 2^{M_bits},  MT = 2^{M_bits + 7}")
print(f"sqrt(q) ~ 2^{isqrt(q).bit_length()}  =>  MT {'>' if MT > isqrt(q) else '<='} sqrt(q)")
print()

# ── Demo: encode and verify several messages ──────────────────────────────────

print("Demo: encode three messages and verify the relation")
print("-" * 60)

for _ in range(3):
    m = Integer(ZZ.random_element(0, M))
    try:
        P, k = xI_encode(m, T, E, r)
        x, y = Integer(P[0]), Integer(P[1])
        valid = xI_verify(m, P, T, E, r)
        print(f"  m  = {hex(int(m))}")
        print(f"  k  = {k}  (tweak)")
        print(f"  x  = {hex(x)}  ({x.bit_length()} bits)")
        print(f"  y  = {hex(y)}")
        print(f"  R_xI valid: {valid}")
        tampered = xI_verify(m + 1, P, T, E, r)
        print(f"  R_xI valid for m+1 (should be False): {tampered}")
        neg_valid = xI_verify(m, -P, T, E, r)
        print(f"  R_xI valid for -P  (should be False): {neg_valid}  [inverse exclusion]")
        print()
    except ValueError as e:
        print(f"  m = {hex(int(m))}: {e}")
        print()
