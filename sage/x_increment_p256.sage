# x-Increment construction — P-256 simulation
#
# Curve: NIST P-256  y^2 = x^3 - 3x + b  over F_q  (j != 0, 1728)
# q ≡ 3 mod 4: inverse exclusion via QR canonical y is well-defined.
# GMMZ BLS parameters: T = 128, M = 2^120

load("x_increment.sage")

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["P256"]

print("=" * 60)
print("x-Increment construction — P-256  (j != 0, 1728)")
print("=" * 60)
print()

q = Integer(int(_params["q"], 16))
r = Integer(int(_params["r"], 16))
a = Integer(_params["a"])           # -3
b = Integer(int(_params["b"], 16))

Fq = GF(q)
E  = EllipticCurve(Fq, [a, b])     # y^2 = x^3 - 3x + b

assert E.order() == r and is_prime(r)
assert q % 4 == 3, "Inverse exclusion requires q ≡ 3 mod 4"

T      = 128
M_bits = 120
M      = 2^M_bits
MT     = M * T

print(f"q = {hex(q)}")
print(f"r = {hex(r)}")
print(f"a = {a}")
print(f"T = {T},  M = 2^{M_bits},  MT = 2^{M_bits + 7}")
print(f"sqrt(q) ~ 2^{isqrt(q).bit_length()}  =>  MT {'>' if MT > isqrt(q) else '<='} sqrt(q)")
print()

print("Demo: encode three messages and verify the relation")
print("-" * 60)

for _ in range(3):
    m = Integer(ZZ.random_element(0, M))
    try:
        P, k = xI_encode(m, T, E, r)
        x, y = Integer(P[0]), Integer(P[1])
        valid    = xI_verify(m, P, T, E, r)
        tampered = xI_verify(m + 1, P, T, E, r)
        neg_valid = xI_verify(m, -P, T, E, r)
        print(f"  m  = {hex(int(m))}")
        print(f"  k  = {k}  (tweak)")
        print(f"  x  = {hex(x)}  ({x.bit_length()} bits)")
        print(f"  y  = {hex(y)}")
        print(f"  R_xI valid:                    {valid}")
        print(f"  R_xI valid for m+1 (want False): {tampered}")
        print(f"  R_xI valid for -P  (want False): {neg_valid}  [inverse exclusion]")
        print()
    except ValueError as e:
        print(f"  m = {hex(int(m))}: {e}")
        print()
