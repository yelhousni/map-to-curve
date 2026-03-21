# y-Increment construction — P-256 simulation
#
# Curve: NIST P-256  y^2 = x^3 - 3x + b  over F_q  (j != 0, 1728)
# Depressed cubic x^3 + ax + c = 0 has a root in Fq with prob ≈ 2/3.
# Failure probability per tweak ≈ 1/3; T = 128 gives < 2^{-128} failure rate.

load("y_increment.sage")

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["P256"]

print("=" * 60)
print("y-Increment construction — P-256  (j != 0, 1728)")
print("=" * 60)
print()

q = Integer(int(_params["q"], 16))
r = Integer(int(_params["r"], 16))
a = Integer(_params["a"])          # -3
b = Integer(int(_params["b"], 16))

Fq = GF(q)
E  = EllipticCurve(Fq, [a, b])    # y^2 = x^3 - 3x + b

assert E.order() == r and is_prime(r)

# Parameters: T = 128 (failure prob ≈ (1/3)^128 < 2^{-128}), M = 2^120
T      = 128
M_bits = 120
M      = 2^M_bits

print(f"q = {hex(q)}")
print(f"r = {hex(r)}")
print(f"a = {a}")
print(f"T = {T}  (j!=0: each tweak succeeds w.p. ~2/3)")
print(f"M = 2^{M_bits},  MT = 2^{M_bits + 7}")
print(f"sqrt(q) ~ 2^{isqrt(q).bit_length()}  =>  MT < sqrt(q): {2^(M_bits+7) < isqrt(q)}")
print()

print("Demo: encode three messages and verify the relation")
print("-" * 60)

for _ in range(3):
    m = Integer(ZZ.random_element(0, M))
    try:
        P, k = yI_encode(m, T, E, r)
        x, y = Integer(P[0]), Integer(P[1])
        valid    = yI_verify(m, P, T, E, r)
        tampered = yI_verify(m + 1, P, T, E, r)
        neg_valid = yI_verify(m, -P, T, E, r)
        print(f"  m  = {hex(int(m))}")
        print(f"  k  = {k}  (tweak)")
        print(f"  y  = {hex(y)}  ({y.bit_length()} bits)")
        print(f"  x  = {hex(x)}")
        print(f"  R_yI valid:                    {valid}")
        print(f"  R_yI valid for m+1 (want False): {tampered}")
        print(f"  R_yI valid for -P  (want False): {neg_valid}  [inverse exclusion: -y = q-y > MT]")
        print()
    except ValueError as e:
        print(f"  m = {hex(int(m))}: {e}")
        print()
