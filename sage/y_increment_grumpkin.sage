# y-Increment construction — Grumpkin simulation
#
# Curve: Grumpkin  y^2 = x^3 - 17  over F_q  (j = 0)
# q = BN254 Fr, r = BN254 Fq
# q ≡ 1 mod 3, so each cube has 3 roots {x, ωx, ω²x}.
# Failure probability per tweak ≈ 2/3; T = 256 gives < 2^{-128} failure.

load("y_increment.sage")

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["Grumpkin"]

print("=" * 60)
print("y-Increment construction — Grumpkin  (j = 0)")
print("=" * 60)
print()

q = Integer(int(_params["q"], 16))
r = Integer(int(_params["r"], 16))

Fq = GF(q)
E  = EllipticCurve(Fq, [0, _params["b"]])   # y^2 = x^3 - 17

assert E.order() == r and is_prime(r)
assert q % 3 == 1, "Grumpkin has q ≡ 1 mod 3 (three cube roots per cube)"

# Parameters: T = 256 (failure prob ≈ (2/3)^256 < 2^{-128}), M = 2^120
T      = 256
M_bits = 120
M      = 2^M_bits

print(f"q = {hex(q)}")
print(f"r = {hex(r)}")
print(f"T = {T}  (j=0: each tweak succeeds w.p. ~1/3)")
print(f"M = 2^{M_bits},  MT = 2^{M_bits + 8}")
print(f"sqrt(q) ~ 2^{isqrt(q).bit_length()}  =>  MT < sqrt(q): {2^(M_bits+8) < isqrt(q)}")
print()

print("Demo: encode three messages and verify the relation")
print("-" * 60)

for _ in range(3):
    m = Integer(ZZ.random_element(0, M))
    try:
        P, k = yI_encode(m, T, E, r)
        x, y = Integer(P[0]), Integer(P[1])
        valid   = yI_verify(m, P, T, E, r)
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
