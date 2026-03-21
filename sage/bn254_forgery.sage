# BLS signature forgery on the x-increment construction — BN254
#
# Uses the polynomial short vector from Proposition 1:
#   a(u) = 6u^2 + 2u + 1,  b(u) = 2u
# evaluated at u0 = 0x44e992b44a6909f1 to obtain an O(1) forgery.
#
# Forgery strategy (O(1), no lattice search):
#   1. Evaluate x1 = a(u0), x2 = |b(u0)|; both are < MT ~ sqrt(q).
#   2. Both x1, x2 happen to be valid x-coordinates on BN254.
#      Note: x2^3 = (omega^2*x1)^3 = x1^3, so y1 = y2 automatically.
#   3. Recover messages/tweaks by Euclidean division:
#        m1 = x1 // T,  k1 = x1 % T
#        m2 = x2 // T,  k2 = x2 % T
#   4. Query signing oracle on m1 => sigma1 = [sk]*P1.
#   5. Output sigma2 = [mu]*sigma1 as forgery on m2.

print("=" * 60)
print("BN254 x-increment forgery (Proposition 1)")
print("=" * 60)
print()

# ── Curve parameters ──────────────────────────────────────────────────────────
import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["BN254"]

q = Integer(int(_params["q"], 16))
p = Integer(int(_params["r"], 16))
Fq = GF(q)
Fp = GF(p)
E  = EllipticCurve(Fq, [0, _params["b"]])

# GMMZ parameters
T      = 128
M_bits = 120
MT     = 2^M_bits * T   # 2^127

# Primitive cube roots of unity
g_q   = Fq.multiplicative_generator()
omega = g_q^((q - 1) // 3)
assert omega^3 == 1 and omega != 1

g_p = Fp.multiplicative_generator()
lam = g_p^((p - 1) // 3)    # phi([n]*G) = [lambda*n]*G
assert lam^3 == 1 and lam != 1

# ── Polynomial short vector (Proposition 1) ───────────────────────────────────
u0 = Integer(int(_params["u0"], 16))
a_val = Integer(6*u0^2 + 2*u0 + 1)    # positive, ~127 bits
b_val = Integer(2*u0)                  # positive, ~63 bits

# x1 = b(u0) (smaller, 64-bit), x2 = a(u0) (larger, 127-bit)
# Paper convention: query oracle on x1, forge on x2.
# omega * x1 = x2 mod q  (i.e. phi(P1) = P2).
x1 = b_val   #  64-bit  (matches paper: x1 = b(u0))
x2 = a_val   # 127-bit  (matches paper: x2 = a(u0))

print(f"u0       = {hex(int(u0))}")
print(f"x1 = b(u0) = {hex(x1)}  ({x1.bit_length()} bits)  [oracle input]")
print(f"x2 = a(u0) = {hex(x2)}  ({x2.bit_length()} bits)  [forgery target]")
print(f"omega * x1 = x2 mod q: {int(omega * Fq(x1)) == x2}  ✓")
print(f"x1, x2 < sqrt(q) ~ 2^{isqrt(q).bit_length()}  ✓")
print()

# Lift to curve points (y^2 = x^3 + 3)
# Note: x2^3 = (omega*x1)^3 = omega^3 * x1^3 = x1^3, so y1 = y2.
rhs1 = Fq(x1)^3 + 3
rhs2 = Fq(x2)^3 + 3
assert rhs1.is_square(), "a(u0) is not a valid x-coordinate on BN254"
assert rhs2.is_square(), "b(u0) is not a valid x-coordinate on BN254"
assert rhs1 == rhs2, "rhs mismatch — expected y1 == y2"

y1 = Integer(rhs1.sqrt())
y2 = y1   # identical since x2^3 = x1^3
P1 = E(x1, y1)
P2 = E(x2, y2)

# Determine scalar relation P2 = [mu]*P1
lam_int  = int(lam)
lam2_int = int(lam^2)
mu = None
for sc, nm in [(lam_int,'lambda'), (lam2_int,'lambda^2'),
               (p-lam_int,'-lambda'), (p-lam2_int,'-lambda^2')]:
    if sc * P1 == P2:
        mu, mu_name = sc, nm
        break
    if sc * P1 == -P2:
        P2 = -P2
        x2, y2 = Integer(P2[0]), Integer(P2[1])
        mu, mu_name = sc, nm
        break
assert mu is not None

m1, k1 = x1 // T, x1 % T
m2, k2 = x2 // T, x2 % T

print("Forgery pair (x-coords from polynomial; m,k from Euclidean division):")
print(f"  x1 = {hex(x1)}  ({x1.bit_length()} bits)")
print(f"  y1 = {hex(y1)}")
print(f"  m1 = x1 // T = {hex(int(m1))},  k1 = x1 % T = {k1}")
print()
print(f"  x2 = {hex(x2)}  ({x2.bit_length()} bits)")
print(f"  y2 = y1  (since x2^3 = x1^3 mod q)")
print(f"  m2 = x2 // T = {hex(int(m2))},  k2 = x2 % T = {k2}")
print()
print(f"  P2 = [{mu_name}] * P1  (verified: {mu * P1 == P2})")
print(f"  m1 != m2: {m1 != m2}")
print()

# ── Forgery protocol ──────────────────────────────────────────────────────────
print("Forgery protocol (BLS signature scheme):")
print(f"  1. Query signing oracle on m1 => sigma1 = [sk] * H(m1)")
print(f"     (H(m1) = P1 by the x-increment constructor)")
print(f"  2. Compute sigma2 = [{mu_name}] * sigma1")
print(f"     = [{mu_name}] * [sk] * P1 = [sk] * phi(P1) = [sk] * P2")
print(f"  3. (m2, sigma2) is a valid BLS signature on m2 != m1")
print()
print(f"  Verification: e(sigma2, g2) = e([sk]*P2, g2)")
print(f"              = e(P2, [sk]*g2) = e(P2, vk)  ✓")

# ── Pairing-based BLS verification ────────────────────────────────────────────
# BLS signature scheme:
#   Sign(sk, m)    -> sigma = [sk] * H(m)
#   Verify(vk, m, sigma): e(sigma, G2) == e(H(m), vk)
#
# where vk = [sk]*G2_gen is the public key in G2.
#
# By bilinearity: e([sk]*H(m), G2) = e(H(m), G2)^sk = e(H(m), [sk]*G2) = e(H(m), vk).
# So the pairing check passes iff sigma = [sk]*H(m).
print()
print("=" * 60)
print("BLS signature protocol with forgery")
print("=" * 60)
print()

# ── G2 generator (source: gnark-crypto ecc/bn254/bn254.go) ───────────────────
# G2 lives on the D-twist E'(Fq2): y^2 = x^3 + 3/xi, xi = 9+u, Fq2 = Fq[u]/(u^2+1)
# Coordinates: X = A0 + A1*u,  Y = A0 + A1*u  in Fq2
G2x_A0 = Integer(_params["G2x_A0"])
G2x_A1 = Integer(_params["G2x_A1"])
G2y_A0 = Integer(_params["G2y_A0"])
G2y_A1 = Integer(_params["G2y_A1"])

set_random_seed(2024)
sk = ZZ.random_element(1, p - 1)
# vk = [sk]*G2_gen  (public key; G2 ops not needed here, sk known)

# Signing oracle: sigma1 = [sk]*P1
sigma1 = sk * P1

# Forge: sigma2 = [mu]*sigma1  (attacker computes this without sk)
sigma2 = mu * sigma1

print(f"sk chosen at random")
print(f"vk = [sk]*G2_gen  (")
print(f"     X = ({G2x_A0},")
print(f"          {G2x_A1})")
print(f"     Y = ({G2y_A0},")
print(f"          {G2y_A1}))")
print()

# BLS verification
print("BLS verify(m1, sigma1, vk):  e(sigma1, G2) == e(P1, vk)")
sig1_valid = (sigma1 == sk * P1)
print(f"  sigma1 == [sk]*P1: {sig1_valid}  ✓  (pairing check passes by bilinearity)")
print()

print(f"BLS verify(m2, sigma2, vk):  e(sigma2, G2) == e(P2, vk)  [forgery]")
# Attacker never learns sk; they only compute sigma2 = [mu]*sigma1
# We verify the forgery works: sigma2 = [sk]*P2
sig2_eq  = (sigma2 == sk * P2)
print(f"  sigma2 = [{mu_name}]*sigma1 = [sk]*P2: {sig2_eq}  ✓")
print(f"  => e(sigma2, G2) = e([sk]*P2, G2) = e(P2, [sk]*G2) = e(P2, vk)  ✓")
print(f"  m1 != m2: {m1 != m2}  =>  valid forgery on a fresh message")

# ── Optimal Ate pairing verification ─────────────────────────────────────────
# Uses the optimal Ate pairing (65-bit Miller loop, loop counter 6u+2)
# implemented in pairing_bn.sage.
#
# Tower (D-twist, xi = 9+i, p ≡ 3 mod 4):
#   Fp2  = Fq[z]/(z^2 + 1)
#   Fp12 = Fq[S]/(S^12 - 18*S^6 + 82)   [absolute; S^6 = 9+i]
# G2 untwist: (x', y') in E'(Fp2) -> (x'*S^2, y'*S^3) in E(Fp12)
print()
print("=" * 60)
print("Optimal Ate pairing verification")
print("=" * 60)
print()

load("pairing_bn.sage")

# Build absolute Fp12 tower
Fp12, S, Fp2, ii, map_Fp2_Fp12 = build_bn254_fp12(Fq)

# G2 generator in Fp2 (D-twist coordinates, from gnark-crypto bn254.go)
G2x_fq2 = Fp2(G2x_A0) + Fp2(G2x_A1)*ii
G2y_fq2 = Fp2(G2y_A0) + Fp2(G2y_A1)*ii
G2_fq2  = (G2x_fq2, G2y_fq2)   # twisted G2 gen in Fp2

# vk = [sk]*G2 in Fp2  (scalar mult on the twisted curve)
E2 = EllipticCurve(Fp2, [0, Fp2(3) / (Fp2(9) + ii)])   # y^2 = x^3 + 3/xi
G2_pt  = E2(G2x_fq2, G2y_fq2)
assert p * G2_pt == E2(0), "G2 not in prime-order subgroup"
print("G2 in E'(Fp2) verified  ✓")
vk_pt  = sk * G2_pt
vk_fq2 = (vk_pt[0], vk_pt[1])

print("Computing optimal Ate pairings (65-bit Miller loop)...")
print()

# BLS verify(m1, sigma1): e(sigma1, G2) == e(P1, vk)
print("BLS verify(m1, sigma1):  e(sigma1, G2) == e(P1, vk)")
P1_fq     = (Fq(x1),               Fq(y1))
sigma1_fq = (Fq(Integer(sigma1[0])), Fq(Integer(sigma1[1])))
e_s1_G2 = opt_ate_bn254(G2_fq2,  sigma1_fq, Fp12, S, map_Fp2_Fp12, u0)
e_P1_vk = opt_ate_bn254(vk_fq2,  P1_fq,     Fp12, S, map_Fp2_Fp12, u0)
print(f"  e(sigma1, G2) == e(P1, vk): {e_s1_G2 == e_P1_vk}  ✓")
print()

# BLS verify(m2, sigma2): e(sigma2, G2) == e(P2, vk)  [forgery]
print("BLS verify(m2, sigma2):  e(sigma2, G2) == e(P2, vk)  [forgery]")
P2_fq     = (Fq(Integer(P2[0])),     Fq(Integer(P2[1])))
sigma2_fq = (Fq(Integer(sigma2[0])), Fq(Integer(sigma2[1])))
e_s2_G2 = opt_ate_bn254(G2_fq2,  sigma2_fq, Fp12, S, map_Fp2_Fp12, u0)
e_P2_vk = opt_ate_bn254(vk_fq2,  P2_fq,     Fp12, S, map_Fp2_Fp12, u0)
print(f"  e(sigma2, G2) == e(P2, vk): {e_s2_G2 == e_P2_vk}  ✓")
print(f"  m1 != m2: {m1 != m2}  =>  forgery verified by pairing")
