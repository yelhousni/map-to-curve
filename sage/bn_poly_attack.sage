# Polynomial short vector for the BN curve family via CM theory
#
# BN parametrization (seed u):
#   q(u) = 36u^4 + 36u^3 + 24u^2 + 6u + 1   (field size)
#   p(u) = 36u^4 + 36u^3 + 18u^2 + 6u + 1   (group order)
#   t(u) = 6u^2 + 1                           (trace of Frobenius)
#
# CM discriminant D = -3 (j = 0): 4q - t^2 = 3 * f(u)^2 where
#   f(u) = 6u^2 + 4u + 1
#
# Frobenius pi = a_E + b_E * zeta_3 in Z[zeta_3]:
#   a_E(u) = 6u^2 + 2u + 1   (from t = 2*a_E - b_E and N(pi) = q)
#   b_E(u) = 6u^2 + 4u + 1   (= f(u))
# satisfying a_E^2 - a_E*b_E + b_E^2 = q (Eisenstein norm).
#
# Multiplying by a unit gives the attack short vector:
#   a(u) = 6u^2 + 2u + 1
#   b(u) = 2u                (= b_E - a_E)
# satisfying the paper's norm equation a(u)^2 + a(u)*b(u) + b(u)^2 = q(u).

print("=" * 60)
print("BN polynomial short vector — CM derivation")
print("=" * 60)
print()

R.<u> = QQ[]

q_poly = 36*u^4 + 36*u^3 + 24*u^2 + 6*u + 1
p_poly = 36*u^4 + 36*u^3 + 18*u^2 + 6*u + 1
t_poly = 6*u^2 + 1

print(f"q(u) = {q_poly}")
print(f"p(u) = {p_poly}")
print(f"t(u) = {t_poly}")
print()

# ── CM check: 4q - t^2 = 3 * f^2 ────────────────────────────────────────────
f_poly = 6*u^2 + 4*u + 1
lhs = 4*q_poly - t_poly^2
rhs = 3 * f_poly^2
print(f"CM check: 4q - t^2 = 3*(6u^2+4u+1)^2")
print(f"  {lhs} = {rhs} ? {lhs == rhs}")
print()

# ── Eisenstein factorization ──────────────────────────────────────────────────
# t = 2*a_E - b_E  =>  a_E = (t + b_E) / 2  with b_E = f
a_E = (t_poly + f_poly) / 2    # = 6u^2 + 2u + 1
b_E = f_poly                   # = 6u^2 + 4u + 1

norm = a_E^2 - a_E*b_E + b_E^2
print(f"Eisenstein factorization of q:")
print(f"  a_E(u) = {a_E}")
print(f"  b_E(u) = {b_E}")
print(f"  2*a_E - b_E = t? {2*a_E - b_E == t_poly}")
print(f"  a_E^2 - a_E*b_E + b_E^2 = q? {norm == q_poly}")
print()

# ── Unit map to attack short vector ──────────────────────────────────────────
a_poly = a_E              # 6u^2 + 2u + 1
b_poly = b_E - a_E        # 2u

print(f"Short vector (unit map (a_E, b_E) -> (a_E, b_E - a_E)):")
print(f"  a(u) = {a_poly}")
print(f"  b(u) = {b_poly}")
print(f"  a(u) - b(u) = t(u)? {a_poly - b_poly == t_poly}")
print(f"  a(u)^2 + a(u)*b(u) + b(u)^2 = q? {a_poly^2 + a_poly*b_poly + b_poly^2 == q_poly}")
print()

# ── Omega polynomial: b/a mod q in Q[u]/(q(u)) ───────────────────────────────
Rq.<uu> = R.quotient(q_poly)
omega_mod = Rq(b_poly) / Rq(a_poly)
omega_poly = omega_mod.lift()
print(f"omega(u) = b(u)/a(u) mod q(u) = {omega_poly}")

# Verify: omega^2 + omega + 1 = 0 mod q
check_min = omega_mod^2 + omega_mod + Rq(1)
print(f"omega^2 + omega + 1 = 0 mod q(u)? {check_min == 0}")

# Polynomial identity: omega(u)*a(u) - b(u) = k(u)*q(u)
prod     = omega_poly * a_poly
diff     = R(prod.change_ring(QQ)) - b_poly
quo, rem = diff.quo_rem(q_poly)
print(f"omega(u)*a(u) - b(u) = k(u)*q(u)?  remainder = {rem}  (exact: {rem == 0})")
print(f"  k(u) = {quo}")
print()

# ── Verification at BN254 ─────────────────────────────────────────────────────
print("=" * 60)
print("Verification at BN254")
print("=" * 60)
print()

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["BN254"]

u0  = Integer(int(_params["u0"], 16))
q0  = Integer(q_poly(u0))
p0  = Integer(p_poly(u0))

assert q0 == Integer(int(_params["q"], 16))
assert p0 == Integer(int(_params["r"], 16))

Fq = GF(q0)
g  = Fq.multiplicative_generator()
omega_ref = g^((q0 - 1) // 3)
assert omega_ref^3 == 1 and omega_ref != 1

a0 = Integer(a_poly(u0))
b0 = Integer(b_poly(u0))

omega_val = Integer(omega_poly(u0)) % q0
omega_attack = Fq(omega_val)

print(f"u0        = {hex(int(u0))}")
print(f"q0 prime  : {is_prime(q0)}")
print(f"p0 prime  : {is_prime(p0)}")
print()
sign_a = '+' if a0 >= 0 else '-'
sign_b = '+' if b0 >= 0 else '-'
print(f"a(u0)     = {hex(int(abs(a0)))}  ({abs(a0).bit_length()} bits, {sign_a})")
print(f"b(u0)     = {hex(int(abs(b0)))}  ({abs(b0).bit_length()} bits, {sign_b})")
print()

sqrt_q = isqrt(q0)
print(f"sqrt(q)   ~ 2^{sqrt_q.bit_length()}")
print(f"|a| <= sqrt(q): {abs(a0) <= sqrt_q}")
print(f"|b| <= sqrt(q): {abs(b0) <= sqrt_q}")
print()

print(f"omega(u0) mod q = {hex(omega_val)}")
print(f"is primitive cube root: {omega_attack^3 == 1 and omega_attack != 1}")
print(f"matches reference omega: {omega_val == int(omega_ref) or omega_val == int(omega_ref^2)}")
print()

# Lattice check: b(u0) mod q0 = omega(u0) * a(u0)
Fq_a = Fq(a0)
Fq_b = Fq(b0)   # Sage reduces negative integers mod q automatically
is_omega = (Fq_b == omega_attack * Fq_a)
print(f"b(u0) = omega(u0) * a(u0) mod q: {is_omega}")
print()

v1 = (a0, b0)
v2 = (a0 + b0, -a0)
print("Independent short basis used by the linear-combination search:")
print(f"  v1 = (a(u0), b(u0))       = ({hex(int(v1[0]))}, {hex(int(v1[1]))})")
print(f"  v2 = (a(u0)+b(u0), -a(u0)) = ({hex(int(v2[0]))}, -{hex(int(abs(v2[1])))})")
print(f"  v1 in L: {Fq(v1[1]) == omega_attack * Fq(v1[0])}")
print(f"  v2 in L: {Fq(v2[1]) == omega_attack * Fq(v2[0])}")
print()

print("Proposition 1 (BN short vector):")
print(f"  a(u) = 6u^2 + 2u + 1")
print(f"  b(u) = 2u")
print(f"  omega(u) = {omega_poly}")
print(f"  omega(u)*a(u) - b(u) = ({quo})*q(u)  [exact integer identity]")
print(f"  a(u)^2 + a(u)*b(u) + b(u)^2 = q(u)  [exact integer identity]")
