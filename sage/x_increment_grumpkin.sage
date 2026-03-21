# x-Increment construction — Grumpkin simulation
#
# Curve: Grumpkin  y^2 = x^3 - 17  over F_q  (j = 0, prime-order group G)
# q = BN254 Fr ≡ 1 mod 4 (v_2(q-1) = 28), so q ≡ 3 mod 4 does NOT hold.
#
# Inverse exclusion: instead of QR (2-nd power), we use 2^S-th power (S = v_2(q-1) = 28).
# y must satisfy y^((q-1)/2^S) == 1, i.e. y is a 2^S-th power in Fq*.
# Since -1 is NOT a 2^S-th power (because v_2(q-1) = S exactly),
# for any nonzero y: y is a 2^S-th power => -y is NOT a 2^S-th power.
# This gives inverse exclusion: negating P flips y to -y, which breaks canonicality.
#
# However, 2^S-th powers are only a 1/2^S fraction of Fq*, so the forward
# x-increment search (iterate x, check if sqrt(x^3+b) is a 2^S-th power)
# needs T ~ 2^(S+1) trials on average — impractical for S = 28.
#
# Reverse construction (for demonstration):
#   1. Pick random z in Fq*
#   2. y = z^(2^S) — guaranteed to be a 2^S-th power
#   3. Compute rhs = y^2 + 17 (since x^3 = y^2 - b = y^2 + 17)
#   4. Find a cube root x of rhs (q ≡ 1 mod 3, so use polynomial root finding)
#   5. P = (x, y) is on the curve with canonical y
#   6. Recover m = x // T, k = x % T
#
# This demonstrates the encoding and inverse exclusion properties.

load("y_increment.sage")  # for _x_from_y

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))["Grumpkin"]

print("=" * 60)
print("x-Increment construction — Grumpkin  (2^S-th power exclusion)")
print("=" * 60)
print()

q = Integer(int(_params["q"], 16))
r = Integer(int(_params["r"], 16))

Fq = GF(q)
E  = EllipticCurve(Fq, [0, _params["b"]])   # y^2 = x^3 - 17

assert E.order() == r and is_prime(r)

S = 28
assert (q - 1) % 2^S == 0 and (q - 1) % 2^(S+1) != 0, f"v_2(q-1) should be {S}"

print(f"q = {hex(q)}")
print(f"r = {hex(r)}")
print(f"v_2(q-1) = {S}")
print(f"Fraction of Fq* that are 2^{S}-th powers: 1/2^{S}")
print()

def is_2S_power(y, q, S):
    """Check if y is a 2^S-th power in Fq, i.e. y^((q-1)/2^S) == 1."""
    return y^((q - 1) // 2^S) == 1

# Verify that -1 is NOT a 2^S-th power (needed for inverse exclusion)
assert not is_2S_power(Fq(-1), q, S), "-1 must not be a 2^S-th power"
print(f"-1 is a 2^{S}-th power: {is_2S_power(Fq(-1), q, S)}  (good: exclusion works)")
print("=> If y is a 2^S-th power, then -y is NOT (and vice versa for 2^S-th powers).")
print()

def _cube_root(c, Fq):
    """Find a cube root of c in Fq. Returns None if c has no cube root."""
    if c == 0:
        return Fq(0)
    R = PolynomialRing(Fq, 'x')
    x = R.gen()
    roots = (x^3 - c).roots(multiplicities=False)
    return roots[0] if roots else None

T      = 128
M_bits = 120
M      = 2^M_bits

print(f"T = {T},  M = 2^{M_bits}")
print()


def xI_encode_grumpkin_reverse(T, E, r, S):
    """
    Reverse x-increment encoder for Grumpkin (demo).
    Picks a random canonical point and returns (P, m, k).
    """
    Fq = E.base_field()
    q  = Fq.characteristic()
    while True:
        z = Fq.random_element()
        if z == 0:
            continue
        y = z^(2^S)   # y is a 2^S-th power by construction
        assert is_2S_power(y, q, S)
        rhs = y^2 - E.a6()    # x^3 = y^2 - b  (b = a6 = -17, so x^3 = y^2 + 17)
        x = _cube_root(rhs, Fq)
        if x is None:
            continue   # rhs is not a perfect cube (prob ~2/3 when q ≡ 1 mod 3)
        P = E(x, y)
        if r * P != E(0):
            continue   # not in prime-order subgroup (shouldn't happen for prime-order curve)
        xi = Integer(x)
        m = xi // T
        k = xi % T
        return P, m, k


def xI_verify_grumpkin(m, P, T, E, r, S):
    """
    Verifies the x-increment relation R_xI for Grumpkin.
    Checks: on curve, x in window, in subgroup, y is a 2^S-th power.
    """
    if P == E(0):
        return False
    Fq  = E.base_field()
    q   = Fq.characteristic()
    x, y = Integer(P[0]), Integer(P[1])
    on_curve    = (Fq(y)^2 == Fq(x)^3 + E.a4() * Fq(x) + E.a6())
    in_window   = (m * T <= x < (m + 1) * T)
    in_subgroup = (r * P == E(0))
    is_canonical = is_2S_power(Fq(y), q, S)
    return on_curve and in_window and in_subgroup and is_canonical


# ── Demo: reverse-encode and verify several points ───────────────────────────

print("Demo: reverse-encode three points and verify")
print("(reverse construction: pick canonical y, solve for x, recover m)")
print("-" * 60)

for _ in range(3):
    P, m, k = xI_encode_grumpkin_reverse(T, E, r, S)
    x, y = Integer(P[0]), Integer(P[1])
    valid = xI_verify_grumpkin(m, P, T, E, r, S)
    print(f"  m  = {hex(int(m))}")
    print(f"  k  = {k}  (tweak)")
    print(f"  x  = {hex(x)}  ({x.bit_length()} bits)")
    print(f"  y  = {hex(y)}")
    print(f"  y is 2^{S}-th power: {is_2S_power(Fq(y), q, S)}")
    print(f"  R_xI valid: {valid}")
    tampered = xI_verify_grumpkin(m + 1, P, T, E, r, S)
    print(f"  R_xI valid for m+1 (should be False): {tampered}")
    neg_valid = xI_verify_grumpkin(m, -P, T, E, r, S)
    print(f"  R_xI valid for -P  (should be False): {neg_valid}  [2^{S}-th power exclusion]")
    print()

# ── Verify exclusion property: if y is canonical, -y is not ──────────────────

print(f"Verify exclusion: for canonical points (y is 2^{S}-th power),")
print(f"-y is NEVER a 2^{S}-th power.")
print("-" * 60)
for i in range(5):
    z = Fq.random_element()
    while z == 0:
        z = Fq.random_element()
    y = z^(2^S)
    ny = -y
    y_canon = is_2S_power(y, q, S)
    ny_canon = is_2S_power(ny, q, S)
    status = "OK" if (y_canon and not ny_canon) else "FAIL"
    print(f"  Test {i}: y canonical={y_canon}, -y canonical={ny_canon}  [{status}]")

print()
print(f"Note: 2^{S}-th powers are only 1/2^{S} of Fq*, so generic curve points")
print(f"almost never have canonical y. Forward x-increment search would need")
print(f"T ~ 2^{S+1} trials. The reverse construction above avoids this.")
print()
