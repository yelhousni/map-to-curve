# x-Increment construction (GMMZ) — generic constructor and relation verifier
#
# Constructor (Prover):
#   Input : message m in {0, ..., M-1}, window T, curve E/Fq, group order r
#   Output: point P = (x, y) in G with x in [mT, (m+1)T)
#   Method: try x = mT, mT+1, ..., (m+1)T-1 until x is a valid x-coordinate on E
#           and (x, y) lies in G.  Return (m, (x, y)) and tweak k = x - mT.
#
# Inverse exclusion (GMMZ, field restriction):
#   The witness for R_xI includes z with z^2 = y (i.e. y must be a QR).
#   When q ≡ 3 mod 4, exactly one of {y, -y} is a QR, so this uniquely
#   selects the canonical root without a sign bit.
#   Encoder: pick the square root of x^3+ax+b that is itself a QR.
#   Verifier: check y.is_square() in Fq.
#
# Relation R_xI:
#   Statement: (m, (x, y))  with witness w = (k, z)
#   Valid iff:
#     (1) y^2 = x^3 + ax + b in Fq        (point on E)
#     (2) x = m*T + k,  k in [0, T)       (encoding window)
#     (3) r * (x, y) = O                  (point in prime-order subgroup G)
#     (4) y is a QR in Fq                 (inverse exclusion: z^2 = y has a solution)

def xI_encode(m, T, E, r):
    """
    x-Increment encoder.
    Returns (P, k) where P in G has x-coord in [m*T, (m+1)*T) and k = x(P) - m*T,
    or raises ValueError if no valid point exists in the window.

    Canonical y: the square root of (x^3+ax+b) that is itself a QR in Fq.
    When q ≡ 3 mod 4, exactly one of {y, -y} is a QR, so the choice is unique.
    """
    Fq = E.base_field()
    q  = Fq.characteristic()
    a4, a6 = E.a4(), E.a6()
    for k in range(T):
        x = Integer(m * T + k)
        if x >= q:
            continue
        rhs = Fq(x)^3 + a4 * Fq(x) + a6
        if rhs.is_square():
            y = rhs.sqrt()
            if not y.is_square():   # y is not a QR: take the other root
                y = -y
            assert y.is_square(), "Neither root is a QR — q ≡ 3 mod 4 required"
            P = E(x, y)
            assert r * P == E(0), "Point not in prime-order subgroup"
            return P, k
    raise ValueError(f"No valid x-coordinate in [{m*T}, {(m+1)*T})")

def xI_verify(m, P, T, E, r):
    """
    Verifies the x-increment relation R_xI.
    Returns True iff (m, P) is a valid statement.
    """
    if P == E(0):
        return False
    Fq  = E.base_field()
    x, y = Integer(P[0]), Integer(P[1])
    on_curve    = (Fq(y)^2 == Fq(x)^3 + E.a4() * Fq(x) + E.a6())
    in_window   = (m * T <= x < (m + 1) * T)
    in_subgroup = (r * P == E(0))
    is_qr       = Fq(y).is_square()   # inverse exclusion: y must be a QR
    return on_curve and in_window and in_subgroup and is_qr
