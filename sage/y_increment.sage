# y-Increment construction (this work) — generic constructor and relation verifier
#
# Constructor (Prover):
#   Input : message m in {0, ..., M-1}, window T, curve E/Fq, group order r
#   Output: point P = (x, y) in G with y in [mT, (m+1)T)
#   Method: try y = mT, mT+1, ..., (m+1)T-1; for each y solve x^3+ax+c=0
#           (c = b - y^2) and return the first (x,y) in G.
#
# Inverse exclusion (trivial, no witness needed):
#   Negation sends (x,y) -> (x,-y), and -y = q-y ≥ q-MT > MT for any y in [0,MT).
#   So inverse points always encode different messages. No field restriction on q.
#
# Relation R_yI:
#   Statement: (m, (x, y))  with witness w = k
#   Valid iff:
#     (1) k in [0, T)                              (tweak in range)
#     (2) y = m*T + k                              (encoding window)
#     (3) x^3 + ax + b = y^2 in Fq               (point on E)
#     (4) r * (x, y) = O                           (point in prime-order subgroup)

def _x_from_y(yf, E):
    """
    Return all x in Fq such that (x, yf) lies on E.
    Solves x^3 + a4*x + (a6 - yf^2) = 0.
    """
    Fq = E.base_field()
    R  = PolynomialRing(Fq, 'x')
    xv = R.gen()
    c  = E.a6() - yf^2
    return (xv^3 + E.a4()*xv + c).roots(multiplicities=False)


def yI_encode(m, T, E, r):
    """
    y-Increment encoder.
    Returns (P, k) where P in G has y-coord y = m*T + k, k in [0,T),
    or raises ValueError if no valid point exists in the window.
    """
    Fq = E.base_field()
    q  = Fq.characteristic()
    for k in range(T):
        y = Integer(m * T + k)
        if y >= q:
            continue
        for x in _x_from_y(Fq(y), E):
            P = E(x, y)
            if r * P == E(0):
                return P, k
    raise ValueError(f"No valid y-coordinate in [{m*T}, {(m+1)*T})")


def yI_verify(m, P, T, E, r):
    """
    Verifies the y-increment relation R_yI.
    Returns True iff (m, P) is a valid statement.
    """
    if P == E(0):
        return False
    Fq    = E.base_field()
    x, y  = Integer(P[0]), Integer(P[1])
    k     = y - m * T
    in_window   = (0 <= k < T)
    on_curve    = (Fq(y)^2 == Fq(x)^3 + E.a4()*Fq(x) + E.a6())
    in_subgroup = (r * P == E(0))
    return in_window and on_curve and in_subgroup
