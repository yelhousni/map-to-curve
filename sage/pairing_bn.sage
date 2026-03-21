# Optimal Ate pairing for BN254 — minimal self-contained Sage implementation
#
# Provides: opt_ate_bn254(Q_fq2, P_fq) -> GT element in Fp12
#
# Tower (D-twist, xi = 9+i, p ≡ 3 mod 4):
#   Fp2  = Fp[i]/(i^2 + 1)
#   Fp12 = Fp[S]/(S^12 - 18*S^6 + 82)   [absolute extension; S^6 = 9+i]
#
# G2 lives on the D-twist E'(Fp2): y^2 = x^3 + 3/xi
# Untwist: (x', y') in E'(Fp2) -> (x'*S^2, y'*S^3) in E(Fp12)

# ── Field tower ───────────────────────────────────────────────────────────────

def build_bn254_fp12(Fq):
    """
    Build the absolute Fp12 extension for BN254 and return (Fp12, S, map_Fp2_Fp12).

    Fp12 = Fq[S] / (S^12 - 18*S^6 + 82)
    S^6 = 9 + i   where i^2 = -1 (i = S^6 - 9)

    map_Fp2_Fp12(a0 + a1*i)  =  a0 + a1*(S^6 - 9)  =  (a0 - 9*a1) + a1*S^6
    """
    Fqz = Fq['z']; z = Fqz.gen()
    # Resultant of (z^6 - (9 + i), i^2 + 1) over Fq[z, i]:
    # = (z^6 - 9)^2 + 1 = z^12 - 18*z^6 + 82
    Fp12 = Fq.extension(z**12 - 18*z**6 + 82, names=('S',))
    S = Fp12.gen()

    Fq2z = Fq['zz']; zz = Fq2z.gen()
    Fp2 = Fq.extension(zz**2 + 1, names=('ii',))
    ii  = Fp2.gen()

    # i (in Fp2) corresponds to S^6 - 9 (in Fp12)
    def map_Fp2_Fp12(x):
        """Embed Fp2 element x = a0 + a1*i into Fp12."""
        coeffs = x.polynomial().list()
        a0 = Fq(coeffs[0]) if len(coeffs) > 0 else Fq(0)
        a1 = Fq(coeffs[1]) if len(coeffs) > 1 else Fq(0)
        return Fp12(a0) + Fp12(a1) * (S**6 - 9)

    return Fp12, S, Fp2, ii, map_Fp2_Fp12

# ── Miller loop helpers ─────────────────────────────

def _double_line_j(S_pt, P, a):
    """Double S_pt (extended Jacobian) and evaluate tangent line at P (affine)."""
    X, Y, Z, Z2 = S_pt
    xP, yP = P
    t1 = Y**2
    t2 = 4*X*t1
    if a == 0:
        t3 = 3*X**2
    elif a == -3:
        t3 = 3*(X - Z2)*(X + Z2)
    else:
        t3 = 3*X**2 + a*Z2**2
    X1 = t3**2 - 2*t2
    Y1 = t3*(t2 - X1) - 8*t1**2
    Z1 = Z*2*Y
    ld = Z1*Z2
    ln = ld*yP - 2*t1 - t3*(Z2*xP - X)
    return ln, (X1, Y1, Z1, Z1**2)

def _add_line_j(S_pt, Q, P):
    """Add S_pt (extended Jacobian) + Q (affine) and evaluate secant at P (affine)."""
    X, Y, Z, Z2 = S_pt
    xQ, yQ = Q
    xP, yP = P
    t1 = xQ*Z2 - X
    t2 = yQ*Z*Z2 - Y
    t3 = t1**2
    t4 = t1*t3
    t5 = X*t3
    XX = t2**2 - (t4 + 2*t5)
    YY = t2*(t5 - XX) - Y*t4
    ZZ = Z*t1
    ld = ZZ
    ln = ld*(yP - yQ) - t2*(xP - xQ)
    return ln, (XX, YY, ZZ, ZZ**2)

def _miller_function_ate(Q, P, a, T):
    """
    Compute f_{T,Q}(P) via Miller's algorithm (extended Jacobian coordinates).
    Returns (f, S) where S is the accumulated point in extended Jacobian.
    """
    m = Q[0].parent()(1)   # identity in the coefficient field
    S_jac = (Q[0], Q[1], Q[0].parent()(1), Q[0].parent()(1))
    QQ = (Q[0], Q[1])
    PP = (P[0], P[1])
    if T < 0:
        T = -T
        QQ = (Q[0], -Q[1])
        S_jac = (Q[0], -Q[1], Q[0].parent()(1), Q[0].parent()(1))
    loop = Integer(T).digits(2)
    for i in range(len(loop) - 2, -1, -1):
        bi = loop[i]
        ln, S_jac = _double_line_j(S_jac, PP, a)
        m = m**2 * ln
        if bi == 1:
            ln, S_jac = _add_line_j(S_jac, QQ, PP)
            m = m * ln
    return m, S_jac

# ── Final exponentiation ──────────

def _final_exp_easy_k12(m):
    """Easy part: m^((q^6-1)*(q^2+1))."""
    mp6 = m.frobenius(6)
    f   = mp6 * (1/m)           # m^(q^6-1)
    f   = f * f.frobenius(2)    # m^((q^6-1)*(q^2+1))
    return f

def _final_exp_hard_bn(m, u):
    """
    Hard part of the final exponentiation for BN curves.
    Fuentes-Castaneda et al., SAC'2011.
    Cost: 3 exp(u) + 3 S + 10 M + 3 frob
    """
    fx    = m**u
    f2x   = fx**2
    f4x   = f2x**2
    f6x   = f4x * f2x
    f6x2  = f6x**u
    f12x2 = f6x2**2
    f12x3 = f12x2**u
    a   = f12x3 * f6x2 * f6x
    b   = a * f2x.frobenius(6)
    res = (a * f6x2 * m) * b.frobenius() * a.frobenius(2) * (b * m.frobenius(6)).frobenius(3)
    return res

# ── Optimal Ate Miller loop for BN ───────────────

def _miller_loop_opt_ate_bn(Q_fp12, P_fp, u):
    """
    Optimal Ate Miller loop for BN curves.
    f_{6u+2, Q}(P) * l_{[6u+2]Q, pi(Q)}(P) * l_{[6u+2]Q+pi(Q), pi^2(-Q)}(P)

    Q_fp12: G2 point untwisted into E(Fp12) as (x, y) tuple with x,y in Fp12
    P_fp:   G1 point as (x, y) tuple with x,y in Fp
    u:      BN seed (integer)
    """
    T = 6*u + 2
    Q = Q_fp12
    if T < 0:
        Q_neg = (Q[0], -Q[1])
        m, S = _miller_function_ate(Q_neg, P_fp, 0, -T)
    else:
        m, S = _miller_function_ate(Q, P_fp, 0, T)

    # pi(Q): apply q-power Frobenius to untwisted Q coordinates
    pQ  = (Q[0].frobenius(),  Q[1].frobenius())
    ln1, R1 = _add_line_j(S, pQ, (P_fp[0], P_fp[1]))

    # pi^2(-Q)
    p2Q = (Q[0].frobenius(2), -Q[1].frobenius(2))
    ln2, R2 = _add_line_j(R1, p2Q, (P_fp[0], P_fp[1]))

    return m * ln1 * ln2

# ── Public API ────────────────────────────────────────────────────────────────

def opt_ate_bn254(Q_fq2, P_fq, Fp12, S, map_Fp2_Fp12, u):
    """
    Compute the optimal Ate pairing e(P, Q) for BN254.

    Q_fq2 : G2 generator as Fq2 coordinates (x, y) with x,y in Fp2
            (coordinates of the D-twisted point; NOT yet untwisted)
    P_fq  : G1 point as Fq coordinates (x, y) with x,y in Fq
    Fp12  : the absolute Fp12 extension (from build_bn254_fp12)
    S     : generator of Fp12 with S^6 = 9+i
    map_Fp2_Fp12: embedding Fp2 -> Fp12
    u     : BN254 seed = 0x44e992b44a6909f1

    Returns a GT element in Fp12^*.
    """
    # Untwist G2: (x', y') in E'(Fp2) -> (x'*S^2, y'*S^3) in E(Fp12)
    Qx_fp12 = map_Fp2_Fp12(Q_fq2[0]) * S**2
    Qy_fp12 = map_Fp2_Fp12(Q_fq2[1]) * S**3
    Q_fp12  = (Qx_fp12, Qy_fp12)

    P_fp = (Fp12(P_fq[0]), Fp12(P_fq[1]))

    m = _miller_loop_opt_ate_bn(Q_fp12, P_fp, u)
    m = _final_exp_easy_k12(m)
    m = _final_exp_hard_bn(m, u)
    return m
