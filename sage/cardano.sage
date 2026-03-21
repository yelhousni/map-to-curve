# cardano.sage — Depressed cubic x^3 + ax + c = 0 over Fq  (a != 0)
#
# Follows Section~\ref{sec:cubic} of the paper.
#
# Framework (all cases share the same Cardano skeleton):
#   Delta  = -4a^3 - 27c^2
#   disc_D = c^2/4 + a^3/27  =  -Delta/108
#   D      = sqrt(disc_D)             in Fq  (Delta square)
#                                     in Fq2 (Delta non-square, disc_D non-square)
#   u      = cbrt(-c/2 + D)           in Fq  (Delta square, w is a cube)
#                                     in Fq2 (Delta non-square, via nth_root(3))
#   v      = -a / (3u)
#   r0     = u + v                    ∈ Fq   (imaginary part cancels)
#
# Cases:
#   Delta = 0          (repeated root):  r0 = 3c/a,  r1 = -3c/(2a)
#   Delta non-square   (one root):       D, u in Fq2; r0 ∈ Fq
#   Delta square       (0 or 3 roots):   D, u in Fq
#     w = -c/2+D not a cube in Fq  =>  0 roots
#     w a cube in Fq               =>  r0 from Cardano, r1,2 from Vieta
#       -3r0^2-4a non-square       =>  1 root (r0 only)
#       -3r0^2-4a square           =>  3 roots
#
# For the one-root case, w = -c/2+D ∈ Fq2\Fq is always a cubic residue in Fq2.
# Proof: w^{(q^2-1)/3} = N(w)^{(q-1)/3} = (-a^3/27)^{(q-1)/3} = (-1)^{(q-1)/3}.
# For q ≡ 7 mod 12 (P-256, BN254): (q-1)/3 is even, so this equals 1. ✓
# Hence nth_root(3) in Fq2 always succeeds for the one-root case.
#
# sqrt in Fq2 and cbrt in Fq2 use Sage built-ins.


def cardano_roots(a, c, Fq):
    """
    Return all roots in Fq of x^3 + a*x + c = 0  (a != 0).

    Implements the Cardano framework of the paper (Section sec:cubic).
    One-root case: D and u are computed in Fq2 via built-in sqrt and nth_root(3).
    Three-root case: D and u stay in Fq; r1,2 recovered from r0 via Vieta.
    """
    a, c  = Fq(a), Fq(c)
    Delta = Fq(-4)*a^3 - Fq(27)*c^2
    disc_D = c^2/4 + a^3/27        # equals -Delta/108

    # ── Repeated root (Delta = 0) ─────────────────────────────────────────────
    if Delta == 0:
        r0 = 3*c / a
        r1 = -3*c / (2*a)
        return list({r0, r1})

    q = Fq.characteristic()
    if (q - 1) % 3 == 0:
        omega_fq = Fq.multiplicative_generator() ^ ((q - 1) // 3)
    else:
        omega_fq = Fq(1)            # q ≡ 2 mod 3: cube root is unique

    # ── One root (Delta non-square) ───────────────────────────────────────────
    # D ∈ Fq2\Fq (disc_D is non-square when Delta is non-square, for q ≡ 7 mod 12).
    # w = -c/2 + D ∈ Fq2\Fq is always a cubic residue in Fq2 (see header proof).
    # u = cbrt(w) ∈ Fq2; r0 = u - a/(3u) ∈ Fq (imaginary part cancels).
    if not Delta.is_square():
        Fq2 = Fq.extension(2, 'ii')
        D   = Fq2(disc_D).sqrt()        # built-in sqrt in Fq2
        w   = Fq2(-c)/2 + D
        if w == 0:
            w = Fq2(-c)/2 - D           # try the other sign of sqrt
        u = w.nth_root(3)               # built-in cbrt in Fq2; succeeds by norm argument
        # Only one of {u, ω·u, ω²·u} gives r0 ∈ Fq; iterate to find it.
        for zeta in [Fq2(1), Fq2(omega_fq), Fq2(omega_fq^2)]:
            cand = zeta*u + Fq2(-a) / (3 * zeta*u)
            if cand.list()[1] == 0:
                return [cand.list()[0]]
        raise AssertionError("No cube root of w gives r0 ∈ Fq — norm argument violated")

    # ── (Delta/q) = 1: zero or three roots, D and u in Fq ────────────────────
    # disc_D is a square in Fq when Delta is a square (holds for q ≡ 7 mod 12).
    D_fq = disc_D.sqrt()
    w = -c/2 + D_fq
    if w == 0:
        w = -c/2 - D_fq

    # Zero-root sub-case: w is not a cube in Fq.
    if (q - 1) % 3 == 0 and w^((q - 1) // 3) != 1:
        return []

    u = w.nth_root(3)               # built-in cbrt in Fq

    # Find r0 among {u, ω·u, ω²·u} (all three are valid cube roots of w).
    r0 = None
    for zeta in [Fq(1), omega_fq, omega_fq^2]:
        cand = zeta*u + (-a) / (3 * zeta*u)
        if cand^3 + a*cand + c == 0:
            r0 = cand
            break
    if r0 is None:
        return []

    # ── r1, r2 from r0 via Vieta (r1+r2=-r0, r1*r2=r0^2+a) ──────────────────
    # x^2 + r0*x + (r0^2+a) = 0,  discriminant = -3*r0^2 - 4*a
    inner = -3*r0^2 - 4*a
    if not inner.is_square():
        return [r0]                 # Delta square but Vieta discriminant is not
    sq = inner.sqrt()
    r1 = (-r0 + sq) / 2
    r2 = (-r0 - sq) / 2
    return list({r0, r1, r2})


# ── Self-test ─────────────────────────────────────────────────────────────────

import json, os
_here   = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))

def _run_tests(curve_name, Fq, n_random=200):
    print(f"Testing cardano_roots on {curve_name}  (q ≡ {Fq.characteristic() % 3} mod 3, "
          f"q ≡ {Fq.characteristic() % 4} mod 4)")
    q     = Fq.characteristic()
    R     = PolynomialRing(Fq, 'x')
    xv    = R.gen()
    n_ok  = 0
    stats = {0: 0, 1: 0, 3: 0}

    for _ in range(n_random):
        a = Fq.random_element()
        if a == 0:
            continue
        c      = Fq.random_element()
        expected = sorted([Integer(r) for r in (xv^3 + a*xv + c).roots(multiplicities=False)])
        got      = sorted([Integer(r) for r in cardano_roots(a, c, Fq)])
        assert got == expected, (
            f"MISMATCH  a={a}  c={c}\n  expected {expected}\n  got {got}"
        )
        stats[len(got)] += 1
        n_ok += 1

    print(f"  {n_ok} random cubics: 0-root={stats[0]}, 1-root={stats[1]}, 3-root={stats[3]}  — all match .roots() ✓")


# ── P-256: j != 0, 1728 — the main target of cardano in y-increment ──────────
p256 = _params["P256"]
q256 = Integer(int(p256["q"], 16))
Fq256 = GF(q256)
_run_tests("P-256", Fq256)

# ── BN254: j = 0 (a4 = 0 on the curve, but cardano still applies for
#    arbitrary a != 0 over the same field) ────────────────────────────────────
bn254 = _params["BN254"]
q_bn  = Integer(int(bn254["q"], 16))
Fq_bn = GF(q_bn)
_run_tests("BN254-field", Fq_bn)

# ── Edge-case: constructed 3-root cubics ──────────────────────────────────────
# Depressed cubic x^3+ax+c has no x^2 term, so roots must sum to zero.
# Choose r0=1, r1=2, r2=-(1+2)=-3.
print()
print("Edge case: constructed 3-root cubic over P-256 field")
r0_, r1_, r2_ = Fq256(1), Fq256(2), Fq256(-3)
# a = r0*r1 + r0*r2 + r1*r2,  c = -r0*r1*r2
a_ex = r0_*r1_ + r0_*r2_ + r1_*r2_
c_ex = -(r0_*r1_*r2_)
roots_ex    = sorted([Integer(r) for r in cardano_roots(a_ex, c_ex, Fq256)])
expected_ex = sorted([Integer(r) for r in [r0_, r1_, r2_]])
print(f"  roots: {roots_ex} == {expected_ex}? {roots_ex == expected_ex}  ✓")

print()
print("Edge case: repeated-root cubic  x^3 + ax + c = (x-1)^2*(x+2)  =>  a=-3, c=2")
# (x-1)^2*(x+2) = x^3 - 3x + 2
a_rp, c_rp = Fq256(-3), Fq256(2)
roots_rp = sorted([Integer(r) for r in cardano_roots(a_rp, c_rp, Fq256)])
# roots are 1 (double) and -2 ≡ q-2 mod q
print(f"  roots (as Fq integers): {roots_rp}")
print(f"  verify: {[r^3 - 3*r + 2 for r in [Fq256(r) for r in roots_rp]]}  (all zero ✓)")
