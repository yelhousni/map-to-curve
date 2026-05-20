# BN x-increment linear-combination attacks.
#
# This script reproduces the concrete attack cases from Section 3.1:
#   - Ethereum BN254 with M = 2^120, T = 128:
#       relation instances exist, but none has a canonical signing tweak.
#   - Beuchat/TEPLA BN254B with M = 2^120, T = 128:
#       complete relation-based BLS forgery.
#   - Ethereum BN254 with M = 2^124, T = 128:
#       complete message-level BLS forgery.
#
# The search uses the BN short-vector basis
#   v1 = (a, b),       a = 6u^2 + 2u + 1, b = 2u,
#   v2 = (a + b, -a),
# and enumerates (X,Y) = i*v1 + j*v2 over the exhaustive coefficient
# bounds derived in the paper.

import json
import os

print("=" * 72)
print("BN x-increment linear-combination attacks")
print("=" * 72)
print()

_here = os.path.dirname(os.path.abspath(__file__)) if "__file__" in dir() else os.getcwd()
_params = json.load(open(os.path.join(_here, "curves_params.json")))

T_DEFAULT = 128


def hx(x):
    return "0x%x" % Integer(x)


def bn_polynomials(u):
    q = Integer(36*u^4 + 36*u^3 + 24*u^2 + 6*u + 1)
    r = Integer(36*u^4 + 36*u^3 + 18*u^2 + 6*u + 1)
    a = Integer(6*u^2 + 2*u + 1)
    b = Integer(2*u)
    omega = Integer(18*u^3 + 18*u^2 + 9*u + 1) % q
    return q, r, a, b, omega


def coefficient_bounds(a, b, q, N):
    i_bound = floor((2*a + b) * (N - 1) / q)
    j_bound = floor((a + b) * (N - 1) / q)
    return Integer(i_bound), Integer(j_bound)


def is_x_coordinate(Fq, curve_b, x):
    return (Fq(x)^3 + Fq(curve_b)).is_square()


def y_coordinate(Fq, curve_b, x):
    rhs = Fq(x)^3 + Fq(curve_b)
    assert rhs.is_square()
    return Integer(rhs.sqrt())


def canonical_tweak(Fq, curve_b, m, T):
    for k in range(T):
        if is_x_coordinate(Fq, curve_b, Integer(m)*T + k):
            return Integer(k)
    return None


def candidate_orientations(i, j, a, b, q, N, omega, Fq, curve_b, T):
    X = Integer(i*a + j*(a + b))
    Y = Integer(i*b - j*a)

    # Only same-sign short representatives yield small positive coordinates.
    if X > 0 and Y > 0:
        x_base, y_base = X, Y
    elif X < 0 and Y < 0:
        x_base, y_base = -X, -Y
    else:
        return []

    if not (0 <= x_base < N and 0 <= y_base < N):
        return []

    out = []
    for e, x1, x2 in [(1, x_base, y_base), (2, y_base, x_base)]:
        if x1 == 0 or x2 == 0:
            continue
        assert Fq(x2) == Fq(omega)^e * Fq(x1)
        if not is_x_coordinate(Fq, curve_b, x1):
            continue
        # The second check is redundant on j = 0 once x2 = omega^e*x1, but
        # keeping it makes the printed relation instances self-contained.
        if not is_x_coordinate(Fq, curve_b, x2):
            continue

        m1, k1 = x1.quo_rem(T)
        m2, k2 = x2.quo_rem(T)
        k1_star = canonical_tweak(Fq, curve_b, m1, T)
        k2_star = canonical_tweak(Fq, curve_b, m2, T)
        source_sides = []
        if k1_star == k1:
            source_sides.append(1)
        if k2_star == k2:
            source_sides.append(2)

        out.append({
            "i": Integer(i),
            "j": Integer(j),
            "e": Integer(e),
            "x1": Integer(x1),
            "x2": Integer(x2),
            "m1": Integer(m1),
            "k1": Integer(k1),
            "k1_star": k1_star,
            "m2": Integer(m2),
            "k2": Integer(k2),
            "k2_star": k2_star,
            "source_sides": source_sides,
        })
    return out


def search_case(curve_key, M_bits, T=T_DEFAULT):
    p = _params[curve_key]
    u = Integer(int(p["u0"], 16))
    q, r, a, b, omega = bn_polynomials(u)
    curve_b = Integer(p["b"])

    assert q == Integer(int(p["q"], 16))
    assert r == Integer(int(p["r"], 16))
    assert is_prime(q)
    assert is_prime(r)
    assert (a^2 + a*b + b^2) == q
    assert (omega*a - b) % q == 0

    Fq = GF(q)
    assert Fq(omega)^2 + Fq(omega) + 1 == 0

    N = Integer(2^M_bits * T)
    i_bound, j_bound = coefficient_bounds(a, b, q, N)

    valid = []
    for i in range(-i_bound, i_bound + 1):
        for j in range(-j_bound, j_bound + 1):
            if i == 0 and j == 0:
                continue
            valid += candidate_orientations(i, j, a, b, q, N, omega, Fq, curve_b, T)

    source_compatible = [c for c in valid if len(c["source_sides"]) > 0]

    return {
        "curve_key": curve_key,
        "u": u,
        "q": q,
        "r": r,
        "curve_b": curve_b,
        "a": a,
        "b": b,
        "omega": omega,
        "M_bits": Integer(M_bits),
        "T": Integer(T),
        "N": N,
        "i_bound": i_bound,
        "j_bound": j_bound,
        "valid": valid,
        "source_compatible": source_compatible,
    }


def triples(candidates):
    return [(c["i"], c["j"], c["e"]) for c in candidates]


def find_candidate(case, i, j, e):
    for c in case["valid"]:
        if c["i"] == i and c["j"] == j and c["e"] == e:
            return c
    raise AssertionError("candidate not found: (%s,%s,%s)" % (i, j, e))


def print_candidate(c, indent="  "):
    print("%s(i,j,e) = (%s,%s,%s)" % (indent, c["i"], c["j"], c["e"]))
    print("%sx1 = %s" % (indent, hx(c["x1"])))
    print("%sx2 = %s" % (indent, hx(c["x2"])))
    print("%sm1 = %s, k1 = %s, k1* = %s" %
          (indent, hx(c["m1"]), c["k1"], c["k1_star"]))
    print("%sm2 = %s, k2 = %s, k2* = %s" %
          (indent, hx(c["m2"]), c["k2"], c["k2_star"]))
    if c["source_sides"]:
        print("%ssigning-oracle side(s): %s" % (indent, c["source_sides"]))
    else:
        print("%sno canonical signing-oracle side" % indent)


def print_case_summary(title, case, list_valid=False):
    print("-" * 72)
    print(title)
    print("-" * 72)
    print("seed u      = %s" % hx(case["u"]))
    print("q           = %s" % hx(case["q"]))
    print("curve       = y^2 = x^3 + %s" % case["curve_b"])
    print("M, T, N     = 2^%s, %s, 2^%s" %
          (case["M_bits"], case["T"], case["M_bits"] + case["T"].nbits() - 1))
    print("bounds      = |i| <= %s, |j| <= %s" %
          (case["i_bound"], case["j_bound"]))
    print("valid relation triples        : %s" % len(case["valid"]))
    print("source-compatible triples     : %s" % len(case["source_compatible"]))
    if list_valid:
        print("all valid relation triples    : %s" % triples(case["valid"]))
    if case["source_compatible"]:
        print("all source-compatible triples : %s" %
              triples(case["source_compatible"]))
    print()


def scalar_relation(case, source, target):
    E = EllipticCurve(GF(case["q"]), [0, case["curve_b"]])
    P_source = E(source[0], source[1])
    P_target = E(target[0], target[1])
    Fr = GF(case["r"])
    lam0 = Fr.multiplicative_generator()^((case["r"] - 1) // 3)
    phi_source = E(GF(case["q"])(case["omega"]) * P_source[0], P_source[1])

    # Name lambda so that phi(P) = [lambda]P for the same omega used in
    # the x-coordinate relation.  The field generator may return either
    # primitive cubic root, so this alignment is necessary for readable output.
    if Integer(lam0) * P_source == phi_source:
        lam = lam0
    elif Integer(lam0^2) * P_source == phi_source:
        lam = lam0^2
    else:
        raise AssertionError("scalar root does not match x -> omega*x")

    options = [
        (Integer(lam), "lambda"),
        (Integer(lam^2), "lambda^2"),
    ]
    for scalar, name in options:
        if scalar * P_source == P_target:
            return scalar, name, P_source, P_target
    raise AssertionError("no order-3 scalar relation found")


def verify_group_forgery(case, c, source_side):
    Fq = GF(case["q"])
    y = y_coordinate(Fq, case["curve_b"], c["x1"])
    assert y == y_coordinate(Fq, case["curve_b"], c["x2"])

    if source_side == 1:
        source = (c["x1"], y)
        target = (c["x2"], y)
        source_label = "1"
        target_label = "2"
    else:
        source = (c["x2"], y)
        target = (c["x1"], y)
        source_label = "2"
        target_label = "1"

    mu, mu_name, P_source, P_target = scalar_relation(case, source, target)

    set_random_seed(2026)
    sk = ZZ.random_element(1, case["r"] - 1)
    sigma_source = sk * P_source
    sigma_target = mu * sigma_source

    print("group-level forgery check")
    print("  y = %s" % hx(y))
    print("  source side = %s, target side = %s" % (source_label, target_label))
    print("  P_target = [%s] P_source: %s" % (mu_name, mu * P_source == P_target))
    print("  sigma_target = [%s] sigma_source = [sk] P_target: %s" %
          (mu_name, sigma_target == sk * P_target))
    print()

    return {
        "y": y,
        "mu": mu,
        "mu_name": mu_name,
        "sk": sk,
        "P_source": P_source,
        "P_target": P_target,
        "sigma_source": sigma_source,
        "sigma_target": sigma_target,
        "source_side": source_side,
    }


def ethereum_pairing_data(case):
    Fq = GF(case["q"])
    Fp12, S, Fp2, ii, map_Fp2_Fp12 = build_bn254_fp12(Fq)

    p = _params["BN254"]
    G2x_A0 = Integer(p["G2x_A0"])
    G2x_A1 = Integer(p["G2x_A1"])
    G2y_A0 = Integer(p["G2y_A0"])
    G2y_A1 = Integer(p["G2y_A1"])

    G2x_fq2 = Fp2(G2x_A0) + Fp2(G2x_A1)*ii
    G2y_fq2 = Fp2(G2y_A0) + Fp2(G2y_A1)*ii
    E2 = EllipticCurve(Fp2, [0, Fp2(3) / (Fp2(9) + ii)])
    G2_pt = E2(G2x_fq2, G2y_fq2)
    assert case["r"] * G2_pt == E2(0)

    return Fp12, S, map_Fp2_Fp12, G2_pt


def beuchat_pairing_data(case):
    # For q == 1 mod 4, use Fq2 = Fq[ii]/(ii^2 - 5).  With xi = ii, the
    # D-twist is E': y^2 = x^3 + b/xi and Fq12 is generated by S^6 = xi,
    # hence S^12 = 5.
    Fq = GF(case["q"])
    beta = Fq(5)

    Fqz = Fq["z"]
    z = Fqz.gen()
    Fp2 = Fq.extension(z^2 - beta, names=("ii",))
    ii = Fp2.gen()

    FqS = Fq["S"]
    S_var = FqS.gen()
    Fp12 = Fq.extension(S_var^12 - beta, names=("S",))
    S = Fp12.gen()

    def map_Fp2_Fp12(x):
        coeffs = x.polynomial().list()
        a0 = Fq(coeffs[0]) if len(coeffs) > 0 else Fq(0)
        a1 = Fq(coeffs[1]) if len(coeffs) > 1 else Fq(0)
        return Fp12(a0) + Fp12(a1) * S^6

    E2 = EllipticCurve(Fp2, [0, Fp2(case["curve_b"]) / ii])
    order_E2 = E2.cardinality()
    assert order_E2 % case["r"] == 0
    cofactor = order_E2 // case["r"]

    set_random_seed(2026)
    for _ in range(32):
        G2_pt = cofactor * E2.random_point()
        if G2_pt != E2(0) and case["r"] * G2_pt == E2(0):
            return Fp12, S, map_Fp2_Fp12, G2_pt
    raise AssertionError("could not sample a Beuchat BN254B G2 subgroup point")


def verify_pairing(case, group_check):
    load("pairing_bn.sage")

    if case["curve_key"] == "BN254":
        print("pairing-level BLS verification on Ethereum BN254")
        Fp12, S, map_Fp2_Fp12, G2_pt = ethereum_pairing_data(case)
    elif case["curve_key"] == "BN254B_Beuchat":
        print("pairing-level BLS verification on Beuchat/TEPLA BN254B")
        Fp12, S, map_Fp2_Fp12, G2_pt = beuchat_pairing_data(case)
    else:
        raise AssertionError("no pairing data for curve %s" % case["curve_key"])

    Fq = GF(case["q"])
    G2_fq2 = (G2_pt[0], G2_pt[1])
    vk_pt = group_check["sk"] * G2_pt
    vk_fq2 = (vk_pt[0], vk_pt[1])

    P_target = group_check["P_target"]
    sigma_target = group_check["sigma_target"]
    P_target_fq = (Fq(Integer(P_target[0])), Fq(Integer(P_target[1])))
    sigma_target_fq = (Fq(Integer(sigma_target[0])), Fq(Integer(sigma_target[1])))

    e_sig_G2 = opt_ate_bn254(
        G2_fq2, sigma_target_fq, Fp12, S, map_Fp2_Fp12, case["u"]
    )
    e_P_vk = opt_ate_bn254(
        vk_fq2, P_target_fq, Fp12, S, map_Fp2_Fp12, case["u"]
    )
    print("  e(sigma_target, G2) == e(P_target, vk): %s" % (e_sig_G2 == e_P_vk))
    print()


# ---------------------------------------------------------------------------
# Ethereum BN254, GMMZ bound M = 2^120: relation attack only.
# ---------------------------------------------------------------------------

eth_120 = search_case("BN254", 120)
print_case_summary(
    "Ethereum BN254 with M = 2^120, T = 128: relation instances only",
    eth_120,
    list_valid=True,
)
eth_120_example = find_candidate(eth_120, -1, 0, 1)
print("paper example")
print_candidate(eth_120_example)
assert eth_120_example["source_sides"] == []
print("conclusion: no valid oriented pair in this exhaustive range is a")
print("message-only signing-oracle query under the canonical tweak rule.")
print()


# ---------------------------------------------------------------------------
# Beuchat/TEPLA BN254B, GMMZ bound M = 2^120: complete relation-based forgery.
# ---------------------------------------------------------------------------

beuchat_120 = search_case("BN254B_Beuchat", 120)
print_case_summary(
    "Beuchat/TEPLA BN254B with M = 2^120, T = 128: complete forgery",
    beuchat_120,
)
beuchat_example = find_candidate(beuchat_120, -2, 1, 1)
print("paper example")
print_candidate(beuchat_example)
assert beuchat_example["x1"] == beuchat_120["a"] - beuchat_120["b"]
assert beuchat_example["x2"] == beuchat_120["a"] + 2*beuchat_120["b"]
assert beuchat_example["k1"] == 1 and beuchat_example["k1_star"] == 0
assert beuchat_example["k2"] == 1 and beuchat_example["k2_star"] == 1
beuchat_group = verify_group_forgery(beuchat_120, beuchat_example, source_side=2)
verify_pairing(beuchat_120, beuchat_group)


# ---------------------------------------------------------------------------
# Ethereum BN254, M = 2^124: complete message-level forgery.
# ---------------------------------------------------------------------------

eth_124 = search_case("BN254", 124)
print_case_summary(
    "Ethereum BN254 with M = 2^124, T = 128: complete forgery",
    eth_124,
)
eth_124_example = find_candidate(eth_124, -29, 15, 1)
print("paper example")
print_candidate(eth_124_example)
assert eth_124_example["k1"] == eth_124_example["k1_star"] == 0
assert eth_124_example["k2"] == eth_124_example["k2_star"] == 1
eth_124_group = verify_group_forgery(eth_124, eth_124_example, source_side=1)
verify_pairing(eth_124, eth_124_group)

print("=" * 72)
print("done")
print("=" * 72)
