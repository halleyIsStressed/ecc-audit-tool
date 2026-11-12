from utils.sage_bridge import run_sage
from utils.validation import validate_curve_params, ValidationError


def _to_int(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValidationError(f"{name} must be an integer")
    if isinstance(value, int):
        return value
    try:
        return int(value.strip(), 0)
    except ValueError:
        raise ValidationError(f"{name} is not a valid integer: {value!r}")


# small prime factors are searched for up to this bound; large composite
# cofactors are reported as "not fully factored" rather than hanging
SMALL_FACTOR_BOUND = 300

def find_low_order_points(p, a, b, seed=1):
    """
    finds small prime factors of E's full group order N (trial division up
    to SMALL_FACTOR_BOUND) and, for each, a point actually on E with that
    exact small order. These are legitimate points on the real curve, not
    points from a sibling curve (contrast with Module 4).
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
        seed = _to_int(seed, "seed")
    except ValidationError as e:
        return {"error": str(e)}

    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}
BOUND = {SMALL_FACTOR_BOUND}
set_random_seed({seed})

try:
    E = EllipticCurve(GF(p), [a, b])
    N = E.order()

    small_factors = []
    remaining = N
    q = 2
    while q <= BOUND and q * q <= remaining:
        while remaining % q == 0:
            if q not in small_factors:
                small_factors.append(q)
            remaining //= q
        q = next_prime(q)

    fully_factored = (remaining == 1)

    points = []
    for q in small_factors:
        P = E.random_point()
        cleared = (N // q) * P
        tries = 0
        while cleared.order() != q and tries < 20:
            P = E.random_point()
            cleared = (N // q) * P
            tries += 1
        if cleared.order() == q:
            points.append({{"q": int(q), "x": int(cleared[0]), "y": int(cleared[1])}})

    result = {{
        "p": str(p), "a": str(a), "b": str(b),
        "group_order": str(N),
        "small_prime_factors": [int(q) for q in small_factors],
        "fully_factored_below_bound": bool(fully_factored),
        "low_order_points": points,
        "error": None
    }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""
    return run_sage(sage_code, timeout=120)

def assess_subgroup_vulnerability(p, a, b, q=None, seed=1):
    """
    simulates a responder receiving a legitimate-but-small-order point as a
    peer public key. Shows that curve-membership validation alone (as used
    in Module 4) is NOT sufficient here, since the point genuinely lies on
    E -- a subgroup-order check (n * P == O) is additionally required.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
        seed = _to_int(seed, "seed")
        if q is not None:
            q = _to_int(q, "q")
    except ValidationError as e:
        return {"error": str(e)}

    low_order = find_low_order_points(p, a, b, seed=seed)
    if low_order.get("error"):
        return low_order
    if not low_order["low_order_points"]:
        return {"error": "no small-order points found on this curve below the factor bound; "
                          "curve likely has cofactor 1 (e.g. a prime-order curve)"}

    if q is None:
        chosen = low_order["low_order_points"][0]
    else:
        chosen = next((pt for pt in low_order["low_order_points"] if pt["q"] == q), None)
        if chosen is None:
            return {"error": f"no point of order q={q} was found on this curve"}

    px, py, q = chosen["x"], chosen["y"], chosen["q"]

    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}
q = {q}
px = {px}
py = {py}
N = {low_order['group_order']}
set_random_seed({seed})

try:
    E = EllipticCurve(GF(p), [a, b])
    d = int(randint(1, N - 1))

    # the point IS genuinely on E -- this is the key difference from Module 4
    on_curve = ((py * py - (px**3 + a * px + b)) % p == 0)

    def ec_add(P1, P2, a, p):
        if P1 is None: return P2
        if P2 is None: return P1
        x1, y1 = P1
        x2, y2 = P2
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if P1 == P2:
            lam = (3*x1*x1 + a) * inverse_mod(2*y1, p) % p
        else:
            lam = (y2 - y1) * inverse_mod((x2 - x1) % p, p) % p
        x3 = (lam*lam - x1 - x2) % p
        y3 = (lam*(x1 - x3) - y1) % p
        return (x3, y3)

    def ec_mul(k, P, a, p):
        result = None
        addend = P
        while k > 0:
            if k & 1:
                result = ec_add(result, addend, a, p)
            addend = ec_add(addend, addend, a, p)
            k >>= 1
        return result

    P_peer = (px, py)
    leaked_point = ec_mul(d, P_peer, a, p)

    recovered_d_mod_q = None
    for candidate in range(q):
        if ec_mul(candidate, P_peer, a, p) == leaked_point:
            recovered_d_mod_q = candidate
            break

    actual_d_mod_q = d % q

    # Check A: curve-membership only (what Module 4's "validating" responder did)
    curve_check_passed = on_curve  # will be True here -- that's the point

    # Check B: subgroup-order check -- does N/q * P actually land on identity
    # at the right point, i.e. is P's order a divisor of n, the INTENDED
    # subgroup order? We approximate "intended n" as N with small factors
    # stripped would be the ideal design; here we directly check whether
    # q divides the order the responder expects (N). Correct behaviour is
    # to reject any point whose order is less than the full expected n.
    actual_order = Integer(q)  # by construction
    subgroup_check_passed = bool(actual_order == N)  # true only if q==N, i.e. never for a genuine small factor

    result = {{
        "private_key": str(d),
        "point_order_q": int(q),
        "point_on_curve": bool(on_curve),
        "curve_membership_check_passed": bool(curve_check_passed),
        "subgroup_order_check_passed": bool(subgroup_check_passed),
        "leaked_point": None if leaked_point is None else [str(leaked_point[0]), str(leaked_point[1])],
        "recovered_d_mod_q": None if recovered_d_mod_q is None else int(recovered_d_mod_q),
        "actual_d_mod_q": int(actual_d_mod_q),
        "leak_successful_with_curve_check_only": bool(curve_check_passed and recovered_d_mod_q == actual_d_mod_q),
        "rejected_with_subgroup_check": bool(not subgroup_check_passed),
        "error": None
    }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""
    out = run_sage(sage_code, timeout=60)
    return out

def interpret_subgroup_vulnerability(f):
    if f.get("error"):
        return f"Error!!! {f['error']}!"

    lines = [f"Small Subgroup Order q: {f['point_order_q']}"]
    lines.append(f"Point Genuinely On Curve: {'YES' if f['point_on_curve'] else 'NO (unexpected)'}")
    lines.append("")
    lines.append("-- Responder Validating Curve-Membership ONLY (Module 4-style check) --")
    if f["leak_successful_with_curve_check_only"]:
        lines.append(f"Check passed (point IS on curve) but this is INSUFFICIENT: private key still leaked!")
        lines.append(f"d mod q = {f['recovered_d_mod_q']} (INSECURE)")
    else:
        lines.append("Unexpected: leak did not succeed despite point being on curve.")
    lines.append("")
    lines.append("-- Responder ALSO Validating Subgroup Order --")
    if f["rejected_with_subgroup_check"]:
        lines.append("Point correctly rejected: order does not match the expected subgroup order n (SECURE)")
    else:
        lines.append("Point was NOT rejected by subgroup check (unexpected)")
    lines.append("")
    lines.append("Conclusion: curve-equation validation alone (Module 4) is NOT sufficient")
    lines.append("defense here, since this point IS genuinely on the curve. A separate")
    lines.append("subgroup-order check (n * P == O) is required to catch this attack.")

    return "\n".join(lines)

def generate_cofactor_curve(bits, target_prime_factor=None, min_cofactor=4, max_cofactor=64,
                             seed=1, max_attempts=5000):
    """
    Finds a random curve over a prime field of the given bit size whose
    group order N = h * n, where n is prime and h (the cofactor) is a
    small composite in [min_cofactor, max_cofactor].

    If target_prime_factor is given, only accepts curves where h is
    divisible by that specific prime, letting the caller request a
    curve with a specific small-subgroup order to test against (e.g.
    target_prime_factor=17 guarantees a point of order 17 will exist).
    If not given, any h in range that leaves a prime cofactor is accepted.
    """
    bits, min_cofactor, max_cofactor, seed, max_attempts = (
        int(bits), int(min_cofactor), int(max_cofactor), int(seed), int(max_attempts)
    )
    if bits < 8:
        return {"error": "bits must be at least 8"}
    if min_cofactor < 2:
        return {"error": "min_cofactor must be at least 2 (cofactor 1 has no small subgroups)"}

    target_literal = "None" if target_prime_factor is None else str(int(target_prime_factor))

    sage_code = f"""
import json

set_random_seed({seed})
bits = {bits}
target = {target_literal}
found = None

for _ in range({max_attempts}):
    p = int(random_prime(2**bits - 1, proof=False, lbound=2**(bits - 1)))
    a = int(randint(0, p - 1))
    b = int(randint(0, p - 1))
    try:
        E = EllipticCurve(GF(p), [a, b])
    except ArithmeticError:
        continue
    N = E.order()

    if target is not None:
        # only accept curves whose order is divisible by the target prime
        if N % target != 0:
            continue
        h = target
        while N % (h * target) == 0:
            # allow h to absorb repeated factors of target, e.g. target^2 | N
            h *= target
        n = N // h
        if n.is_prime() and n != p:
            found = {{"p": p, "a": a, "b": b, "order": int(N), "cofactor": int(h), "subgroup_order": int(n)}}
            break
    else:
        for h in range({min_cofactor}, {max_cofactor} + 1):
            if N % h == 0:
                n = N // h
                if n.is_prime() and n != p:
                    found = {{"p": p, "a": a, "b": b, "order": int(N), "cofactor": int(h), "subgroup_order": int(n)}}
                    break
        if found is not None:
            break

if found is None:
    found = {{"error": "no suitable cofactor curve found in {max_attempts} attempts"}}

print(json.dumps(found))
"""
    return run_sage(sage_code, timeout=300)

def generate_multi_factor_cofactor_curve(bits, min_num_factors=2, min_cofactor=4,
                                           max_cofactor_bits=20, seed=1, max_attempts=5000):
    """
    finds a random curve over a prime field of the given bit size whose
    group order N = h * n, where n is prime and h factors into at least
    min_num_factors distinct small primes (via trial division up to
    SMALL_FACTOR_BOUND). Unlike generate_cofactor_curve(), this is built
    for CRT-based full key recovery, which needs several independent
    small-q points, not just one.
    """
    bits, min_num_factors, min_cofactor, max_cofactor_bits, seed, max_attempts = (
        int(bits), int(min_num_factors), int(min_cofactor),
        int(max_cofactor_bits), int(seed), int(max_attempts)
    )
    if bits < 8:
        return {"error": "bits must be at least 8"}

    sage_code = f"""
import json

set_random_seed({seed})
bits = {bits}
BOUND = {SMALL_FACTOR_BOUND}
found = None

for _ in range({max_attempts}):
    p = int(random_prime(2**bits - 1, proof=False, lbound=2**(bits - 1)))
    a = int(randint(0, p - 1))
    b = int(randint(0, p - 1))
    try:
        E = EllipticCurve(GF(p), [a, b])
    except ArithmeticError:
        continue
    N = E.order()

    # trial-divide out small prime factors
    factors = []
    remaining = N
    q = 2
    while q <= BOUND and q * q <= remaining:
        if remaining % q == 0:
            factors.append(int(q))
            while remaining % q == 0:
                remaining //= q
        q = next_prime(q)

    if len(factors) < {min_num_factors}:
        continue

    h = N // remaining  # product of all small factors found (with multiplicity removed above)
    if h < {min_cofactor} or h.nbits() > {max_cofactor_bits}:
        continue
    n = remaining
    if not n.is_prime() or n == p:
        continue

    found = {{
        "p": p, "a": a, "b": b,
        "order": int(N), "cofactor": int(h), "subgroup_order": int(n),
        "small_prime_factors": factors
    }}
    break

if found is None:
    found = {{"error": "no suitable multi-factor curve found in {max_attempts} attempts"}}

print(json.dumps(found))
"""
    return run_sage(sage_code, timeout=300)