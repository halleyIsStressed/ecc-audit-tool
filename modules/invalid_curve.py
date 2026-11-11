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


def craft_invalid_point(p, a, q=3, seed=1, max_attempts=2000):
    """
    given a target curve's p and a, finds a sibling curve E': y^2 = x^3 + ax + b'
    (same p, same a, different b') and a point P' of order exactly q on E'.
    q must be a small prime; this is checked on the Sage side.

    returns {"b_prime": ..., "point": [x, y], "q": q, "error": ...}
    """
    try:
        p = _to_int(p, "p")
        a = _to_int(a, "a")
        q = _to_int(q, "q")
        seed = _to_int(seed, "seed")
        max_attempts = _to_int(max_attempts, "max_attempts")
    except ValidationError as e:
        return {"error": str(e)}

    sage_code = f"""
import json

p = {p}
a = {a}
q = {q}
set_random_seed({seed})

try:
    if not Integer(q).is_prime():
        raise ValueError(f"q = {{q}} must be prime")

    found = None
    for _ in range({max_attempts}):
        b_prime = int(randint(0, p - 1))
        if (4 * a**3 + 27 * b_prime**2) % p == 0:
            continue  # singular, skip
        try:
            E_prime = EllipticCurve(GF(p), [a, b_prime])
        except ArithmeticError:
            continue
        N_prime = E_prime.order()
        if N_prime % q != 0:
            continue
        # project a random point down to one of order exactly q
        P = E_prime.random_point()
        cleared = (N_prime // q) * P
        if cleared.order() == q:
            found = {{"b_prime": b_prime, "x": int(cleared[0]), "y": int(cleared[1])}}
            break

    if found is None:
        result = {{"error": f"could not find a sibling curve with a point of order {{q}} in {max_attempts} attempts"}}
    else:
        result = {{
            "p": str(p), "a": str(a),
            "b_prime": str(found["b_prime"]),
            "point": [str(found["x"]), str(found["y"])],
            "q": str(q),
            "error": None
        }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""
    return run_sage(sage_code, timeout=120)


def assess_invalid_curve_vulnerability(p, a, b, q=3, seed=1):
    """
    simulates an ECDH responder receiving a crafted invalid-curve point,
    once without public key validation and once with it, and reports
    whether the non-validating version leaks d mod q.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
        q = _to_int(q, "q")
        seed = _to_int(seed, "seed")
    except ValidationError as e:
        return {"error": str(e)}

    crafted = craft_invalid_point(p, a, q, seed=seed)
    if crafted.get("error"):
        return crafted

    px, py = crafted["point"]

    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}
q = {q}
px = {px}
py = {py}
set_random_seed({seed})

try:
    E = EllipticCurve(GF(p), [a, b])
    N = E.order()

    # victim's real keypair on the real curve E
    d = int(randint(1, N - 1))

    # the crafted point, claimed to be on E but is not
    on_curve = ((py * py - (px**3 + a * px + b)) % p == 0)

    # --- non-validating responder: blindly computes d * P' ---
    # NOTE: this requires lifting (px, py) onto SOME curve to do the
    # scalar multiplication in Sage; a non-validating real implementation
    # would do this arithmetic in GF(p) directly without ever checking
    # which curve the point belongs to. We replicate that here by doing
    # the multiplication via the generic Weierstrass addition formulas
    # over GF(p), independent of which curve "a,b" the point satisfies.
    F = GF(p)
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

    P_prime = (px, py)
    leaked_point = ec_mul(d, P_prime, a, p)  # non-validating: uses E's "a" blindly

    # attacker independently brute-forces d mod q by trying all q candidates,
    # using the SAME generic arithmetic (attacker doesn't know E either,
    # only sees the crafted point and the responder's returned point)
    recovered_d_mod_q = None
    for candidate in range(q):
        if ec_mul(candidate, P_prime, a, p) == leaked_point:
            recovered_d_mod_q = candidate
            break

    actual_d_mod_q = d % q

    # --- validating responder ---
    # checks: point satisfies curve equation, and has correct order on E
    validation_passed = on_curve
    rejection_reason = None if on_curve else "point does not satisfy E's curve equation (not on E)"

    result = {{
        "private_key": str(d),
        "point_on_target_curve": bool(on_curve),
        "leaked_point": None if leaked_point is None else [str(leaked_point[0]), str(leaked_point[1])],
        "recovered_d_mod_q": None if recovered_d_mod_q is None else int(recovered_d_mod_q),
        "actual_d_mod_q": int(actual_d_mod_q),
        "non_validating_leak_successful": bool(recovered_d_mod_q == actual_d_mod_q),
        "validating_responder_rejected": bool(not validation_passed),
        "rejection_reason": rejection_reason,
        "q": str(q),
        "error": None
    }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""
    out = run_sage(sage_code, timeout=60)
    if out.get("error"):
        return out
    out["crafted_curve_b_prime"] = crafted["b_prime"]
    return out


def interpret_invalid_curve(f):
    if f.get("error"):
        return f"Error!!! {f['error']}!"

    lines = [f"Small-Order q:     {f['q']}"]
    lines.append(f"Point On Target Curve: {'YES (unexpected)' if f['point_on_target_curve'] else 'NO (as expected, point is invalid)'}")
    lines.append("")
    lines.append("-- Non-Validating Responder --")
    if f["non_validating_leak_successful"]:
        lines.append(f"Private key leaked: d mod q = {f['recovered_d_mod_q']} (INSECURE)")
    else:
        lines.append("Leak attempt did not recover d mod q (unexpected result, check inputs)")
    lines.append("")
    lines.append("-- Validating Responder --")
    if f["validating_responder_rejected"]:
        lines.append(f"Point correctly rejected: {f['rejection_reason']} (SECURE)")
    else:
        lines.append("Point was NOT rejected (validation failed to catch an invalid point!)")

    return "\n".join(lines)