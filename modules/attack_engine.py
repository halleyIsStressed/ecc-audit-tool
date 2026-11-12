import time as _time

from utils.crt import crt_combine
from utils.validation import validate_curve_params, ValidationError
from modules.nonce_analyzer import generate_signatures, recover_key_from_reuse
from modules.invalid_curve import craft_invalid_point, assess_invalid_curve_vulnerability
from modules.small_subgroup import (
    generate_multi_factor_cofactor_curve, find_low_order_points, assess_subgroup_vulnerability
)


def demonstrate_ecdsa_key_recovery(p, a, b, seed=1):
    """
    FR-14: full private key recovery from a single ECDSA nonce reuse.
    Reuses Module 3's generator (forces a reuse between the first two
    signatures) and recovery function, timing the recovery step alone
    (not signature generation, which is attacker-independent setup).
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    gen = generate_signatures(p, a, b, reuse_nonce=True, messages=[11, 22], seed=seed)
    if gen.get("error"):
        return gen

    sig0, sig1 = gen["signatures"][0], gen["signatures"][1]
    n = gen["n"]

    start = _time.perf_counter()
    recovery = recover_key_from_reuse(sig0["r"], sig0["s"], sig1["s"], sig0["e"], sig1["e"], n)
    elapsed = _time.perf_counter() - start

    success = (not recovery.get("error")) and (recovery["recovered_key"] == gen["private_key"])

    return {
        "attack_type": "ecdsa_nonce_reuse",
        "success": bool(success),
        "recovered_key": recovery.get("recovered_key"),
        "actual_key": gen["private_key"],
        "signatures_required": 2,
        "time_seconds": elapsed,
        "error": recovery.get("error"),
    }

def _crt_recover_private_key(p, a, b, get_round_fn, small_factors, actual_key, n):
    """
    shared driver for both ECDH attack vectors: rounds through
    small_factors, calling get_round_fn(q) once per factor to obtain a
    (d mod q) congruence, accumulates via CRT once the product of
    moduli exceeds n, and verifies the combined result against the
    known private key. Reports percent of key entropy recovered even
    when full recovery isn't reached, consistent with how partial
    recovery is reported in the literature (Ayaji, 2025).
    """
    congruences = []
    rounds_used = 0
    product = 1
    total_start = _time.perf_counter()
    bits_total = int(n).bit_length()

    for q in small_factors:
        round_result = get_round_fn(q)
        rounds_used += 1
        if round_result.get("error"):
            continue
        if not round_result.get("leak_successful_with_curve_check_only") and \
           not round_result.get("non_validating_leak_successful"):
            continue

        d_mod_q = round_result.get("recovered_d_mod_q")
        if d_mod_q is None:
            continue

        congruences.append((d_mod_q, q))
        product *= q
        if product >= n:
            break

    elapsed = _time.perf_counter() - total_start
    bits_recovered = product.bit_length() if product > 1 else 0
    percent_recovered = round(min(100.0, 100 * bits_recovered / bits_total), 2)

    if not congruences:
        return {
            "success": False, "rounds_used": rounds_used, "time_seconds": elapsed,
            "recovered_key": None, "actual_key": actual_key,
            "bits_recovered": 0, "bits_total": bits_total, "percent_recovered": 0.0,
            "error": "no successful rounds; could not recover any congruences"
        }

    if product < n:
        return {
            "success": False, "rounds_used": rounds_used, "time_seconds": elapsed,
            "recovered_key": None, "actual_key": actual_key,
            "congruences_collected": len(congruences), "product_of_moduli": product, "n": n,
            "bits_recovered": bits_recovered, "bits_total": bits_total, "percent_recovered": percent_recovered,
            "error": f"insufficient congruences: product {product} < n {n}; need more/larger small factors"
        }

    try:
        combined_r, combined_m = crt_combine(congruences)
    except ValueError as e:
        return {
            "success": False, "rounds_used": rounds_used, "time_seconds": elapsed,
            "recovered_key": None, "actual_key": actual_key,
            "bits_recovered": bits_recovered, "bits_total": bits_total, "percent_recovered": percent_recovered,
            "error": str(e)
        }

    success = (combined_r == int(actual_key))

    return {
        "success": bool(success),
        "rounds_used": rounds_used,
        "congruences_collected": len(congruences),
        "product_of_moduli": product,
        "time_seconds": elapsed,
        "recovered_key": combined_r,
        "actual_key": actual_key,
        "bits_recovered": bits_recovered,
        "bits_total": bits_total,
        "percent_recovered": percent_recovered,
        "error": None,
    }

def demonstrate_ecdh_key_recovery_invalid_curve(p, a, b, seed=1):
    """
    FR-15 (invalid curve variant): full private key recovery by crafting
    invalid points of several small prime orders on sibling curves
    (Module 4), one round per order, combined via CRT.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    # generate ONE victim keypair up front, reused across all rounds,
    # exactly as a single real ECDH key would be reused across requests
    victim = assess_invalid_curve_vulnerability(p, a, b, q=3, seed=seed)
    if victim.get("error"):
        return victim
    actual_key = victim["private_key"]

    # candidate small primes to try as q, in increasing order
    candidate_qs = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]

    # recompute n (the subgroup order) independently for the stopping condition
    n_check = craft_invalid_point(p, a, q=3, seed=seed)
    if n_check.get("error"):
        return n_check

    def get_round(q):
        return assess_invalid_curve_vulnerability(p, a, b, q=q, seed=seed)

    # n is needed for the CRT stopping condition; derive it via the curve's order
    from modules.curve_analyzer import analyze_curve
    curve_info = analyze_curve(p, a, b)
    if curve_info.get("error"):
        return curve_info
    n = int(curve_info["group_order"])

    result = _crt_recover_private_key(p, a, b, get_round, candidate_qs, actual_key, n)
    result["attack_type"] = "ecdh_invalid_curve"
    return result

def demonstrate_ecdh_key_recovery_subgroup(p, a, b, seed=1):
    """
    FR-15 (small subgroup variant): full private key recovery using the
    target curve's own small-order points (Module 5), combined via CRT.
    Requires a curve with enough small prime factors in its cofactor;
    use generate_multi_factor_cofactor_curve() to construct one.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    low_order = find_low_order_points(p, a, b, seed=seed)
    if low_order.get("error"):
        return low_order
    if not low_order["low_order_points"]:
        return {"error": "no small-order points found on this curve; "
                          "use generate_multi_factor_cofactor_curve() to build a suitable curve"}

    n = int(low_order["group_order"])  # NOTE: see caveat below
    available_qs = [pt["q"] for pt in low_order["low_order_points"]]

    def get_round(q):
        return assess_subgroup_vulnerability(p, a, b, q=q, seed=seed)

    # need the actual private key for verification -- get it from one round
    first_round = assess_subgroup_vulnerability(p, a, b, q=available_qs[0], seed=seed)
    if first_round.get("error"):
        return first_round
    actual_key = first_round["private_key"]

    result = _crt_recover_private_key(p, a, b, get_round, available_qs, actual_key, n)
    result["attack_type"] = "ecdh_small_subgroup"
    return result

def run_subgroup_scaling(p, a, b, seed=1):
    """
    runs the small-subgroup CRT recovery incrementally, round by round,
    recording cumulative time, bits recovered, and percent of key
    recovered after each additional small-order point used. This is the
    scaling dataset for Section 6.2.4 -- a single run of
    demonstrate_ecdh_key_recovery_subgroup() only reports the final
    outcome, not how it got there.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    low_order = find_low_order_points(p, a, b, seed=seed)
    if low_order.get("error"):
        return low_order
    if not low_order["low_order_points"]:
        return {"error": "no small-order points found on this curve"}

    n = int(low_order["group_order"])
    bits_total = n.bit_length()

    first_round = assess_subgroup_vulnerability(p, a, b, q=low_order["low_order_points"][0]["q"], seed=seed)
    if first_round.get("error"):
        return first_round
    actual_key = int(first_round["private_key"])

    rows = []
    congruences = []
    product = 1
    cumulative_time = 0.0

    for pt in low_order["low_order_points"]:
        q = pt["q"]
        start = _time.perf_counter()
        round_result = assess_subgroup_vulnerability(p, a, b, q=q, seed=seed)
        elapsed = _time.perf_counter() - start
        cumulative_time += elapsed

        row = {"q": q, "round_time_seconds": elapsed, "cumulative_time_seconds": cumulative_time}

        if round_result.get("error") or round_result.get("recovered_d_mod_q") is None:
            row["congruence_added"] = False
        else:
            congruences.append((round_result["recovered_d_mod_q"], q))
            product *= q
            row["congruence_added"] = True

        bits_recovered = product.bit_length() if product > 1 else 0
        row["bits_recovered"] = bits_recovered
        row["percent_recovered"] = round(min(100.0, 100 * bits_recovered / bits_total), 2)

        if product >= n:
            try:
                combined_r, _ = crt_combine(congruences)
                row["full_key_recovered"] = (combined_r == actual_key)
            except ValueError:
                row["full_key_recovered"] = False
        else:
            row["full_key_recovered"] = False

        rows.append(row)

    return {
        "actual_key": actual_key,
        "n_bits": bits_total,
        "rows": rows,
        "error": None,
    }

def run_invalid_curve_scaling(p, a, b, candidate_qs=None, seed=1):
    """
    runs the invalid-curve CRT recovery incrementally, round by round,
    recording cumulative time, bits recovered, and percent of key
    recovered after each additional crafted point used. Unlike
    run_subgroup_scaling(), the attacker here is not limited to
    factors present in the target curve's own cofactor -- they can
    request ANY small prime q via craft_invalid_point() on a sibling
    curve. candidate_qs is therefore attacker-chosen, not discovered.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    if candidate_qs is None:
        candidate_qs = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]

    from modules.curve_analyzer import analyze_curve
    curve_info = analyze_curve(p, a, b)
    if curve_info.get("error"):
        return curve_info
    n = int(curve_info["group_order"])
    bits_total = n.bit_length()

    first_round = assess_invalid_curve_vulnerability(p, a, b, q=candidate_qs[0], seed=seed)
    if first_round.get("error"):
        return first_round
    actual_key = int(first_round["private_key"])

    rows = []
    congruences = []
    product = 1
    cumulative_time = 0.0

    for q in candidate_qs:
        start = _time.perf_counter()
        round_result = assess_invalid_curve_vulnerability(p, a, b, q=q, seed=seed)
        elapsed = _time.perf_counter() - start
        cumulative_time += elapsed

        row = {"q": q, "round_time_seconds": elapsed, "cumulative_time_seconds": cumulative_time}

        if round_result.get("error") or round_result.get("recovered_d_mod_q") is None:
            row["congruence_added"] = False
        else:
            congruences.append((round_result["recovered_d_mod_q"], q))
            product *= q
            row["congruence_added"] = True

        bits_recovered = product.bit_length() if product > 1 else 0
        row["bits_recovered"] = bits_recovered
        row["percent_recovered"] = round(min(100.0, 100 * bits_recovered / bits_total), 2)
        row["full_key_recovered"] = False

        if product >= n:
            try:
                combined_r, _ = crt_combine(congruences)
                row["full_key_recovered"] = (combined_r == actual_key)
            except ValueError:
                row["full_key_recovered"] = False
            rows.append(row)
            break

        rows.append(row)

    return {
        "actual_key": actual_key,
        "n_bits": bits_total,
        "rows": rows,
        "error": None,
    }