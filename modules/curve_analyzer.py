import subprocess
import statistics
import json

def analyze_curve(p, a, b):
    """
    analyzes elliptic curve parameters over GF(p).
    returns a dictionary of findings.
    """
    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}

try:
    F = GF(p)
    E = EllipticCurve(F, [a, b])
    order = E.order()
    field_bits = int(p).bit_length()
    order_bits = int(order).bit_length()

    # Security thresholds
    MINIMUM_BITS = 128

    findings = {{
        "p": str(p),
        "a": str(a),
        "b": str(b),
        "field_bits": int(field_bits),
        "group_order": str(order),
        "group_order_bits": int(order_bits),
        "field_secure": bool(field_bits >= MINIMUM_BITS),
        "order_secure": bool(order_bits >= MINIMUM_BITS),
        "security_level": int(min(field_bits, order_bits) // 2),
        "error": None
    }}
except Exception as e:
    findings = {{
        "p": str(p),
        "a": str(a),
        "b": str(b),
        "field_bits": None,
        "group_order": None,
        "group_order_bits": None,
        "field_secure": False,
        "order_secure": False,
        "security_level": None,
        "error": str(e)
    }}

print(json.dumps(findings))
"""

    result = subprocess.run(
        ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
        capture_output=True, text=True
    )

    if result.returncode != 0:
        return {"error": result.stderr.strip()}

    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        return {"error": f"Failed to parse output: {result.stdout.strip()}"}

def _run_sage(sage_code, timeout=None):
    # runs a Sage code string in WSL and returns the parsed JSON dict
    # (this is the piece that moves into utils/sage_bridge.py later)
    try:
        result = subprocess.run(
            ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
            capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"error": f"Timed out after {timeout}s"}

    if result.returncode != 0:
        return {"error": result.stderr.strip()}
    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        return {"error": f"Failed to parse output: {result.stdout.strip()}"}

def solve_ecdlp(p, a, b, trials=5, seed=1, timeout=300):
    """
    Measures ECDLP solving time on the curve y^2 = x^3 + ax + b over GF(p).
    Each trial picks a random private key k, computes Q = kG, and times
    discrete_log(Q, G). Returns a JSON-serialisable dict.
    """
    # coercing to int means only integers ever reach the f-string below (Section 4.5)
    p, a, b, trials, seed = int(p), int(a), int(b), int(trials), int(seed)

    sage_code = f"""
import json
import time as _time

p = {p}
a = {a}
b = {b}
trials = {trials}
set_random_seed({seed})

try:
    E = EllipticCurve(GF(p), [a, b])

    # base point = the largest-order point among a few random points
    G, n = None, 0
    for _ in range(10):
        P = E.random_point()
        order_P = int(P.order())
        if order_P > n:
            G, n = P, order_P
    if n < 2:
        raise ValueError("could not find a point of order > 1")

    times = []
    keys = []
    correct = 0
    for _ in range(trials):
        k = int(randint(1, n - 1))
        keys.append(k)
        Q = k * G
        start = _time.perf_counter()
        recovered = discrete_log(Q, G, ord=Integer(n), operation='+')
        times.append(float(_time.perf_counter() - start))
        if int(recovered) == k:
            correct += 1

    result = {{
        "p": str(p),
        "a": str(a),
        "b": str(b),
        "p_bits": int(p).bit_length(),
        "base_point_order": str(n),
        "base_point_order_bits": int(n).bit_length(),
        "trials": int(trials),
        "keys": keys,
        "correct": int(correct),
        "times_seconds": times,
        "error": None
    }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""

    out = _run_sage(sage_code, timeout)
    if out.get("error"):
        return out

    times = out["times_seconds"]
    out["median_seconds"] = statistics.median(times)
    out["min_seconds"] = min(times)
    out["max_seconds"] = max(times)
    out["success"] = (out["correct"] == out["trials"])
    return out

def generate_prime_order_curve(bits, seed=1, max_attempts=5000, timeout=120):
    """
    Finds a random curve over a prime field of the given bit size whose
    group order is prime (and not equal to p, so it isn't anomalous).
    """
    bits, seed, max_attempts = int(bits), int(seed), int(max_attempts)
    if bits < 8:
        return {"error": "bits must be at least 8"}

    sage_code = f"""
import json

set_random_seed({seed})
bits = {bits}
found = None

for _ in range({max_attempts}):
    p = int(random_prime(2**bits - 1, proof=False, lbound=2**(bits - 1)))
    a = int(randint(0, p - 1))
    b = int(randint(0, p - 1))
    try:
        E = EllipticCurve(GF(p), [a, b])
    except ArithmeticError:
        continue  # singular curve
    n = E.order()
    if n.is_prime() and n != p:
        found = {{"p": p, "a": a, "b": b, "order": int(n)}}
        break

if found is None:
    found = {{"error": "no prime-order curve found in {max_attempts} attempts"}}

print(json.dumps(found))
"""
    return _run_sage(sage_code, timeout)

def run_ecdlp_scaling(bit_sizes=(16, 20, 24, 28, 32, 36), trials=5, seed=1, timeout=300):
    """Runs solve_ecdlp on one random prime-order curve per bit size."""
    rows = []
    for bits in bit_sizes:
        curve = generate_prime_order_curve(bits, seed=seed)
        if curve.get("error"):
            rows.append({"bits": bits, "error": curve["error"]})
            continue
        res = solve_ecdlp(curve["p"], curve["a"], curve["b"],
                          trials=trials, seed=seed, timeout=timeout)
        res["bits"] = bits
        rows.append(res)
    return rows

def interpret_findings(findings):
    # takes findings dict and returns a human-readable summary
    if findings.get("error"):
        return f"Error!!! {findings['error']}!"

    lines = []
    lines.append(f"Field Size:        {findings['field_bits']} bits ({'SECURE' if findings['field_secure'] else 'INSECURE'})")
    lines.append(f"Group Order:       {findings['group_order_bits']} bits ({'SECURE' if findings['order_secure'] else 'INSECURE'})")
    lines.append(f"Security Level:    ~{findings['security_level']} bits")

    if not findings['field_secure']:
        lines.append("Field size is below 128 bits: Vulnerable to brute force attacks!")
    if not findings['order_secure']:
        lines.append("Group order is below 128 bits: ECDLP is feasibly solvable!")
    if findings['field_secure'] and findings['order_secure']:
        lines.append("No parameter-based weaknesses detected, nicely done!")

    return "\n".join(lines)