from utils.sage_bridge import run_sage
from utils.validation import validate_curve_params, ValidationError

# embedding degree is searched for k = 1..BOUND, beyond that it is reported as "greater than BOUND"
EMBEDDING_DEGREE_BOUND = 100
# k at or below this is flagged as exposed to MOV / Frey-Ruck
EMBEDDING_DEGREE_WEAK = 6
# composite group orders above this many bits are not factored
FACTOR_LIMIT_BITS = 80


def analyze_special_structure(p, a, b):
    """
    Detects anomalous curves (order == p) and supersingular curves, and computes
    the embedding degree of the largest prime-order subgroup.
    """
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}
K_MAX = {EMBEDDING_DEGREE_BOUND}
FACTOR_LIMIT = {FACTOR_LIMIT_BITS}

try:
    E = EllipticCurve(GF(p), [a, b])
    N = E.order()
    trace = p + 1 - N
    anomalous = bool(N == p)
    supersingular = bool(E.is_supersingular())

    # n = the prime subgroup order a pairing attack would target.
    # Factoring is skipped for large composite orders so the module can't hang.
    n = None
    if N.is_prime():
        n = N
    elif N.nbits() <= FACTOR_LIMIT:
        n = max(q for q, _ in factor(N))

    embedding_degree = None
    embedding_note = None
    if n is None:
        embedding_note = "group order is composite and too large to factor"
    elif n == p:
        embedding_note = "undefined, subgroup order equals p (anomalous)"
    else:
        x = 1
        for k in range(1, K_MAX + 1):
            x = (x * p) % n
            if x == 1:
                embedding_degree = k
                break
        if embedding_degree is None:
            embedding_note = "greater than " + str(K_MAX)

    result = {{
        "p": str(p),
        "a": str(a),
        "b": str(b),
        "group_order": str(N),
        "trace": int(trace),
        "anomalous": anomalous,
        "supersingular": supersingular,
        "subgroup_order": None if n is None else str(n),
        "cofactor": None if n is None else str(N // n),
        "embedding_degree": None if embedding_degree is None else int(embedding_degree),
        "embedding_note": embedding_note,
        "error": None
    }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""

    out = run_sage(sage_code, timeout=300)
    if out.get("error"):
        return out

    k = out["embedding_degree"]
    out["pairing_weak"] = (k is not None and k <= EMBEDDING_DEGREE_WEAK)
    return out

def interpret_special_structure(f):
    # takes findings dict and returns a human-readable summary
    if f.get("error"):
        return f"Error!!! {f['error']}!"

    def row(label, value):
        return f"{label:<19}{value}"

    lines = []
    lines.append(row("Group Order:", f["group_order"]))
    lines.append(row("Trace:", f["trace"]))
    lines.append(row("Anomalous:", "YES (INSECURE)" if f["anomalous"] else "NO (SECURE)"))
    lines.append(row("Supersingular:", "YES (INSECURE)" if f["supersingular"] else "NO (SECURE)"))

    if f["subgroup_order"] is not None:
        lines.append(row("Subgroup Order:", f"{f['subgroup_order']} (cofactor {f['cofactor']})"))

    if f["embedding_degree"] is not None:
        status = "INSECURE" if f["pairing_weak"] else "SECURE"
        lines.append(row("Embedding Degree:", f"{f['embedding_degree']} ({status})"))
    elif f["embedding_note"] and f["embedding_note"].startswith("greater than"):
        lines.append(row("Embedding Degree:", f"{f['embedding_note']} (SECURE)"))
    else:
        lines.append(row("Embedding Degree:", f["embedding_note"]))

    if f["anomalous"]:
        lines.append("Anomalous curve (order equals p): The Smart-Satoh-Araki attack solves the ECDLP in polynomial time!")
    if f["supersingular"]:
        lines.append("Supersingular curve: Pairing reductions (MOV / Frey-Ruck) apply!")
    elif f["pairing_weak"]:
        lines.append("Small embedding degree: Pairing reductions may apply!")
    if not (f["anomalous"] or f["supersingular"] or f["pairing_weak"]):
        lines.append("No special-structure weaknesses detected, nicely done!")

    return "\n".join(lines)

def generate_supersingular_curve(bits, seed=1, max_attempts=1000):
    # y^2 = x^3 + 1 over GF(p) is supersingular whenever p = 2 (mod 3)
    bits, seed, max_attempts = int(bits), int(seed), int(max_attempts)
    if bits < 8:
        return {"error": "bits must be at least 8"}
    sage_code = f"""
import json
set_random_seed({seed})
found = {{"error": "no suitable prime found"}}
for _ in range({max_attempts}):
    p = int(random_prime(2**{bits} - 1, proof=False, lbound=2**({bits} - 1)))
    if p % 3 == 2:
        found = {{"p": p, "a": int(0), "b": int(1)}}
        break
print(json.dumps(found))
"""
    return run_sage(sage_code, timeout=120)

def generate_anomalous_curve(bits, seed=1, max_attempts=20000):
    # random search for a curve whose group order equals p
    bits, seed, max_attempts = int(bits), int(seed), int(max_attempts)
    if bits < 8:
        return {"error": "bits must be at least 8"}
    sage_code = f"""
import json
set_random_seed({seed})
found = {{"error": "no anomalous curve found in {max_attempts} attempts"}}
for _ in range({max_attempts}):
    p = int(random_prime(2**{bits} - 1, proof=False, lbound=2**({bits} - 1)))
    a = int(randint(0, p - 1))
    b = int(randint(1, p - 1))
    try:
        E = EllipticCurve(GF(p), [a, b])
    except ArithmeticError:
        continue
    if E.order() == p:
        found = {{"p": p, "a": a, "b": b}}
        break
print(json.dumps(found))
"""
    return run_sage(sage_code, timeout=300)