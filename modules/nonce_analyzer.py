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

def generate_signatures(p, a, b, private_key=None, messages=None, reuse_nonce=False, seed=1):
    try:
        p, a, b = validate_curve_params(p, a, b)
    except ValidationError as e:
        return {"error": str(e)}

    if messages is None:
        messages = [11, 22, 33]
    messages = [_to_int(m, f"messages[{i}]") for i, m in enumerate(messages)]
    if len(messages) < 2:
        return {"error": "need at least 2 messages to produce comparable signatures"}

    seed = _to_int(seed, "seed")
    reuse_nonce = bool(reuse_nonce)
    priv_literal = "None" if private_key is None else str(_to_int(private_key, "private_key"))

    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}
messages = {messages}
reuse_nonce = {reuse_nonce}
set_random_seed({seed})

try:
    E = EllipticCurve(GF(p), [a, b])
    AG = E.abelian_group()
    gens = AG.gens()
    if len(gens) != 1:
        raise ValueError("curve group is not cyclic; cannot pick a single base point")
    G = gens[0].element()
    n = int(G.order())
    if not Integer(n).is_prime():
        raise ValueError(f"group order {{n}} is not prime; ECDSA requires a prime-order subgroup")

    d = {priv_literal}
    if d is None:
        d = int(randint(1, n - 1))
    Q = d * G

    fixed_k = int(randint(1, n - 1))
    signatures = []
    for idx, e in enumerate(messages):
        if reuse_nonce and idx < 2:
            k = fixed_k
        else:
            k = int(randint(1, n - 1))
        R = k * G
        r = int(R[0]) % n
        s = (inverse_mod(k, n) * (e + r * d)) % n
        signatures.append({{"r": str(r), "s": str(s), "e": str(e)}})

    result = {{
        "p": str(p), "a": str(a), "b": str(b),
        "n": str(n),
        "private_key": str(d),
        "public_key": [str(Q[0]), str(Q[1])],
        "signatures": signatures,
        "error": None
    }}
except Exception as e:
    result = {{"error": str(e)}}

print(json.dumps(result))
"""
    return run_sage(sage_code, timeout=60)

def recover_key_from_reuse(r, s1, s2, e1, e2, n):
    """
    Recovers the private key from two ECDSA signatures that share a nonce.
    Pure modular arithmetic (Section 2.2.1) — no Sage needed.
    """
    try:
        r, s1, s2, e1, e2, n = (
            _to_int(r, "r"), _to_int(s1, "s1"), _to_int(s2, "s2"),
            _to_int(e1, "e1"), _to_int(e2, "e2"), _to_int(n, "n"),
        )
    except ValidationError as ex:
        return {"error": str(ex)}

    if n <= 1:
        return {"error": "n must be greater than 1"}

    s_diff = (s1 - s2) % n
    if s_diff == 0:
        return {"error": "s1 and s2 are equal; cannot invert (s1 - s2) mod n"}

    try:
        s_diff_inv = pow(s_diff, -1, n)
    except ValueError:
        return {"error": f"(s1 - s2) = {s_diff} is not invertible mod n (gcd with n is not 1)"}

    k = ((e1 - e2) * s_diff_inv) % n

    try:
        r_inv = pow(r, -1, n)
    except ValueError:
        return {"error": f"r = {r} is not invertible mod n (gcd with n is not 1)"}

    d = ((s1 * k - e1) * r_inv) % n

    return {"recovered_nonce": d_to_str(k), "recovered_key": d_to_str(d), "error": None}

def d_to_str(x):
    return str(x)

def detect_nonce_reuse(signatures, n, e_list=None):
    """
    Scans a list of signatures for a shared r value (FR-08). On a match,
    attempts private key recovery to confirm it's a real nonce reuse
    rather than a coincidental r collision.

    signatures: list of dicts with "r" and "s" (as the module's own
                generate_signatures() returns), or a (r, s) tuple/list per entry.
    e_list: message hashes, same order as signatures. Required for recovery.
    """
    try:
        n = _to_int(n, "n")
    except ValidationError as ex:
        return {"error": str(ex)}

    if len(signatures) < 2:
        return {"error": "need at least 2 signatures to check for reuse"}

    parsed = []
    for i, sig in enumerate(signatures):
        if isinstance(sig, dict):
            r, s = sig.get("r"), sig.get("s")
        else:
            r, s = sig[0], sig[1]
        try:
            parsed.append((_to_int(r, f"signatures[{i}].r"), _to_int(s, f"signatures[{i}].s")))
        except ValidationError as ex:
            return {"error": str(ex)}

    e_parsed = None
    if e_list is not None:
        if len(e_list) != len(signatures):
            return {"error": "e_list must be the same length as signatures"}
        try:
            e_parsed = [_to_int(e, f"e_list[{i}]") for i, e in enumerate(e_list)]
        except ValidationError as ex:
            return {"error": str(ex)}

    r_to_indices = {}
    for i, (r, _) in enumerate(parsed):
        r_to_indices.setdefault(r, []).append(i)

    matches = []
    for r, idxs in r_to_indices.items():
        if len(idxs) > 1:
            for a_idx in range(len(idxs)):
                for b_idx in range(a_idx + 1, len(idxs)):
                    i, j = idxs[a_idx], idxs[b_idx]
                    entry = {"r": str(r), "signature_indices": [i, j]}
                    if e_parsed is not None:
                        recovery = recover_key_from_reuse(
                            r, parsed[i][1], parsed[j][1], e_parsed[i], e_parsed[j], n
                        )
                        entry["recovery"] = recovery
                    matches.append(entry)

    return {
        "signatures_checked": len(parsed),
        "reuse_detected": bool(matches),
        "matches": matches,
        "error": None
    }

def evaluate_nonce_entropy(nonces, n, min_fraction_of_n_bits=0.5):
    """
    Minimal nonce quality check (FR-09, reduced scope! see Section 3.3.2~ /
    FR-09 note). Checks for repeats (overlaps with detect_nonce_reuse's job
    when nonces are known directly) and flags nonces far smaller than n,
    which would indicate a biased or short nonce generator. This is NOT a
    statistical randomness test (e.g. NIST SP 800-22); it is a cheap range
    check only.
    """
    try:
        n = _to_int(n, "n")
        nonces = [_to_int(k, f"nonces[{i}]") for i, k in enumerate(nonces)]
    except ValidationError as ex:
        return {"error": str(ex)}

    if len(nonces) < 2:
        return {"error": "need at least 2 nonces to evaluate"}

    n_bits = n.bit_length()
    min_bits = int(n_bits * min_fraction_of_n_bits)

    seen = {}
    repeats = 0
    undersized = []
    for i, k in enumerate(nonces):
        seen.setdefault(k, []).append(i)
        if k.bit_length() < min_bits:
            undersized.append({"index": i, "bits": k.bit_length()})

    repeated_values = {str(k): idxs for k, idxs in seen.items() if len(idxs) > 1}

    return {
        "nonces_checked": len(nonces),
        "n_bits": n_bits,
        "min_expected_bits": min_bits,
        "repeated_values": repeated_values,
        "undersized_nonces": undersized,
        "entropy_concern": bool(repeated_values or undersized),
        "note": "range/repeat check only, not a statistical randomness test",
        "error": None
    }

def interpret_nonce_reuse(f):
    if f.get("error"):
        return f"Error!!! {f['error']}!"

    lines = [f"Signatures Checked:{f['signatures_checked']}"]
    if not f["reuse_detected"]:
        lines.append("No reused nonces detected, nicely done!")
        return "\n".join(lines)

    lines.append(f"Reused Nonces:     {len(f['matches'])} pair(s) found (INSECURE)")
    for m in f["matches"]:
        i, j = m["signature_indices"]
        lines.append(f"  r={m['r']} shared by signatures {i} and {j}")
        rec = m.get("recovery")
        if rec:
            if rec.get("error"):
                lines.append(f"    recovery failed: {rec['error']}")
            else:
                lines.append(f"    recovered private key: {rec['recovered_key']}")
    lines.append("Nonce reuse enables algebraic private key recovery!")
    return "\n".join(lines)