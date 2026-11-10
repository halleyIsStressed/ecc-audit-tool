import sys
sys.path.append("..")

from modules.curve_analyzer import generate_prime_order_curve
from modules.nonce_analyzer import (
    generate_signatures, detect_nonce_reuse, interpret_nonce_reuse,
    recover_key_from_reuse, evaluate_nonce_entropy,
)
print("=== Nonce Analyzer ===\n")

print("=== Direct recovery check (hand-computed) ===")
r, n = 5, 13
d, k = 7, 4
e1, e2 = 9, 2
s1 = (pow(k, -1, n) * (e1 + r * d)) % n
s2 = (pow(k, -1, n) * (e2 + r * d)) % n
res = recover_key_from_reuse(r, s1, s2, e1, e2, n)
print(res)
print("Test successful :D " if res.get("recovered_key") == str(d) and res.get("recovered_nonce") == str(k) else "FAIL!!! Something happened, go look at it!\n",
      "Recovered key/nonce match!\n")

curve = generate_prime_order_curve(24)
if curve.get("error"):
    print("FAIL!!! could not generate a test curve, aborting!")
else:
    p, a, b = curve["p"], curve["a"], curve["b"]

    print("\n=== No reuse (should not trigger) ===")
    print("Test Curve WITHOUT nonce reuse:", curve)
    clean = generate_signatures(p, a, b, reuse_nonce=False, messages=[11, 22, 33])
    print(clean)
    if not clean.get("error"):
        f = detect_nonce_reuse(clean["signatures"], clean["n"], e_list=[11, 22, 33])
        print(interpret_nonce_reuse(f))
        print("" if not f["reuse_detected"] else "FAIL!!! Something happened, go look at it!\n", "\n")

    print("=== Reuse present (should trigger and recover the key) ===")
    reused = generate_signatures(p, a, b, reuse_nonce=True, messages=[11, 22, 33])
    print(reused)
    if not reused.get("error"):
        f = detect_nonce_reuse(reused["signatures"], reused["n"], e_list=[11, 22, 33])
        print(interpret_nonce_reuse(f))
        matched = (f["reuse_detected"]
                   and f["matches"][0]["recovery"].get("recovered_key") == reused["private_key"])
        print("Test successful :D " if matched else "FAIL!!! Something happened, go look at it!\n", "Reuse detected and key recovered correctly!\n")

print("\n=== Nonce entropy: undersized nonce ===")
f = evaluate_nonce_entropy([200, 3, 50000], n=2**256)
print(f)
print("Test successful :D " if f["entropy_concern"] else "FAIL!!! Something happened, go look at it!\n", "Undersized nonces flagged!\n")

print("\n=== Nonce entropy: Healthy nonces ===")
healthy = [int.from_bytes(bytes([i % 256] * 32), "big") + i for i in range(1, 5)]
f = evaluate_nonce_entropy(healthy, n=2**256)
print(f)
print("Test successful :D " if not f["entropy_concern"] else "FAIL!!! Something happened, go look at it!\n", "Healthy nonces not flagged!\n")