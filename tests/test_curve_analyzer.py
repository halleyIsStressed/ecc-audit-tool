import sys
import subprocess
sys.path.append("..")

from modules.curve_analyzer import analyze_curve, interpret_findings

print("=== Test 1: Weak Curve (p=17) ===")
findings = analyze_curve(17, 0, 7)
print(interpret_findings(findings))

print()

print("=== Test 2: NIST P-256 ===")
# yes we write it out in hexa because it's easier to tell how many bits this is
# two hexa characters is 1 byte, so 64 length (as below) characters is 256 bits!
p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
findings = analyze_curve(p, a, b)
print(interpret_findings(findings))



print("\n=== ECDLP Solver Test ===")

sage_code = """
import time

# Small curve for testing
p = 17
a = 0
b = 7
F = GF(p)
E = EllipticCurve(F, [a, b])

# Pick a base point and compute a "public key"
G = E.gen(0)
k = 11  # private key
Q = k * G  # public key

print(f"Curve: y^2 = x^3 + {a}x + {b} over GF({p})")
print(f"Base point G: {G}")
print(f"Private key k: {k}")
print(f"Public key Q: {Q}")

# Now try to recover k from G and Q
start = time.time()
recovered_k = discrete_log(Q, G, operation='+')
elapsed = time.time() - start

print(f"Recovered k: {recovered_k}")
print(f"Time taken: {elapsed:.6f} seconds")
print(f"Success: {recovered_k == k}")
"""

result = subprocess.run(
    ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
    capture_output=True, text=True
)
print(result.stdout)
if result.stderr:
    print("Errors:", result.stderr)



print("=== ECDLP Scaling Test ===")

sage_code = """
import time as _time
import json

test_curves = [
    (17, 0, 7),
    (1009, 37, 0),
    (65537, 0, 1),
    (1048583, 3, 7),
    (16777259, 0, 7),
]

results = []
for (p, a, b) in test_curves:
    try:
        E = EllipticCurve(GF(p), [a, b])
        G = E.gen(0)
        n = G.order()
        k = int(n) // 3
        Q = k * G

        start = _time.perf_counter()
        recovered_k = discrete_log(Q, G, ord=n, operation='+')
        elapsed = float(_time.perf_counter() - start)

        results.append({
            "p": int(p),
            "bits": int(p).bit_length(),
            "generator_order": int(n),
            "time_seconds": elapsed,
            "success": bool(int(recovered_k) == k)
        })
    except Exception as e:
        results.append({
            "p": int(p),
            "bits": int(p).bit_length(),
            "error": str(e)
        })

print(json.dumps(results))
"""

result = subprocess.run(
    ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
    capture_output=True, text=True,
    timeout=120
)

if result.returncode != 0:
    print("Errors:", result.stderr)
else:
    import json
    rows = json.loads(result.stdout.strip())
    print(f"{'bits':>5} {'gen order':>12} {'time (s)':>12} {'success':>8}")
    for r in rows:
        if "error" in r:
            print(f"{r['bits']:>5}  ERROR: {r['error']}")
        else:
            print(f"{r['bits']:>5} {r['generator_order']:>12} {r['time_seconds']:>12.6f} {str(r['success']):>8}")