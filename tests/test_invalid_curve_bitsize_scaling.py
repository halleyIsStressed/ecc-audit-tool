import sys
sys.path.append("..")

from modules.curve_analyzer import generate_prime_order_curve
from modules.attack_engine import run_invalid_curve_scaling

print("=== Invalid Curve Recovery: Scaling vs. Curve Bit-Size ===\n")

BIT_SIZES = [16, 20, 24, 28, 32, 36]
results = []

for bits in BIT_SIZES:
    print(f"--- {bits}-bit curve ---")
    curve = generate_prime_order_curve(bits, seed=1)
    if curve.get("error"):
        print(f"  skipped: {curve['error']}")
        continue

    result = run_invalid_curve_scaling(curve["p"], curve["a"], curve["b"], seed=1)
    if result.get("error"):
        print(f"  skipped: {result['error']}")
        continue

    final_row = result["rows"][-1]
    print(f"  rounds needed: {len(result['rows'])}, "
          f"total time: {final_row['cumulative_time_seconds']:.3f}s, "
          f"full key: {final_row['full_key_recovered']}")

    results.append({
        "bits": bits,
        "rounds": len(result["rows"]),
        "total_time": final_row["cumulative_time_seconds"],
        "full_key": final_row["full_key_recovered"],
    })
    print()

print("=== Summary: Rounds and Time vs. Curve Bit-Size ===")
print(f"{'bits':>6} {'rounds':>8} {'time (s)':>10} {'full key':>10}")
for r in results:
    print(f"{r['bits']:>6} {r['rounds']:>8} {r['total_time']:>10.3f} {str(r['full_key']):>10}")