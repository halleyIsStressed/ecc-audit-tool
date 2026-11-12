import sys
sys.path.append("..")

from modules.curve_analyzer import generate_prime_order_curve
from modules.attack_engine import run_invalid_curve_scaling

print("=== Attack Scaling: Invalid Curve Recovery (Batch) ===\n")

NUM_CURVES = 8
all_results = []

for seed in range(1, NUM_CURVES + 1):
    print(f"--- Curve seed={seed} ---")
    curve = generate_prime_order_curve(24, seed=seed)
    if curve.get("error"):
        print(f"  skipped: {curve['error']}")
        continue

    result = run_invalid_curve_scaling(curve["p"], curve["a"], curve["b"], seed=seed)
    if result.get("error"):
        print(f"  skipped: {result['error']}")
        continue

    print(f"  rounds used: {len(result['rows'])}, factors: {[row['q'] for row in result['rows']]}")
    for row in result["rows"]:
        print(f"    q={row['q']:<5} round_t={row['round_time_seconds']:.3f}s  "
              f"cum_t={row['cumulative_time_seconds']:.3f}s  "
              f"bits={row['bits_recovered']:<3} ({row['percent_recovered']}%)  "
              f"full_key={row['full_key_recovered']}")
    all_results.append(result)
    print()

print(f"=== Summary across {len(all_results)} curves ===")
for i, result in enumerate(all_results, 1):
    final_row = result["rows"][-1]
    print(f"Curve {i}: {len(result['rows'])} rounds, "
          f"{final_row['percent_recovered']}% recovered, "
          f"full key: {final_row['full_key_recovered']}, "
          f"total time: {final_row['cumulative_time_seconds']:.3f}s")

print("\nTest successful :D  Batch scaling run complete!" if all_results
      else "\nTest failed :(  No curves produced usable results!")