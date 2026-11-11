import sys
sys.path.append("..")

from modules.small_subgroup import (
    generate_cofactor_curve, find_low_order_points,
    assess_subgroup_vulnerability, interpret_subgroup_vulnerability
)

print("=== Small Subgroup Exploitation ===\n")

print("=== Generate a curve with a small cofactor (target prime factor: 17) ===")
curve = generate_cofactor_curve(24, target_prime_factor=17)
print(curve)
if curve.get("error"):
    print("Test failed :(  Could not generate a cofactor curve!")
else:
    print(f"Test successful :D  Found curve with cofactor {curve['cofactor']}!\n")

    print("=== Find low-order points on this curve ===")
    low_order = find_low_order_points(curve["p"], curve["a"], curve["b"])
    print(low_order)
    if low_order.get("error") or not low_order["low_order_points"]:
        print("Test failed :(  No low-order points found!")
    else:
        found_qs = [pt["q"] for pt in low_order["low_order_points"]]
        print(f"Test successful :D  Found points of order: {found_qs}\n")

        def run_non_degenerate(q, start_seed=1, max_attempts=10):
            seed = start_seed
            for _ in range(max_attempts):
                result = assess_subgroup_vulnerability(curve["p"], curve["a"], curve["b"], q=q, seed=seed)
                if not result.get("error") and result["actual_d_mod_q"] != 0:
                    return result
                seed += 1
            return None

        for q in found_qs:
            print(f"=== Assess subgroup vulnerability for q={q} ===")
            result = run_non_degenerate(q)
            if result is None:
                print(f"Test failed :(  Could not find a non-degenerate case for q={q}!")
                continue

            print(result)
            print(interpret_subgroup_vulnerability(result))

            checks_passed = (
                result["point_on_curve"]
                and result["leak_successful_with_curve_check_only"]
                and result["rejected_with_subgroup_check"]
                and result["leaked_point"] is not None
            )
            print("Test successful :D  All expected outcomes confirmed!\n" if checks_passed
                  else "Test failed :(  Outcomes did not match expectations!\n")