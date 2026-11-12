import sys
sys.path.append("..")

from modules.small_subgroup import generate_multi_factor_cofactor_curve
from modules.attack_engine import run_subgroup_scaling

print("\n=== Attack Scaling: Small Subgroup Recovery ===")

curve = generate_multi_factor_cofactor_curve(24, min_num_factors=3)
print("curve:", curve)

if curve.get("error"):
    print("Test failed :(  Could not generate a suitable curve!")
else:
    result = run_subgroup_scaling(curve["p"], curve["a"], curve["b"])
    print(result)

    if result.get("error"):
        print("Test failed :(  Scaling run errored!")
    else:
        print(f"\n{'q':>6} {'round t(s)':>12} {'cum t(s)':>10} {'bits rec.':>10} {'% rec.':>8} {'full key':>9}")
        for row in result["rows"]:
            print(f"{row['q']:>6} {row['round_time_seconds']:>12.6f} {row['cumulative_time_seconds']:>10.6f} "
                  f"{row['bits_recovered']:>10} {row['percent_recovered']:>8}{'%':<1} {str(row['full_key_recovered']):>9}")

        monotonic = all(result["rows"][i]["bits_recovered"] <= result["rows"][i+1]["bits_recovered"]
                         for i in range(len(result["rows"]) - 1))
        print("\nTest successful :D  Bits recovered increases monotonically across rounds!" if monotonic
              else "\nTest failed :(  Bits recovered did not increase monotonically!")