import sys
sys.path.append("..")

from modules.curve_analyzer import generate_prime_order_curve
from modules.invalid_curve import (
    craft_invalid_point, assess_invalid_curve_vulnerability, interpret_invalid_curve
)

print("=== Invalid Curve Assessment ===\n")

print("\n=== Repeat with q=5 and a different curve (auto-retry on degenerate case) ===")
seed = 7
for attempt in range(10):
    curve2 = generate_prime_order_curve(24, seed=seed)
    result2 = assess_invalid_curve_vulnerability(curve2["p"], curve2["a"], curve2["b"], q=5, seed=seed)
    if result2["actual_d_mod_q"] != 0:
        break
    seed += 1
else:
    print("Test failed :(  Could not find a non-degenerate case in 10 attempts!")
    result2 = None

if result2:
    print("Target curve:", curve2)
    print(result2)
    checks2 = (
        not result2.get("error")
        and result2["non_validating_leak_successful"]
        and result2["validating_responder_rejected"]
        and result2["leaked_point"] is not None
    )
    print("Test successful :D  Non-trivial leak confirmed!" if checks2 else "Test failed :(")