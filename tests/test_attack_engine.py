import sys
sys.path.append("..")

from modules.attack_engine import demonstrate_ecdsa_key_recovery

print("=== Attack Demonstration Engine ===\n")

print("=== ECDSA nonce reuse -> full key recovery ===")
result = demonstrate_ecdsa_key_recovery(11093287, 2519575, 11063127, seed=1)
print(result)

checks_passed = (
    not result.get("error")
    and result["success"]
    and result["recovered_key"] == result["actual_key"]
)
print("Test successful :D  Full private key recovered!" if checks_passed
      else "Test failed :(  Recovery did not match actual key!")

print("\n=== Multi-factor cofactor curve generation ===")
from modules.small_subgroup import generate_multi_factor_cofactor_curve

curve = generate_multi_factor_cofactor_curve(24, min_num_factors=2)
print(curve)

if curve.get("error"):
    print("Test failed :(  Could not generate a multi-factor curve!")
else:
    product = 1
    for q in curve["small_prime_factors"]:
        product *= q
    print(f"small_prime_factors: {curve['small_prime_factors']}, product: {product}, cofactor: {curve['cofactor']}")
    checks_passed = (
        len(curve["small_prime_factors"]) >= 2
        and curve["cofactor"] == curve["order"] // curve["subgroup_order"]
    )
    print("Test successful :D  Multi-factor curve generated correctly!" if checks_passed
          else "Test failed :(  Factors or cofactor don't add up!")

    print("\n=== ECDH small subgroup recovery (expect: insufficient congruences) ===")
    from modules.attack_engine import demonstrate_ecdh_key_recovery_subgroup

    result = demonstrate_ecdh_key_recovery_subgroup(curve["p"], curve["a"], curve["b"], seed=1)
    print(result)

print("\n=== Test: Low Order ===")
from modules.small_subgroup import find_low_order_points
low_order = find_low_order_points(curve["p"], curve["a"], curve["b"])
print(low_order)