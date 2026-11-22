import sys
sys.path.append("..")

from modules.standard_curves import compare_to_standard_curves, interpret_comparison, STANDARD_CURVES
from modules.curve_analyzer import generate_prime_order_curve

print("=== Standard Curve Comparison ===\n")

print("=== Exact match: input IS NIST P-256 ===")
p256 = STANDARD_CURVES["NIST P-256"]
result = compare_to_standard_curves(p256["p"], p256["a"], p256["b"])
print(interpret_comparison(result))
print("Test successful :D  Exact match detected!" if result["exact_match"] == "NIST P-256"
      else "Test failed :(  Should have matched NIST P-256!")

print("\n\n=== Exact match: input IS secp256k1 ===")
k1 = STANDARD_CURVES["secp256k1"]
result = compare_to_standard_curves(k1["p"], k1["a"], k1["b"])
print(interpret_comparison(result))
print("Test successful :D  Exact match detected!" if result["exact_match"] == "secp256k1"
      else "Test failed :(  Should have matched secp256k1!")

print("\n\n=== No match: random generated curve ===")
curve = generate_prime_order_curve(24, seed=1)
result = compare_to_standard_curves(curve["p"], curve["a"], curve["b"])
print(interpret_comparison(result))
print("Test successful :D  Correctly reported no match!" if result["exact_match"] is None
      else "Test failed :(  Should not have matched any standard curve!")