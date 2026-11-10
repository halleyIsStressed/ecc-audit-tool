import sys
sys.path.append("..")

from modules.curve_analyzer import generate_prime_order_curve, solve_ecdlp

c1 = generate_prime_order_curve(24, seed=1)
c2 = generate_prime_order_curve(24, seed=1)
c3 = generate_prime_order_curve(24, seed=2)
print("curve:", c1)
print("same seed -> same curve:      ", c1 == c2)
print("different seed -> different:  ", c1 != c3)

r1 = solve_ecdlp(c1["p"], c1["a"], c1["b"], trials=3, seed=1)
r2 = solve_ecdlp(c1["p"], c1["a"], c1["b"], trials=3, seed=1)
print("keys:", r1["keys"])
print("same seed -> same keys:       ", r1["keys"] == r2["keys"])
print("same seed -> same base order: ", r1["base_point_order"] == r2["base_point_order"])