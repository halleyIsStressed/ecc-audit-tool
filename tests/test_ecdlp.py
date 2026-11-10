import sys
sys.path.append("..")

from modules.curve_analyzer import solve_ecdlp, run_ecdlp_scaling

print("=== Single curve: p=17 ===")
print(solve_ecdlp(17, 0, 7))

print("\n=== ECDLP Scaling ===")
rows = run_ecdlp_scaling()
print(f"{'bits':>5} {'order bits':>11} {'median (s)':>12} {'max (s)':>10} {'all correct':>12}")
for r in rows:
    if r.get("error"):
        print(f"{r['bits']:>5}  ERROR: {r['error']}")
    else:
        print(f"{r['bits']:>5} {r['base_point_order_bits']:>11} {r['median_seconds']:>12.6f} "
              f"{r['max_seconds']:>10.6f} {str(r['success']):>12}")