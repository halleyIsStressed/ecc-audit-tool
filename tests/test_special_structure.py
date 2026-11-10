import sys
sys.path.append("..")

from modules.special_structure import (
    analyze_special_structure, interpret_special_structure,
    generate_supersingular_curve, generate_anomalous_curve,
)
from modules.curve_analyzer import generate_prime_order_curve
print("=== Special Structures Test ===\n")


def check(name, params, expect_anomalous, expect_supersingular):
    f = analyze_special_structure(*params)
    print(f"=== {name} ===")
    print(interpret_special_structure(f))
    if f.get("error"):
        print("FAIL!!! Something happened, go look at it!\n")
        return
    ok = (f["anomalous"] == expect_anomalous
          and f["supersingular"] == expect_supersingular
          and f["supersingular"] == (f["trace"] == 0))  # for p > 3, supersingular <=> trace 0
    print("" if ok else "FAIL!!! Something happened, go look at it!", "")


check("p=17 (from the first scaling test)", (17, 0, 7), False, True)
check("p=65537", (65537, 0, 1), False, True)

ss = generate_supersingular_curve(24)
print("generated supersingular:", ss)
if not ss.get("error"):
    check("generated supersingular, 24-bit", (ss["p"], ss["a"], ss["b"]), False, True)

an = generate_anomalous_curve(20)
print("generated anomalous:", an)
if not an.get("error"):
    check("generated anomalous, 20-bit", (an["p"], an["a"], an["b"]), True, False)

pc = generate_prime_order_curve(24)
check("random prime-order, 24-bit", (pc["p"], pc["a"], pc["b"]), False, False)

# slowest case last (256-bit point counting)
P256 = (0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B)
check("NIST P-256", P256, False, False)