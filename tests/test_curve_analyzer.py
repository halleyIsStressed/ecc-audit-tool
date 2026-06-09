import sys
sys.path.append("..")

from modules.curve_analyzer import analyze_curve, interpret_findings

print("=== Test 1: Weak Curve (p=17) ===")
findings = analyze_curve(17, 0, 7)
print(interpret_findings(findings))

print()

print("=== Test 2: NIST P-256 ===")
# yes we write it out in hexa because it's easier to tell how many bits this is
# two hexa characters is 1 byte, so 64 length (as below) characters is 256 bits!
p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
findings = analyze_curve(p, a, b)
print(interpret_findings(findings))
