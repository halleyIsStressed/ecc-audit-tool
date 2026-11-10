import sys
sys.path.append("..")

from utils.validation import validate_curve_params, ValidationError
from modules.curve_analyzer import analyze_curve

cases = [
    ("valid small curve",     (17, 0, 7),            True),
    ("hex string input",      ("0x11", "0", "7"),    True),
    ("composite p",           (15, 0, 7),            False),
    ("p too small",           (3, 0, 1),             False),
    ("p = 2",                 (2, 0, 1),             False),
    ("singular curve",        (17, 0, 0),            False),
    ("a out of range",        (17, 20, 7),           False),
    ("negative b",            (17, 0, -1),           False),
    ("float input",           (17.0, 0, 7),          False),
    ("boolean input",         (True, 0, 7),          False),
    ("text input",            ("abc", 0, 7),         False),
    ("injection attempt",     ("17; import os", 0, 7), False),
    ("p above size limit",    (2**521 - 1, 0, 1),    False),
]

for name, args, should_pass in cases:
    try:
        validate_curve_params(*args)
        passed = True
    except ValidationError as e:
        passed = False
        msg = str(e)
    status = "OK " if passed == should_pass else "FAIL"
    detail = "accepted" if passed else f"rejected: {msg}"
    print(f"[{status}] {name:<22} {detail}")

print("\nEnd to end (should return an error dict without starting Sage):")
print(analyze_curve(17, 0, 0))