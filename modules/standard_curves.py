from modules.special_structure import analyze_special_structure

STANDARD_CURVES = {
    "NIST P-256": {
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        # source: SEC 2 (Certicom) / ANSI X9.62, verified against this project's own
        # earlier tests (test_curve_analyzer.py, test_special_structure.py)
    },
    "secp256k1": {
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        "a": 0,
        "b": 7,
        # source: SEC 2 v2.0 (Certicom Research), cross-checked against
        # std.neuromancer.sk/secg/secp256k1/ and multiple independent descriptions
    },
}

def compare_to_standard_curves(p, a, b):
    """
    FR-07: compares an input curve's structural properties against known
    standardized short-Weierstrass curves (NIST P-256, secp256k1).
    Curve25519 is excluded: it is defined in Montgomery form, not short
    Weierstrass, and is not directly comparable via this module without
    a verified birational transformation, which has not been implemented.
    """
    input_profile = analyze_special_structure(p, a, b)
    if input_profile.get("error"):
        return input_profile

    exact_match = None
    comparisons = {}

    for name, params in STANDARD_CURVES.items():
        std_profile = analyze_special_structure(params["p"], params["a"], params["b"])
        comparisons[name] = std_profile

        if (int(p) == params["p"] and int(a) == params["a"] and int(b) == params["b"]):
            exact_match = name

    return {
        "input": input_profile,
        "standard_curves": comparisons,
        "exact_match": exact_match,
        "note": "Curve25519 excluded: Montgomery form, not short Weierstrass; "
                "not compared by this module.",
        "error": None,
    }

def interpret_comparison(result):
    if result.get("error"):
        return f"Error!!! {result['error']}!"

    lines = []
    if result["exact_match"]:
        lines.append(f"Input curve EXACTLY MATCHES: {result['exact_match']}")
    else:
        lines.append("Input curve does not match any known standard curve.")
    lines.append("")

    inp = result["input"]
    input_bits = int(inp["group_order"]).bit_length()

    lines.append(f"{'Curve':<14}{'Bits':>6}{'Diff':>8}  {'Anomalous':>10}{'Supersing.':>12}{'Cofactor':>9}")

    # standard curves first
    for name, profile in result["standard_curves"].items():
        std_bits = int(profile["group_order"]).bit_length()
        diff = std_bits - input_bits
        diff_str = f"+{diff}" if diff >= 0 else str(diff)
        lines.append(
            f"{name:<14}{std_bits:>6}{diff_str:>8}  "
            f"{'YES' if profile['anomalous'] else 'NO':>10}"
            f"{'YES' if profile['supersingular'] else 'NO':>12}"
            f"{profile.get('cofactor', 'N/A'):>9}"
        )

    # input curve last, diff column blank since it's the reference point, not a comparison against itself
    lines.append(
        f"{'Inputted':<14}{input_bits:>6}{'-':>8}  "
        f"{'YES' if inp['anomalous'] else 'NO':>10}"
        f"{'YES' if inp['supersingular'] else 'NO':>12}"
        f"{inp.get('cofactor', 'N/A'):>9}"
    )

    lines.append("")
    if input_bits < 128:
        lines.append(f"WARNING: input curve is {input_bits}-bit, below the "
                      f"~256-bit field sizes standard curves use for ~128-bit security.")
    if inp["anomalous"]:
        lines.append("WARNING: input curve is anomalous. ECDLP solvable in polynomial time regardless of size.")
    if inp["supersingular"]:
        lines.append("WARNING: input curve is supersingular. It is vulnerable to MOV/Frey-Ruck pairing attacks.")

    lines.append(f"\nNote: {result['note']}")
    return "\n".join(lines)