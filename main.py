import argparse
import sys
import json
import os
from datetime import datetime, timezone

sys.path.append(".")

from modules.curve_analyzer import analyze_curve, interpret_findings, solve_ecdlp, generate_prime_order_curve
from modules.special_structure import (
    analyze_special_structure, interpret_special_structure,
    generate_supersingular_curve, generate_anomalous_curve,
)
from modules.nonce_analyzer import generate_signatures, detect_nonce_reuse, interpret_nonce_reuse
from modules.invalid_curve import assess_invalid_curve_vulnerability, interpret_invalid_curve
from modules.small_subgroup import (
    generate_cofactor_curve, generate_multi_factor_cofactor_curve,
    assess_subgroup_vulnerability, interpret_subgroup_vulnerability,
)
from modules.standard_curves import compare_to_standard_curves, interpret_comparison
from modules.attack_engine import (
    demonstrate_ecdsa_key_recovery,
    demonstrate_ecdh_key_recovery_invalid_curve,
    demonstrate_ecdh_key_recovery_subgroup,
    run_invalid_curve_scaling, run_subgroup_scaling,
)

SESSION_LOG_PATH = "data/session_log.json"


def append_to_session_log(command_name, findings):
    """
    Appends one command's findings to the running session log, used by
    the 'report' command to build the consolidated Module 8 report.
    Only called when --save is passed.
    """
    os.makedirs(os.path.dirname(SESSION_LOG_PATH), exist_ok=True)

    entry = {
        "command": command_name,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
    }

    log = []
    if os.path.exists(SESSION_LOG_PATH):
        with open(SESSION_LOG_PATH) as f:
            try:
                log = json.load(f)
            except json.JSONDecodeError:
                log = []

    log.append(entry)
    with open(SESSION_LOG_PATH, "w") as f:
        json.dump(log, f, indent=2)


def resolve_curve(args, default_generator=generate_prime_order_curve):
    if args.p is not None and args.a is not None and args.b is not None:
        return args.p, args.a, args.b

    if args.bits is None:
        print("Error: supply either --p --a --b, or --bits to auto-generate a curve.")
        sys.exit(1)

    curve = default_generator(args.bits, seed=args.seed)
    if curve.get("error"):
        print(f"Error generating a {args.bits}-bit curve: {curve['error']}")
        sys.exit(1)

    print(f"Generated curve: p={curve['p']}, a={curve['a']}, b={curve['b']}")
    return curve["p"], curve["a"], curve["b"]


def cmd_curve_analysis(args):
    p, a, b = resolve_curve(args)
    findings = analyze_curve(p, a, b)
    print(interpret_findings(findings))

    if args.ecdlp:
        print("\n=== ECDLP Solve ===")
        result = solve_ecdlp(p, a, b, trials=args.trials, seed=args.seed)
        if result.get("error"):
            print(f"Error!!! {result['error']}!")
        else:
            print(f"Median time: {result['median_seconds']:.6f}s over {result['trials']} trials, "
                  f"success: {result['success']}")
        findings = {"curve_analysis": findings, "ecdlp": result}

    return findings


def cmd_special_structure(args):
    if args.structure_type == "supersingular":
        p, a, b = resolve_curve(args, default_generator=generate_supersingular_curve)
    elif args.structure_type == "anomalous":
        p, a, b = resolve_curve(args, default_generator=generate_anomalous_curve)
    else:
        p, a, b = resolve_curve(args)

    findings = analyze_special_structure(p, a, b)
    print(interpret_special_structure(findings))
    return findings


def cmd_nonce_reuse(args):
    p, a, b = resolve_curve(args)
    gen = generate_signatures(p, a, b, reuse_nonce=not args.no_reuse, seed=args.seed)
    if gen.get("error"):
        print(f"Error!!! {gen['error']}!")
        return gen
    f = detect_nonce_reuse(gen["signatures"], gen["n"], e_list=[int(s["e"]) for s in gen["signatures"]])
    print(interpret_nonce_reuse(f))
    return f


def cmd_invalid_curve(args):
    p, a, b = resolve_curve(args)
    result = assess_invalid_curve_vulnerability(p, a, b, q=args.q, seed=args.seed)
    print(interpret_invalid_curve(result))
    return result


def cmd_small_subgroup(args):
    if args.bits is not None and args.p is None:
        curve = generate_cofactor_curve(args.bits, target_prime_factor=args.q, seed=args.seed)
        if curve.get("error"):
            print(f"Error generating a {args.bits}-bit curve: {curve['error']}")
            sys.exit(1)
        p, a, b = curve["p"], curve["a"], curve["b"]
        print(f"Generated curve: p={p}, a={a}, b={b}, cofactor={curve['cofactor']}")
    else:
        p, a, b = resolve_curve(args)
    result = assess_subgroup_vulnerability(p, a, b, q=args.q, seed=args.seed)
    print(interpret_subgroup_vulnerability(result))
    return result


def cmd_attack_ecdsa(args):
    p, a, b = resolve_curve(args)
    result = demonstrate_ecdsa_key_recovery(p, a, b, seed=args.seed)
    print(result)
    return result


def cmd_attack_ecdh(args):
    p, a, b = resolve_curve(args)
    if args.vector == "invalid_curve":
        result = demonstrate_ecdh_key_recovery_invalid_curve(p, a, b, seed=args.seed)
    else:
        result = demonstrate_ecdh_key_recovery_subgroup(p, a, b, seed=args.seed)
    print(result)
    return result


def cmd_scale(args):
    if args.vector == "invalid_curve":
        p, a, b = resolve_curve(args)
        result = run_invalid_curve_scaling(p, a, b, seed=args.seed)
    else:
        if args.bits is not None and args.p is None:
            curve = generate_multi_factor_cofactor_curve(args.bits, seed=args.seed)
            if curve.get("error"):
                print(f"Error: {curve['error']}")
                sys.exit(1)
            p, a, b = curve["p"], curve["a"], curve["b"]
            print(f"Generated curve: p={p}, a={a}, b={b}, factors={curve['small_prime_factors']}")
        else:
            p, a, b = resolve_curve(args)
        result = run_subgroup_scaling(p, a, b, seed=args.seed)

    if result.get("error"):
        print(f"Error!!! {result['error']}!")
        return result

    print(f"{'q':>6} {'round t(s)':>12} {'cum t(s)':>10} {'bits rec.':>10} {'% rec.':>8} {'full key':>9}")
    for row in result["rows"]:
        print(f"{row['q']:>6} {row['round_time_seconds']:>12.6f} {row['cumulative_time_seconds']:>10.6f} "
              f"{row['bits_recovered']:>10} {row['percent_recovered']:>8}{'%':<1} {str(row['full_key_recovered']):>9}")
    return result


def cmd_compare_standard(args):
    p, a, b = resolve_curve(args)
    result = compare_to_standard_curves(p, a, b)
    print(interpret_comparison(result))
    return result


def build_parser():
    parser = argparse.ArgumentParser(description="ECC Audit Tool - empirical study of ECC failure modes")
    parser.add_argument("--save", action="store_true",
                         help="append this run's findings to the session log for later reporting")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_curve_args(p):
        p.add_argument("--p", type=int, default=None, help="prime field size")
        p.add_argument("--a", type=int, default=None, help="curve coefficient a")
        p.add_argument("--b", type=int, default=None, help="curve coefficient b")
        p.add_argument("--bits", type=int, default=None, help="auto-generate a curve of this bit size")
        p.add_argument("--seed", type=int, default=1, help="random seed for reproducibility")

    p1 = sub.add_parser("curve", help="Module 1: curve parameter analysis")
    add_curve_args(p1)
    p1.add_argument("--ecdlp", action="store_true", help="also attempt to solve the ECDLP")
    p1.add_argument("--trials", type=int, default=5, help="number of ECDLP solve trials")
    p1.set_defaults(func=cmd_curve_analysis)

    p2 = sub.add_parser("structure", help="Module 2: special-structure curve detection")
    add_curve_args(p2)
    p2.add_argument("--structure-type", choices=["random", "supersingular", "anomalous"],
                     default="random", dest="structure_type",
                     help="when using --bits, which kind of curve to generate")
    p2.set_defaults(func=cmd_special_structure)

    p3 = sub.add_parser("nonce", help="Module 3: ECDSA nonce reuse detection")
    add_curve_args(p3)
    p3.add_argument("--no-reuse", action="store_true", help="generate signatures WITHOUT forcing nonce reuse")
    p3.set_defaults(func=cmd_nonce_reuse)

    p4 = sub.add_parser("invalid-curve", help="Module 4: invalid curve point assessment")
    add_curve_args(p4)
    p4.add_argument("--q", type=int, default=3, help="small prime order to craft a point for")
    p4.set_defaults(func=cmd_invalid_curve)

    p5 = sub.add_parser("subgroup", help="Module 5: small subgroup exploitation assessment")
    add_curve_args(p5)
    p5.add_argument("--q", type=int, default=None, help="specific small-order point to target (prime)")
    p5.set_defaults(func=cmd_small_subgroup)

    p6a = sub.add_parser("attack-ecdsa", help="Module 6: full ECDSA key recovery from nonce reuse")
    add_curve_args(p6a)
    p6a.set_defaults(func=cmd_attack_ecdsa)

    p6b = sub.add_parser("attack-ecdh", help="Module 6: full ECDH key recovery via CRT")
    add_curve_args(p6b)
    p6b.add_argument("--vector", choices=["invalid_curve", "subgroup"], default="invalid_curve",
                      help="which attack vector to use")
    p6b.set_defaults(func=cmd_attack_ecdh)

    p6c = sub.add_parser("scale", help="Module 6: run a scaling experiment")
    add_curve_args(p6c)
    p6c.add_argument("--vector", choices=["invalid_curve", "subgroup"], default="invalid_curve",
                      help="which attack vector to scale")
    p6c.set_defaults(func=cmd_scale)

    p7 = sub.add_parser("compare", help="Module 2 (FR-07): compare curve against NIST P-256 / secp256k1")
    add_curve_args(p7)
    p7.set_defaults(func=cmd_compare_standard)

    return parser


if __name__ == "__main__":
    parser = build_parser()
    args = parser.parse_args()
    findings = args.func(args)

    if args.save:
        append_to_session_log(args.command, findings)
        print(f"\n[saved to {SESSION_LOG_PATH}]")