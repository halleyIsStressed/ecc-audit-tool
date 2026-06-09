import subprocess
import json

def analyze_curve(p, a, b):
    """
    analyzes elliptic curve parameters over GF(p).
    returns a dictionary of findings.
    """
    sage_code = f"""
import json

p = {p}
a = {a}
b = {b}

try:
    F = GF(p)
    E = EllipticCurve(F, [a, b])
    order = E.order()
    field_bits = int(p).bit_length()
    order_bits = int(order).bit_length()

    # Security thresholds
    MINIMUM_BITS = 128

    findings = {{
        "p": str(p),
        "a": str(a),
        "b": str(b),
        "field_bits": int(field_bits),
        "group_order": str(order),
        "group_order_bits": int(order_bits),
        "field_secure": bool(field_bits >= MINIMUM_BITS),
        "order_secure": bool(order_bits >= MINIMUM_BITS),
        "security_level": int(min(field_bits, order_bits) // 2),
        "error": None
    }}
except Exception as e:
    findings = {{
        "p": str(p),
        "a": str(a),
        "b": str(b),
        "field_bits": None,
        "group_order": None,
        "group_order_bits": None,
        "field_secure": False,
        "order_secure": False,
        "security_level": None,
        "error": str(e)
    }}

print(json.dumps(findings))
"""

    result = subprocess.run(
        ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
        capture_output=True, text=True
    )

    if result.returncode != 0:
        return {"error": result.stderr.strip()}

    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        return {"error": f"Failed to parse output: {result.stdout.strip()}"}


def interpret_findings(findings):
    # takes findings dict and returns a human-readable summary
    if findings.get("error"):
        return f"Error!!! {findings['error']}!"

    lines = []
    lines.append(f"Field Size:        {findings['field_bits']} bits ({'SECURE' if findings['field_secure'] else 'INSECURE'})")
    lines.append(f"Group Order:       {findings['group_order_bits']} bits ({'SECURE' if findings['order_secure'] else 'INSECURE'})")
    lines.append(f"Security Level:    ~{findings['security_level']} bits")

    if not findings['field_secure']:
        lines.append("Field size is below 128 bits: Vulnerable to brute force attacks!")
    if not findings['order_secure']:
        lines.append("Group order is below 128 bits: ECDLP is feasibly solvable!")
    if findings['field_secure'] and findings['order_secure']:
        lines.append("No parameter-based weaknesses detected, nicely done!")

    return "\n".join(lines)