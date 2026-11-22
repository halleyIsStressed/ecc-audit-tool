import json
import os
from datetime import datetime, timezone

SESSION_LOG_PATH = "../data/session_log.json"
REPORT_DIR = "../data/reports"

# (field_name, value_that_indicates_a_vulnerability, description_template)
# checked in order; first matching field in a findings dict wins, so more
# specific/attack-level fields are listed before generic ones
VULNERABILITY_INDICATORS = [
    ("full_key_recovered", True, "Full private key recovered via {command}"),
    ("success", True, "Attack succeeded via {command}"),
    ("non_validating_leak_successful", True, "Private key bits leaked via invalid curve point ({command})"),
    ("leak_successful_with_curve_check_only", True, "Private key bits leaked via small subgroup point ({command})"),
    ("reuse_detected", True, "ECDSA nonce reuse detected ({command})"),
    ("anomalous", True, "Anomalous curve detected ({command})"),
    ("supersingular", True, "Supersingular curve detected ({command})"),
    ("field_secure", False, "Field size below security threshold ({command})"),
    ("order_secure", False, "Group order below security threshold ({command})"),
    ("entropy_concern", True, "Nonce entropy concern flagged ({command})"),
]


def _load_session_log():
    if not os.path.exists(SESSION_LOG_PATH):
        return []
    with open(SESSION_LOG_PATH) as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return []


def _check_standard_curve_comparison(command, findings, critical_findings):
    """
    handles the 'compare' command's distinct output shape: exact_match
    is informational (no match is normal/expected, not itself a flaw),
    but a clearly undersized curve relative to the standards it was
    compared against is worth surfacing explicitly, beyond what the
    generic anomalous/supersingular recursion already catches.
    """
    if "standard_curves" not in findings or "input" not in findings:
        return

    input_bits = int(findings["input"]["group_order"]).bit_length()
    if input_bits < 128:
        critical_findings.append(
            f"Input curve ({input_bits}-bit) far below standard curve sizes (~256-bit) ({command})"
        )


def _scan_findings_for_vulnerabilities(command, findings, critical_findings, attack_outcomes):
    """
    Walks a single findings dict (which may itself contain nested dicts,
    e.g. Module 1's {"curve_analysis": {...}, "ecdlp": {...}}) and checks
    each VULNERABILITY_INDICATORS field. Appends human-readable entries
    to critical_findings, and records True/False attack outcomes
    (specifically success/full_key_recovered-style fields) into
    attack_outcomes for the success-rate calculation.
    """
    if not isinstance(findings, dict):
        return

    for field, bad_value, template in VULNERABILITY_INDICATORS:
        if field in findings:
            if findings[field] == bad_value:
                critical_findings.append(template.format(command=command))
            if field in ("success", "full_key_recovered"):
                attack_outcomes.append(bool(findings[field] == bad_value))
    _check_standard_curve_comparison(command, findings, critical_findings)

    # recurse into nested dicts (Module 1's combined curve_analysis/ecdlp shape,
    # and any other module that bundles multiple sub-results together)
    for value in findings.values():
        if isinstance(value, dict):
            _scan_findings_for_vulnerabilities(command, value, critical_findings, attack_outcomes)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    _scan_findings_for_vulnerabilities(command, item, critical_findings, attack_outcomes)


def generate_report(session_log=None):
    """
    Consolidates the session log into the structured report format
    (Section 4.4). Pass a session_log list directly to report on a
    specific subset rather than the full saved log.
    """
    if session_log is None:
        session_log = _load_session_log()

    if not session_log:
        return {"error": "session log is empty; run commands with --save first"}

    modules_executed = [entry["command"] for entry in session_log]
    findings_by_command = {}
    critical_findings = []
    attack_outcomes = []

    for entry in session_log:
        command = entry["command"]
        findings = entry["findings"]
        # if a command was run more than once, keep all results under a list
        if command in findings_by_command:
            if not isinstance(findings_by_command[command], list):
                findings_by_command[command] = [findings_by_command[command]]
            findings_by_command[command].append(findings)
        else:
            findings_by_command[command] = findings

        _scan_findings_for_vulnerabilities(command, findings, critical_findings, attack_outcomes)

    total_vulnerabilities = len(critical_findings)
    if attack_outcomes:
        success_rate = round(100 * sum(attack_outcomes) / len(attack_outcomes), 2)
    else:
        success_rate = None

    if total_vulnerabilities == 0:
        impact = "Low"
    elif any("recovered" in c.lower() or "succeeded" in c.lower() for c in critical_findings):
        impact = "Critical"
    else:
        impact = "Medium"

    report = {
        "report_id": f"ECC-AUDIT-{datetime.now(timezone.utc).strftime('%Y-%m-%d-%H%M%S')}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "modules_executed": modules_executed,
        "findings": findings_by_command,
        "summary": {
            "total_vulnerabilities_detected": total_vulnerabilities,
            "attack_success_rate": f"{success_rate}%" if success_rate is not None else "N/A",
            "critical_findings": critical_findings,
            "security_impact": impact,
        },
        "error": None,
    }
    return report


def save_report(report, name=None):
    os.makedirs(REPORT_DIR, exist_ok=True)
    if name is None:
        name = report["report_id"]
    path = os.path.join(REPORT_DIR, f"{name}.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    return path


def interpret_report(report):
    if report.get("error"):
        return f"Error!!! {report['error']}!"

    lines = [
        f"Report ID:          {report['report_id']}",
        f"Modules Executed:   {', '.join(report['modules_executed'])}",
        f"Vulnerabilities:    {report['summary']['total_vulnerabilities_detected']}",
        f"Attack Success Rate:{report['summary']['attack_success_rate']}",
        f"Security Impact:    {report['summary']['security_impact']}",
        "",
        "Critical Findings:",
    ]
    if report["summary"]["critical_findings"]:
        for f in report["summary"]["critical_findings"]:
            lines.append(f"  - {f}")
    else:
        lines.append("  (none)")
    return "\n".join(lines)