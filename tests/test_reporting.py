import sys
sys.path.append("..")

from modules.reporting import generate_report, save_report, interpret_report

print("=== Reporting and Analysis Output ===\n")

print("=== Generate report from current session log ===")
report = generate_report()
print(report)

if report.get("error"):
    print(f"Test failed :(  {report['error']}")
else:
    print()
    print(interpret_report(report))

    checks_passed = (
        report["summary"]["total_vulnerabilities_detected"] > 0
        and report["summary"]["security_impact"] in ("Low", "Medium", "Critical")
    )
    print("\nTest successful :D  Report generated with findings!" if checks_passed
          else "\nTest failed :(  Report missing expected content!")

    print("\n=== Save report to disk ===")
    path = save_report(report)
    print(f"Saved to: {path}")