import subprocess
import json

def call_sage(sage_code):
    result = subprocess.run(
        ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
        capture_output=True, text=True
    )
    return result.stdout.strip(), result.stderr.strip()

# gimme 1 quick testcase to make sure someone's home
sage_code = """
E = EllipticCurve(GF(17), [0, 7])
print(E.order())
"""

stdout, stderr = call_sage(sage_code)
print("Output:", stdout)
print("Errors:", stderr)