import subprocess
import json


def run_sage(sage_code, timeout=None):
    # runs a Sage code string in WSL and returns the parsed JSON dict
    try:
        result = subprocess.run(
            ["wsl", "-d", "Ubuntu-22.04", "sage", "-c", sage_code],
            capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"error": f"Timed out after {timeout}s"}

    if result.returncode != 0:
        return {"error": result.stderr.strip()}
    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        return {"error": f"Failed to parse output: {result.stdout.strip()}"}