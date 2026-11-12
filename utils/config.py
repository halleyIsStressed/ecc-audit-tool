import json
import os

CONFIG_DIR = "data/configs"


def save_config(name, config_dict):
    """
    saves a named experimental configuration (curve params, seed, module-
    specific settings) to data/configs/<name>.json for later reuse,
    supporting reproducible test environments (FR-18).
    """
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = os.path.join(CONFIG_DIR, f"{name}.json")
    with open(path, "w") as f:
        json.dump(config_dict, f, indent=2)
    return {"path": path, "error": None}


def load_config(name):
    """Loads a previously saved named configuration."""
    path = os.path.join(CONFIG_DIR, f"{name}.json")
    if not os.path.exists(path):
        return {"error": f"no configuration found at {path}"}
    with open(path) as f:
        return json.load(f)


def list_configs():
    """Lists all saved configuration names."""
    if not os.path.isdir(CONFIG_DIR):
        return []
    return [f[:-5] for f in os.listdir(CONFIG_DIR) if f.endswith(".json")]