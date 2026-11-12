import sys
sys.path.append("..")

from utils.config import save_config, load_config, list_configs

print("=== Configuration Module ===\n")

example = {
    "name": "demo_24bit_prime_order",
    "description": "Standard 24-bit prime-order test curve used across Modules 1, 3, 6",
    "curve": {"p": 11093287, "a": 2519575, "b": 11063127, "order": 11091167},
    "seed": 1,
    "notes": "Primary reproducible curve used in nonce reuse and ECDSA recovery demos"
}

print("=== Save a configuration ===")
result = save_config("demo_24bit_prime_order", example)
print(result)
print("Test successful :D  Configuration saved!" if not result.get("error") else "Test failed :(")

print("\n=== Load it back ===")
loaded = load_config("demo_24bit_prime_order")
print(loaded)
matches = (loaded == example)
print("Test successful :D  Loaded config matches saved config!" if matches else "Test failed :(  Mismatch!")

print("\n=== List all saved configs ===")
configs = list_configs()
print(configs)
print("Test successful :D  Config appears in listing!" if "demo_24bit_prime_order" in configs else "Test failed :(")

print("\n=== Load a nonexistent config (should error cleanly) ===")
missing = load_config("does_not_exist")
print(missing)
print("Test successful :D  Clean error returned!" if missing.get("error") else "Test failed :(  Should have errored!")