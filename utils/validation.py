from sympy import isprime

# Upper bound on field size, so a typo can't start a computation that never finishes.
# P-256 is known to work. I haven't timed Sage's point counting above 256 bits,
# so raise this only after testing.
MAX_FIELD_BITS = 256


class ValidationError(ValueError):
    pass


def _to_int(value, name):
    # accepts ints, or strings like "17" / "0xFF" (terminal input arrives as text)
    if isinstance(value, bool):
        raise ValidationError(f"{name} must be an integer, got a boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            raise ValidationError(f"{name} is not a valid integer: {value!r}")
    raise ValidationError(f"{name} must be an integer, got {type(value).__name__}")


def validate_curve_params(p, a, b, max_bits=MAX_FIELD_BITS):
    """
    Validates short Weierstrass parameters y^2 = x^3 + ax + b over GF(p).
    Returns (p, a, b) as plain ints, or raises ValidationError.
    """
    p = _to_int(p, "p")
    a = _to_int(a, "a")
    b = _to_int(b, "b")

    if p <= 3:
        raise ValidationError("p must be a prime greater than 3")
    if p.bit_length() > max_bits:
        raise ValidationError(f"p has {p.bit_length()} bits, above the configured limit of {max_bits}")
    if not isprime(p):
        raise ValidationError("p must be prime (prime fields only)")
    if not (0 <= a < p and 0 <= b < p):
        raise ValidationError("a and b must satisfy 0 <= a, b < p")
    if (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p == 0:
        raise ValidationError("singular curve: 4a^3 + 27b^2 = 0 (mod p), not a valid elliptic curve")

    return p, a, b