def crt_combine(congruences):
    """
    combines a list of (remainder, modulus) pairs into a single value mod
    the product of all moduli, via iterative pairwise CRT. Moduli need
    not be pairwise coprime in general CRT, but here they are always
    distinct small primes, so coprimality is guaranteed by construction.

    Returns (combined_remainder, combined_modulus).
    """
    if not congruences:
        raise ValueError("need at least one congruence")

    r, m = congruences[0]
    r %= m
    for r2, m2 in congruences[1:]:
        r2 %= m2
        g = _egcd_gcd(m, m2)
        if g != 1:
            raise ValueError(f"moduli {m} and {m2} are not coprime (gcd={g}); CRT requires coprime moduli")
        # solve r + m*t = r2 (mod m2)  =>  t = (r2 - r) * m^-1 (mod m2)
        m_inv = pow(m, -1, m2)
        t = ((r2 - r) * m_inv) % m2
        r = r + m * t
        m = m * m2
        r %= m
    return r, m


def _egcd_gcd(a, b):
    while b:
        a, b = b, a % b
    return a