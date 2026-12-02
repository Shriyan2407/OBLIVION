"""Polynomial arithmetic in R_q = Z_q[X] / (X^n + 1).

A ring element is a list of n integer coefficients, each in [0, q), with index
i holding the coefficient of X^i.

Multiplication is the *naive* schoolbook method: O(n^2), slow, but transparently
correct. It is the reference against which the fast NTT multiply (a later stage)
will be checked. Because the ring reduces modulo X^n + 1 we have X^n = -1, so
terms that wrap past degree n come back negated ("negacyclic").
"""


def poly_zero(n: int) -> list[int]:
    """The zero element."""
    return [0] * n


def poly_add(a: list[int], b: list[int], q: int) -> list[int]:
    """Coefficient-wise addition mod q."""
    return [(x + y) % q for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int], q: int) -> list[int]:
    """Coefficient-wise subtraction mod q."""
    return [(x - y) % q for x, y in zip(a, b)]


def poly_mul(a: list[int], b: list[int], q: int, n: int) -> list[int]:
    """Schoolbook multiply in Z_q[X] / (X^n + 1).

    1. Full product into a buffer of length 2n.
    2. Fold the high half back with a sign flip, since X^n = -1.
    """
    prod = [0] * (2 * n)
    for i in range(n):
        ai = a[i]
        if ai == 0:
            continue
        for j in range(n):
            prod[i + j] = (prod[i + j] + ai * b[j]) % q

    out = [0] * n
    for i in range(n):
        out[i] = (prod[i] - prod[i + n]) % q
    return out
