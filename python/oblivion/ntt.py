"""Number-Theoretic Transform for fast negacyclic multiplication in R_q.

Naive multiply is O(n^2); the NTT turns it into O(n log n) by moving to a
transformed domain where multiplication is coefficient-wise. Because our
modulus satisfies q = 1 (mod 2n), the ring X^n + 1 splits completely, so we can
use a full-length transform.

Negacyclic trick: weighting coefficient i by psi^i (psi a primitive 2n-th root
of unity, so psi^n = -1) turns the negacyclic convolution into an ordinary
cyclic one. So the recipe is: weight -> forward NTT (root omega = psi^2) ->
pointwise multiply -> inverse NTT -> un-weight.

Correctness is proven in the tests: on random inputs,
    poly_mul_ntt(a, b) == ring.poly_mul(a, b)   # equals the naive reference
"""

from .params import DEFAULT

_N = DEFAULT.n
_Q = DEFAULT.q


def _find_psi(q: int, n: int) -> int:
    """A primitive 2n-th root of unity mod q (so psi^n == -1)."""
    order = 2 * n
    assert (q - 1) % order == 0, "need q = 1 (mod 2n) for a full NTT"
    exp = (q - 1) // order
    for g in range(2, q):
        psi = pow(g, exp, q)
        if pow(psi, n, q) == q - 1:        # psi^n == -1  => order exactly 2n
            return psi
    raise RuntimeError("no primitive 2n-th root found")


_PSI = _find_psi(_Q, _N)
_PSI_INV = pow(_PSI, _Q - 2, _Q)
_OMEGA = (_PSI * _PSI) % _Q
_OMEGA_INV = pow(_OMEGA, _Q - 2, _Q)
_N_INV = pow(_N, _Q - 2, _Q)

_PSI_POW = [pow(_PSI, i, _Q) for i in range(_N)]
_PSI_INV_POW = [pow(_PSI_INV, i, _Q) for i in range(_N)]


def _ntt_cyclic(a: list[int], root: int) -> list[int]:
    """Iterative in-place radix-2 cyclic NTT of length n with the given root."""
    a = a[:]
    n = len(a)
    # bit-reversal permutation
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    # butterflies
    length = 2
    while length <= n:
        w_len = pow(root, n // length, _Q)
        for i in range(0, n, length):
            w = 1
            half = length >> 1
            for k in range(half):
                u = a[i + k]
                v = (a[i + k + half] * w) % _Q
                a[i + k] = (u + v) % _Q
                a[i + k + half] = (u - v) % _Q
                w = (w * w_len) % _Q
        length <<= 1
    return a


def ntt(a: list[int]) -> list[int]:
    """Forward negacyclic NTT (includes the psi weighting)."""
    weighted = [(a[i] * _PSI_POW[i]) % _Q for i in range(_N)]
    return _ntt_cyclic(weighted, _OMEGA)


def intt(a_hat: list[int]) -> list[int]:
    """Inverse negacyclic NTT (includes the psi un-weighting and 1/n scale)."""
    c = _ntt_cyclic(a_hat, _OMEGA_INV)
    return [(c[i] * _N_INV % _Q) * _PSI_INV_POW[i] % _Q for i in range(_N)]


def ntt_mul(a_hat: list[int], b_hat: list[int]) -> list[int]:
    """Coefficient-wise multiply of two NTT-domain polynomials."""
    return [(x * y) % _Q for x, y in zip(a_hat, b_hat)]


def poly_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    """Fast negacyclic multiply in R_q. Equals the naive ring.poly_mul."""
    return intt(ntt_mul(ntt(a), ntt(b)))
