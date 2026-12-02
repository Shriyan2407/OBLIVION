"""Tests for homomorphic multiplication + relinearization.

Headline property: Dec(multiply(E(m1), E(m2))) == m1 * m2 in the plaintext
ring R_t = Z_t[X]/(X^n+1). We test on small messages (so the ring product
is easy to reason about) and on full random messages.
"""

import random
import unittest

from oblivion.params import DEFAULT
from oblivion import ring, rlwe


N = DEFAULT.n
T = DEFAULT.t


def _const(value: int) -> list[int]:
    p = [0] * N
    p[0] = value % T
    return p


class TestMultiply(unittest.TestCase):
    def test_constant_product(self):
        # Constant polynomials: product is just (a*b) mod t in the constant slot.
        rng = random.Random(1)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)
        for a, b in [(3, 4), (10, 25), (200, 200), (255, 255), (0, 123)]:
            ct = rlwe.multiply(DEFAULT, rlwe.encrypt(DEFAULT, pk, _const(a), rng),
                               rlwe.encrypt(DEFAULT, pk, _const(b), rng), rlk)
            self.assertEqual(rlwe.decrypt(DEFAULT, sk, ct), _const(a * b))

    def test_polynomial_product_matches_ring(self):
        # Full random messages: product must equal the negacyclic ring product.
        for seed in range(8):
            rng = random.Random(50 + seed)
            pk, sk = rlwe.keygen(DEFAULT, rng)
            rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)
            m1 = [rng.randrange(T) for _ in range(N)]
            m2 = [rng.randrange(T) for _ in range(N)]
            ct = rlwe.multiply(DEFAULT, rlwe.encrypt(DEFAULT, pk, m1, rng),
                               rlwe.encrypt(DEFAULT, pk, m2, rng), rlk)
            expected = ring.poly_mul(m1, m2, T, N)   # product in R_t
            self.assertEqual(rlwe.decrypt(DEFAULT, sk, ct), expected)

    def test_add_then_multiply(self):
        # (m1 + m2) * m3, mixing both homomorphic operations.
        rng = random.Random(123)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)
        m1, m2, m3 = _const(12), _const(7), _const(9)
        s = rlwe.add(rlwe.encrypt(DEFAULT, pk, m1, rng),
                     rlwe.encrypt(DEFAULT, pk, m2, rng), DEFAULT)
        ct = rlwe.multiply(DEFAULT, s, rlwe.encrypt(DEFAULT, pk, m3, rng), rlk)
        self.assertEqual(rlwe.decrypt(DEFAULT, sk, ct), _const((12 + 7) * 9))


if __name__ == "__main__":
    unittest.main()
