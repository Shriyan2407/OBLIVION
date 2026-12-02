"""Tests for the NTT fast multiply.

The headline test proves the fast multiply equals the naive reference on
random inputs -- that is the whole point of this stage.
"""

import random
import unittest

from oblivion.params import DEFAULT
from oblivion import ring, ntt


N = DEFAULT.n
Q = DEFAULT.q


def _rand(rng: random.Random) -> list[int]:
    return [rng.randrange(Q) for _ in range(N)]


class TestNTT(unittest.TestCase):
    def test_transform_roundtrip(self):
        rng = random.Random(1)
        for _ in range(20):
            a = _rand(rng)
            self.assertEqual(ntt.intt(ntt.ntt(a)), a)

    def test_fast_mul_matches_naive(self):
        rng = random.Random(2)
        for _ in range(30):
            a, b = _rand(rng), _rand(rng)
            self.assertEqual(ntt.poly_mul_ntt(a, b), ring.poly_mul(a, b, Q, N))

    def test_mul_by_one(self):
        one = [0] * N
        one[0] = 1
        rng = random.Random(3)
        a = _rand(rng)
        self.assertEqual(ntt.poly_mul_ntt(a, one), a)

    def test_negacyclic_wrap(self):
        # X^(N-1) * X = X^N = -1
        x_hi = [0] * N; x_hi[N - 1] = 1
        x_1 = [0] * N; x_1[1] = 1
        expected = [0] * N; expected[0] = Q - 1
        self.assertEqual(ntt.poly_mul_ntt(x_hi, x_1), expected)


if __name__ == "__main__":
    unittest.main()
