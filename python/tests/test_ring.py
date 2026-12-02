"""Tests for the ring arithmetic reference layer."""

import unittest

from oblivion.params import DEFAULT
from oblivion import ring


Q = DEFAULT.q
N = DEFAULT.n


class TestRing(unittest.TestCase):
    def test_add_sub_roundtrip(self):
        a = [i % Q for i in range(N)]
        b = [(3 * i + 1) % Q for i in range(N)]
        self.assertEqual(ring.poly_sub(ring.poly_add(a, b, Q), b, Q), a)

    def test_mul_identity(self):
        one = ring.poly_zero(N)
        one[0] = 1
        a = [(7 * i + 2) % Q for i in range(N)]
        self.assertEqual(ring.poly_mul(a, one, Q, N), a)

    def test_negacyclic_wrap(self):
        # X^(N-1) * X = X^N = -1 = Q-1 as the constant term.
        x_hi = ring.poly_zero(N); x_hi[N - 1] = 1
        x_1 = ring.poly_zero(N); x_1[1] = 1
        result = ring.poly_mul(x_hi, x_1, Q, N)
        expected = ring.poly_zero(N); expected[0] = Q - 1
        self.assertEqual(result, expected)

    def test_mul_small_by_hand(self):
        # (1 + 2X)(3 + 4X) = 3 + 10X + 8X^2
        a = ring.poly_zero(N); a[0], a[1] = 1, 2
        b = ring.poly_zero(N); b[0], b[1] = 3, 4
        result = ring.poly_mul(a, b, Q, N)
        expected = ring.poly_zero(N); expected[0], expected[1], expected[2] = 3, 10, 8
        self.assertEqual(result, expected)


if __name__ == "__main__":
    unittest.main()
