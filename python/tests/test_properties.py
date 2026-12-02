"""Property / security-sanity tests beyond the basic correctness ones.

Covers: randomized (IND-CPA-style) encryption, that the wrong key does not
decrypt, additive depth, the measured multiplicative depth of the leveled
scheme, and a bulk NTT-vs-naive check.
"""

import random
import unittest

from oblivion.params import DEFAULT
from oblivion import rlwe, ring, ntt, encoding


N = DEFAULT.n
T = DEFAULT.t


class TestProperties(unittest.TestCase):
    def test_encryption_is_randomized(self):
        rng = random.Random(1)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        m = [7] * N
        c1 = rlwe.encrypt(DEFAULT, pk, m, rng)
        c2 = rlwe.encrypt(DEFAULT, pk, m, rng)
        self.assertNotEqual(c1, c2)                                  # fresh randomness
        self.assertEqual(rlwe.decrypt(DEFAULT, sk, c1), m)
        self.assertEqual(rlwe.decrypt(DEFAULT, sk, c2), m)           # both still valid

    def test_wrong_key_does_not_decrypt(self):
        rng = random.Random(2)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        _, sk_other = rlwe.keygen(DEFAULT, random.Random(999))
        m = [42] + [0] * (N - 1)
        ct = rlwe.encrypt(DEFAULT, pk, m, rng)
        self.assertNotEqual(rlwe.decrypt(DEFAULT, sk_other, ct), m)

    def test_edge_messages(self):
        rng = random.Random(3)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        for m in ([0] * N, [T - 1] * N, [(i % 2) * (T - 1) for i in range(N)]):
            self.assertEqual(rlwe.decrypt(DEFAULT, sk, rlwe.encrypt(DEFAULT, pk, m, rng)), m)

    def test_additive_depth(self):
        # Many additions stay correct (noise grows only linearly).
        rng = random.Random(4)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        msgs = [[rng.randrange(T) for _ in range(N)] for _ in range(200)]
        acc = None
        for m in msgs:
            c = rlwe.encrypt(DEFAULT, pk, m, rng)
            acc = c if acc is None else rlwe.add(acc, c, DEFAULT)
        expected = [sum(col) % T for col in zip(*msgs)]
        self.assertEqual(rlwe.decrypt(DEFAULT, sk, acc), expected)

    def test_multiplicative_depth_at_least_two(self):
        # Leveled scheme: at least two chained multiplications must be exact.
        rng = random.Random(5)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)
        ct = rlwe.encrypt(DEFAULT, pk, encoding.encode_int(5, DEFAULT), rng)
        for _ in range(2):
            one = rlwe.encrypt(DEFAULT, pk, encoding.encode_int(1, DEFAULT), rng)
            ct = rlwe.multiply(DEFAULT, ct, one, rlk)
            self.assertEqual(encoding.decode_int(rlwe.decrypt(DEFAULT, sk, ct), DEFAULT), 5)

    def test_ntt_matches_naive_bulk(self):
        Q = DEFAULT.q
        rng = random.Random(6)
        for _ in range(40):
            a = [rng.randrange(Q) for _ in range(N)]
            b = [rng.randrange(Q) for _ in range(N)]
            self.assertEqual(ntt.poly_mul_ntt(a, b), ring.poly_mul(a, b, Q, N))


if __name__ == "__main__":
    unittest.main()
