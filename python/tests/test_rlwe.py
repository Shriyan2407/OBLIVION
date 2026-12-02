"""Tests for RLWE encryption and homomorphic addition.

The headline property: encrypting, operating on ciphertexts, then decrypting
gives the same answer as doing the operation in the clear.
"""

import random
import unittest

from oblivion.params import DEFAULT
from oblivion import rlwe


N = DEFAULT.n
T = DEFAULT.t


def _rand_msg(rng: random.Random) -> list[int]:
    return [rng.randrange(T) for _ in range(N)]


class TestRLWE(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        for seed in range(10):
            rng = random.Random(seed)
            pk, sk = rlwe.keygen(DEFAULT, rng)
            m = _rand_msg(rng)
            ct = rlwe.encrypt(DEFAULT, pk, m, rng)
            self.assertEqual(rlwe.decrypt(DEFAULT, sk, ct), m)

    def test_decrypt_is_not_plaintext_in_the_open(self):
        # Sanity: the raw ciphertext must not equal the plaintext.
        rng = random.Random(42)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        m = _rand_msg(rng)
        c0, c1 = rlwe.encrypt(DEFAULT, pk, m, rng)
        self.assertNotEqual(c0, m)

    def test_homomorphic_add(self):
        for seed in range(10):
            rng = random.Random(100 + seed)
            pk, sk = rlwe.keygen(DEFAULT, rng)
            m1 = _rand_msg(rng)
            m2 = _rand_msg(rng)
            ct1 = rlwe.encrypt(DEFAULT, pk, m1, rng)
            ct2 = rlwe.encrypt(DEFAULT, pk, m2, rng)
            ct_sum = rlwe.add(ct1, ct2, DEFAULT)
            expected = [(a + b) % T for a, b in zip(m1, m2)]
            self.assertEqual(rlwe.decrypt(DEFAULT, sk, ct_sum), expected)

    def test_add_many_stays_correct(self):
        # Aggregate several encrypted messages -- the private-sum use case.
        rng = random.Random(7)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        msgs = [_rand_msg(rng) for _ in range(8)]
        cts = [rlwe.encrypt(DEFAULT, pk, m, rng) for m in msgs]
        acc = cts[0]
        for ct in cts[1:]:
            acc = rlwe.add(acc, ct, DEFAULT)
        expected = [sum(col) % T for col in zip(*msgs)]
        self.assertEqual(rlwe.decrypt(DEFAULT, sk, acc), expected)

    def test_wrong_length_raises(self):
        rng = random.Random(0)
        pk, sk = rlwe.keygen(DEFAULT, rng)
        with self.assertRaises(ValueError):
            rlwe.encrypt(DEFAULT, pk, [0, 1, 2], rng)


if __name__ == "__main__":
    unittest.main()
