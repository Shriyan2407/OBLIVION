"""Compute on encrypted numbers: both addition and multiplication.

Shows the full leveled-FHE engine: a server evaluates an arithmetic
expression on ciphertexts and returns an encrypted result, without ever
seeing the inputs. Here it evaluates a small weighted sum

      result = w1*x1 + w2*x2 + w3*x3

entirely under encryption.

Run:  python examples/encrypted_compute.py
"""

import random

import _bootstrap  # noqa: F401
from oblivion.params import DEFAULT
from oblivion import rlwe, encoding


def main() -> None:
    rng = random.Random(7)
    pk, sk = rlwe.keygen(DEFAULT, rng)
    rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)

    def enc(v: int):
        return rlwe.encrypt(DEFAULT, pk, encoding.encode_int(v, DEFAULT), rng)

    # Private inputs and public weights.
    xs = [5, 3, 2]
    ws = [4, 7, 9]

    # Server evaluates w1*x1 + w2*x2 + w3*x3 on ciphertexts only.
    acc = None
    for w, x in zip(ws, xs):
        term = rlwe.multiply(DEFAULT, enc(w), enc(x), rlk)
        acc = term if acc is None else rlwe.add(acc, term, DEFAULT)

    result = encoding.decode_int(rlwe.decrypt(DEFAULT, sk, acc), DEFAULT)
    expected = sum(w * x for w, x in zip(ws, xs)) % DEFAULT.t

    print("Weighted sum under encryption")
    print("   inputs  x :", xs)
    print("   weights w :", ws)
    print("   decrypted :", result)
    print("   expected  :", expected)
    print("   match     :", result == expected)


if __name__ == "__main__":
    main()
