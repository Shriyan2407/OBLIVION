"""Micro-benchmark of the core operations (Python reference implementation).

Numbers are from the naive O(n^2) schoolbook ring multiply; the NTT stage
will speed up encrypt/decrypt/multiply substantially. Run:

    python examples/benchmark.py
"""

import random
import time

import _bootstrap  # noqa: F401
from oblivion.params import DEFAULT
from oblivion import rlwe, encoding


def _time(fn, repeats: int) -> float:
    start = time.perf_counter()
    for _ in range(repeats):
        fn()
    return (time.perf_counter() - start) / repeats * 1000.0  # ms


def main() -> None:
    rng = random.Random(0)
    pk, sk = rlwe.keygen(DEFAULT, rng)
    rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)
    m = encoding.encode_int(123, DEFAULT)
    ct = rlwe.encrypt(DEFAULT, pk, m, rng)
    ct2 = rlwe.encrypt(DEFAULT, pk, encoding.encode_int(45, DEFAULT), rng)

    print(f"Params: n={DEFAULT.n}, q~2^{DEFAULT.q.bit_length()}, t={DEFAULT.t}\n")
    rows = [
        ("keygen",        lambda: rlwe.keygen(DEFAULT, rng),            20),
        ("relin keygen",  lambda: rlwe.gen_relin_key(DEFAULT, sk, rng), 20),
        ("encrypt",       lambda: rlwe.encrypt(DEFAULT, pk, m, rng),    20),
        ("decrypt",       lambda: rlwe.decrypt(DEFAULT, sk, ct),        20),
        ("add",           lambda: rlwe.add(ct, ct2, DEFAULT),          100),
        ("multiply+relin", lambda: rlwe.multiply(DEFAULT, ct, ct2, rlk), 10),
    ]
    for name, fn, reps in rows:
        print(f"  {name:16s} {_time(fn, reps):8.2f} ms")


if __name__ == "__main__":
    main()
