# OBLIVION

A from-scratch, educational implementation of **leveled homomorphic
encryption** (BFV-style, built on Ring-LWE) — encryption that lets a server
**compute on data it cannot read**. The server stays *oblivious* to the
underlying values; only the holder of the secret key ever sees plaintext.

> **Status:** working leveled scheme — encrypt, decrypt, homomorphic **add**
> and **multiply** all implemented from scratch and verified against plaintext
> arithmetic. Educational: **not** hardened against side-channel (timing)
> attacks, uses a non-cryptographic RNG for reproducibility, and parameters
> are chosen for clarity rather than a certified security level. Not for
> production.

## Why this exists

Today a service must choose between *collecting* your data (a surveillance /
breach risk) or staying *blind* and learning nothing. Homomorphic encryption
breaks that trade-off: you send data **encrypted**, the server computes on the
ciphertext, and hands back an encrypted result only you can open. The server
never sees a single plaintext value.

OBLIVION builds this from the math up — the same lattice world as a
post-quantum KEM, now used for computation instead of key exchange.

## What works today

```python
import random
from oblivion.params import DEFAULT
from oblivion import rlwe, encoding

rng = random.Random(0)
pk, sk = rlwe.keygen(DEFAULT, rng)
rlk = rlwe.gen_relin_key(DEFAULT, sk, rng)        # needed for multiplication

a = rlwe.encrypt(DEFAULT, pk, encoding.encode_int(6, DEFAULT), rng)
b = rlwe.encrypt(DEFAULT, pk, encoding.encode_int(7, DEFAULT), rng)

prod = rlwe.multiply(DEFAULT, a, b, rlk)          # compute on ciphertext
print(encoding.decode_int(rlwe.decrypt(DEFAULT, sk, prod), DEFAULT))   # -> 42
```

The server side only ever touches `a`, `b`, and `prod` — all ciphertext.

## The math, in one paragraph

Everything lives in the ring `R_q = Z_q[X] / (X^n + 1)`. A secret key `s` is a
small polynomial. A ciphertext is a pair `(c0, c1)` whose secret combination
`c0 + c1·s` equals `delta·m + noise`, where `m` is the plaintext,
`delta = ⌊q/t⌋` scales it into the high bits, and `noise` is small. Decryption
divides by `delta` and rounds the noise away. **Addition** works because that
combination is linear. **Multiplication** multiplies the combinations, giving a
quadratic in `s` (`r0 + r1·s + r2·s²`); we rescale by `t/q` over the integers
and *relinearize* the `s²` term back to a normal two-part ciphertext using a
key that encrypts `s²` under a base-`T` decomposition.

## Layout

```
OBLIVION/
├── python/
│   ├── oblivion/      # params, ring, sampling, rlwe (add + multiply), encoding
│   └── tests/         # unit tests (ring, encrypt/decrypt/add, multiply)
└── examples/          # runnable demos + benchmark
```

## Running it

Tests (from `python/`):

```bash
python -m unittest discover -s tests -v
```

Demos (from the repo root):

```bash
python examples/private_aggregation.py   # a server sums encrypted vectors it can't read
python examples/encrypted_compute.py     # a weighted sum evaluated entirely under encryption
python examples/benchmark.py             # timings of the core operations
```

## Benchmark

Python reference, naive O(n²) ring multiply, `n=256, q≈2^51, t=256`:

| operation        | time     |
|------------------|----------|
| keygen           | ~9 ms    |
| relin keygen     | ~51 ms   |
| encrypt          | ~20 ms   |
| decrypt          | ~8 ms    |
| add              | ~0.04 ms |
| multiply + relin | ~101 ms  |

The NTT stage (next) replaces the O(n²) multiply with an O(n log n) one and is
where these numbers, and the eventual Rust port, get their speedup.

## Tested behaviour

Verified by the suite (`test_properties.py`) and a stress probe: 300/300
encrypt→decrypt roundtrips on fresh keys; edge messages (all-zero, all-`t−1`);
randomized encryption (same plaintext → different ciphertexts); the wrong key
does not decrypt; additions stay exact to depth **1000**; 150/150 random
products match the plaintext ring; 200/200 NTT multiplies match the naive
reference.

**Multiplicative depth:** as a *leveled* scheme, the current parameters support
**2 chained multiplications** before the noise exceeds `delta/2` and
decryption fails. Deeper circuits need a larger `q` (parameter selection) or
bootstrapping — both tracked in the roadmap. This limit is measured, not
assumed.

## Roadmap

- [x] Project skeleton
- [x] Ring arithmetic in R_q (negacyclic, naive reference multiply)
- [x] RLWE keygen + public-key encryption + decryption (BFV-style)
- [x] Homomorphic addition  (`Dec(E(a) + E(b)) == a + b`)
- [x] Homomorphic multiplication + relinearization  (`Dec(E(a)·E(b)) == a·b`)
- [x] Integer/vector encoding + runnable demos + benchmark
- [x] NTT fast multiply — full negacyclic, verified against the naive reference
- [ ] Wire the NTT into encrypt / keygen / relinearize for the live speedup + batching (CRT slot packing)
- [ ] Noise-budget tracking + honest parameter / depth selection
- [ ] App: private-aggregation web demo (runs on a phone). *Note: a faithful
      demo must encrypt in the browser (client-side), so this is a real
      front-end crypto port, not a thin server wrapper — scoped deliberately.*
- [ ] (stretch) differential privacy on the output + threshold decryption
- [ ] (research stretch) a bootstrapping experiment
- [ ] Rust port of the hot path + Python-vs-Rust benchmark

## Correctness strategy

Every layer is checked against a transparent reference: homomorphic operations
against the same operation done in the clear (`Dec(op(E(a),E(b))) == op(a,b)`),
across constant and full random messages. The NTT multiply (later) will be
checked against the naive multiply. "Encrypt → compute on ciphertext → decrypt
equals compute-in-the-clear" is the claim that earns trust.

## References

- Fan & Vercauteren, *Somewhat Practical Fully Homomorphic Encryption* (BFV), 2012.
- Regev, *On Lattices, Learning with Errors, ...* (the LWE problem), 2005.
