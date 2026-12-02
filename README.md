# OBLIVION

A from-scratch, educational implementation of **leveled homomorphic
encryption** (BFV-style, built on Ring-LWE) — encryption that lets a server
**compute on data it cannot read**. The server stays *oblivious* to the
underlying values; only the holder of the secret key ever sees plaintext.

> **Status:** in development. Educational project. **Not** hardened against
> side-channel (timing) attacks, and parameters are chosen for clarity, not
> certified security levels. Do not use for production.

## Why this exists

Today a service must choose between *collecting* your data (a surveillance /
breach risk) or staying *blind* and learning nothing. Homomorphic encryption
breaks that trade-off: you send data **encrypted**, the server computes on the
ciphertext, and hands back an encrypted result only you can open. The server
never sees a single plaintext value.

OBLIVION builds this from the math up — the same lattice world as a
post-quantum KEM, now used for computation instead of key exchange:

- **Python** — the readable reference implementation. Reads close to the math.
- **Rust** — (later) the performance half for the speed-critical polynomial
  and NTT arithmetic.

The end goal is a working **leveled** scheme (add *and* a bounded number of
multiplies, no bootstrapping) plus a phone/web demo of *private aggregation*:
many users contribute encrypted numbers, the server computes the total, and is
provably unable to see any individual contribution.

## The math, in one paragraph

Everything lives in the ring `R_q = Z_q[X] / (X^n + 1)`. A secret key `s` is a
small polynomial. A ciphertext is a pair `(c0, c1)` of ring elements whose
secret combination `c0 + c1·s` equals `delta·m + noise`, where `m` is the
plaintext, `delta = ⌊q/t⌋` scales it into the high bits, and `noise` is small.
Decryption divides by `delta` and rounds the noise away. Because `c0 + c1·s` is
linear in `s`, **adding two ciphertexts adds their plaintexts** — that is
homomorphic addition, for free. Multiplication is harder (it grows the
ciphertext and needs *relinearization*) and is the next stage.

## Layout

```
OBLIVION/
└── python/
    ├── oblivion/      # params, ring arithmetic, sampling, rlwe (add done; mul to come)
    └── tests/         # unit tests
```

## Running it

Python tests (from `python/`):

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- [x] Project skeleton
- [x] Ring arithmetic in R_q (negacyclic, naive reference multiply)
- [x] RLWE keygen + public-key encryption + decryption (BFV-style)
- [x] Homomorphic addition  (`Dec(E(a) + E(b)) == a + b`)
- [ ] Homomorphic multiplication + relinearization  ← *the hard core*
- [ ] NTT speedup + batching (CRT slot packing)
- [ ] Noise-budget analysis + honest parameter selection
- [ ] App: private-aggregation web demo (runs on a phone)
- [ ] (stretch) differential privacy on the output + threshold decryption
- [ ] (research stretch) a bootstrapping experiment

## Correctness strategy

Each layer is checked against a transparent reference: the NTT multiply (later)
against the naive multiply; encryption against a decryption round-trip across
many random keys and messages; homomorphic operations against the same
operation done in the clear. "Encrypt → compute on ciphertext → decrypt equals
compute-in-the-clear" is the claim that earns trust.

## References

- Fan & Vercauteren, *Somewhat Practical Fully Homomorphic Encryption* (BFV), 2012.
- Regev, *On Lattices, Learning with Errors, ...* (the LWE problem), 2005.
