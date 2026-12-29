"""OBLIVION, all in one file: a from-scratch leveled BFV homomorphic encryption scheme.

Author: Shriyan Bohra (github.com/Shriyan2407/OBLIVION, commit d364848).
This file joins the library modules (params, sampling, ring, encoding, ntt, rlwe)
in dependency order, unchanged apart from their imports, and adds a demo at the end.

Run it in VS Code with the Run button, or in a terminal:
    python oblivion_all_in_one.py

Needs Python 3.9 or newer. No packages to install.
Educational parameters only: NOT secure for real data.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass


# ==========================================================================
# params.py
# ==========================================================================
# Parameters for the BFV-style scheme.
#
# The ring is R_q = Z_q[X] / (X^n + 1). Three numbers define a parameter set:
#
#   n  - ring degree (a power of two); the number of coefficients.
#   q  - ciphertext modulus. Chosen here as an NTT-friendly prime
#        (q = 1 mod 2n) so the later NTT stage can reuse the same q.
#   t  - plaintext modulus. Plaintext coefficients live in [0, t).
#
# `delta = floor(q / t)` is the scaling factor that lifts a plaintext into the
# high-order bits of a ciphertext, leaving room underneath for the noise that
# every homomorphic operation adds.
@dataclass(frozen=True)
class Params:
    n: int
    q: int
    t: int

    @property
    def delta(self) -> int:
        """Scaling factor floor(q / t)."""
        return self.q // self.t


# Default educational parameter set.
#
# q = 1125899906844161 is a 51-bit prime with q = 1 (mod 2n), 2n = 512, so the
# later NTT stage can reuse it. The large modulus gives a big noise budget
# (delta ~ 2^43), which is what makes homomorphic *multiplication* decrypt
# correctly: a product roughly squares the ciphertext noise, so leveled FHE
# needs far more headroom than addition alone.
DEFAULT = Params(n=256, q=1125899906844161, t=256)


# ==========================================================================
# sampling.py
# ==========================================================================
# Random ring elements for RLWE.
#
# Three distributions, all reduced into [0, q):
#
#   sample_uniform  - a uniformly random ring element (the public 'a').
#   sample_ternary  - coefficients in {-1, 0, 1}; used for the secret key and the
#                     ephemeral 'u' in encryption. Small, so the noise stays small.
#   sample_error    - a centered binomial, giving small values clustered near 0.
#                     This is the LWE 'noise' that makes recovering the secret hard.
#
# A `random.Random` instance is threaded through every function so that tests are
# reproducible (same seed in, same keys and ciphertexts out). This is NOT a
# cryptographically secure RNG; a real deployment would use a CSPRNG.
def sample_uniform(n: int, q: int, rng: random.Random) -> list[int]:
    """Uniformly random element of R_q."""
    return [rng.randrange(q) for _ in range(n)]


def sample_ternary(n: int, q: int, rng: random.Random) -> list[int]:
    """Coefficients drawn uniformly from {-1, 0, 1}, reduced mod q."""
    return [rng.randint(-1, 1) % q for _ in range(n)]


def sample_error(n: int, q: int, rng: random.Random, eta: int = 2) -> list[int]:
    """Centered binomial noise: each coefficient is

        (sum of eta random bits) - (sum of eta random bits)

    giving a small integer in [-eta, eta] centered on 0, reduced mod q.
    """
    out = [0] * n
    for i in range(n):
        a = sum(rng.randint(0, 1) for _ in range(eta))
        b = sum(rng.randint(0, 1) for _ in range(eta))
        out[i] = (a - b) % q
    return out


# ==========================================================================
# ring.py
# ==========================================================================
# Polynomial arithmetic in R_q = Z_q[X] / (X^n + 1).
#
# A ring element is a list of n integer coefficients, each in [0, q), with index
# i holding the coefficient of X^i.
#
# Multiplication is the *naive* schoolbook method: O(n^2), slow, but transparently
# correct. It is the reference against which the fast NTT multiply (a later stage)
# will be checked. Because the ring reduces modulo X^n + 1 we have X^n = -1, so
# terms that wrap past degree n come back negated ("negacyclic").
def poly_zero(n: int) -> list[int]:
    """The zero element."""
    return [0] * n


def poly_add(a: list[int], b: list[int], q: int) -> list[int]:
    """Coefficient-wise addition mod q."""
    return [(x + y) % q for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int], q: int) -> list[int]:
    """Coefficient-wise subtraction mod q."""
    return [(x - y) % q for x, y in zip(a, b)]


def poly_mul(a: list[int], b: list[int], q: int, n: int) -> list[int]:
    """Schoolbook multiply in Z_q[X] / (X^n + 1).

    1. Full product into a buffer of length 2n.
    2. Fold the high half back with a sign flip, since X^n = -1.
    """
    prod = [0] * (2 * n)
    for i in range(n):
        ai = a[i]
        if ai == 0:
            continue
        for j in range(n):
            prod[i + j] = (prod[i + j] + ai * b[j]) % q

    out = [0] * n
    for i in range(n):
        out[i] = (prod[i] - prod[i + n]) % q
    return out


# ==========================================================================
# encoding.py
# ==========================================================================
# Encode Python integers into plaintext polynomials and back.
#
# Plaintext lives in R_t = Z_t[X]/(X^n+1): a list of n coefficients in [0, t).
# Two simple encodings:
#
#   * a single integer in the constant coefficient (encode_int), and
#   * a vector of integers across the first coefficients (encode_vector),
#
# which is what the private-aggregation demo uses -- adding two such plaintexts
# adds the vectors coefficient-wise.
#
# decode_signed re-centers coefficients into (-t/2, t/2] so that small negative
# results (and subtractions) read naturally instead of wrapping near t.
def encode_int(value: int, params: Params) -> list[int]:
    """Put a single integer in the constant coefficient."""
    p = [0] * params.n
    p[0] = value % params.t
    return p


def decode_int(m: list[int], params: Params) -> int:
    """Read back the constant coefficient (unsigned)."""
    return m[0] % params.t


def encode_vector(values: list[int], params: Params) -> list[int]:
    """Place a vector of integers into the low coefficients."""
    if len(values) > params.n:
        raise ValueError(f"at most {params.n} values, got {len(values)}")
    p = [0] * params.n
    for i, v in enumerate(values):
        p[i] = v % params.t
    return p


def decode_vector(m: list[int], params: Params, length: int | None = None) -> list[int]:
    """Read back the coefficients as a vector (unsigned)."""
    out = [v % params.t for v in m]
    return out[:length] if length is not None else out


def decode_signed(m: list[int], params: Params) -> list[int]:
    """Decode with coefficients centered into (-t/2, t/2]."""
    t = params.t
    h = t // 2
    return [(v % t) - t if (v % t) > h else (v % t) for v in m]


# ==========================================================================
# ntt.py
# ==========================================================================
# Number-Theoretic Transform for fast negacyclic multiplication in R_q.
#
# Naive multiply is O(n^2); the NTT turns it into O(n log n) by moving to a
# transformed domain where multiplication is coefficient-wise. Because our
# modulus satisfies q = 1 (mod 2n), the ring X^n + 1 splits completely, so we can
# use a full-length transform.
#
# Negacyclic trick: weighting coefficient i by psi^i (psi a primitive 2n-th root
# of unity, so psi^n = -1) turns the negacyclic convolution into an ordinary
# cyclic one. So the recipe is: weight -> forward NTT (root omega = psi^2) ->
# pointwise multiply -> inverse NTT -> un-weight.
#
# Correctness is proven in the tests: on random inputs,
#     poly_mul_ntt(a, b) == ring.poly_mul(a, b)   # equals the naive reference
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


# ==========================================================================
# rlwe.py
# ==========================================================================
# BFV-style RLWE: public-key encryption, decryption, and homomorphic add + multiply.
#
# Keys
# ----
#   secret key   s              (ternary, small)
#   public key   (p0, p1) with
#                  p1 = a                 (uniform random in R_q)
#                  p0 = -(a*s + e)  mod q  (e small error)
#
# Encrypt(m), where m is a plaintext with coefficients in [0, t)
# -------------------------------------------------------------
#   sample u (ternary), e1, e2 (small errors)
#       c0 = p0*u + e1 + delta*m   (mod q)
#       c1 = p1*u + e2             (mod q)
#
# Decrypt(c0, c1)
# ---------------
#       v = (c0 + c1*s) mod q        # equals delta*m + noise
#       m = round(t * v / q) mod t   # divide by delta, rounding the noise away
#
# Homomorphic addition
# ---------------------
#   c0 + c1*s is linear, so adding two ciphertexts adds their plaintexts (mod t).
#
# Homomorphic multiplication (the leveled-FHE core)
# -------------------------------------------------
#   Multiplying the *secret combinations* gives a quadratic in s:
#       (c0+c1 s)(c0'+c1' s) = r0 + r1 s + r2 s^2
#   so the product is a 3-term ciphertext (d0,d1,d2). Two subtleties:
#
#     1. Scaling. Each side carries a factor delta, so the product carries
#        delta^2. We rescale by t/q (~ 1/delta) and round, back to one delta.
#        This must be done over the *integers* (lift coefficients to the
#        centered range, multiply with NO modular reduction, then scale+round),
#        which is why Python big integers are ideal here.
#
#     2. Relinearization. The d2 * s^2 term must be folded back to a normal
#        2-term ciphertext using a relinearization key -- a masked encryption of
#        s^2 under a base-T decomposition that keeps the added noise small.
@dataclass
class PublicKey:
    p0: list[int]
    p1: list[int]


@dataclass
class SecretKey:
    s: list[int]


@dataclass
class RelinKey:
    key: list[tuple[list[int], list[int]]]
    base_bits: int
    l: int


# A ciphertext is a pair of ring elements (c0, c1).
Ciphertext = tuple[list[int], list[int]]


# --------------------------------------------------------------------------
# Key generation
# --------------------------------------------------------------------------

def keygen(params: Params, rng: random.Random) -> tuple[PublicKey, SecretKey]:
    """Generate a (public key, secret key) pair."""
    n, q = params.n, params.q
    s = sample_ternary(n, q, rng)
    a = sample_uniform(n, q, rng)
    e = sample_error(n, q, rng)

    a_s = poly_mul(a, s, q, n)
    p0 = poly_sub(poly_zero(n), poly_add(a_s, e, q), q)  # -(a*s + e)
    return PublicKey(p0=p0, p1=a), SecretKey(s=s)


def gen_relin_key(params: Params, sk: SecretKey, rng: random.Random,
                  base_bits: int = 16) -> RelinKey:
    """Relinearization key: a base-T decomposed masked encryption of s^2.

    For each digit position i, key[i] = (-(a_i*s + e_i) + T^i * s^2, a_i).
    Reconstructing sum_i digit_i * key[i] recovers d2 * s^2 plus small noise,
    which is exactly the term relinearization needs to cancel.
    """
    n, q = params.n, params.q
    s = sk.s
    s2 = poly_mul(s, s, q, n)                      # s^2 mod q
    l = (q.bit_length() + base_bits - 1) // base_bits

    key = []
    for i in range(l):
        a_i = sample_uniform(n, q, rng)
        e_i = sample_error(n, q, rng)
        Ti = pow(1 << base_bits, i, q)                  # T^i mod q
        a_s = poly_mul(a_i, s, q, n)
        neg = poly_sub(poly_zero(n), poly_add(a_s, e_i, q), q)
        Ti_s2 = [(Ti * c) % q for c in s2]
        b_i = poly_add(neg, Ti_s2, q)
        key.append((b_i, a_i))
    return RelinKey(key=key, base_bits=base_bits, l=l)


# --------------------------------------------------------------------------
# Encrypt / decrypt
# --------------------------------------------------------------------------

def encrypt(params: Params, pk: PublicKey, m: list[int], rng: random.Random) -> Ciphertext:
    """Encrypt a plaintext polynomial m (coefficients taken mod t)."""
    n, q, t = params.n, params.q, params.t
    if len(m) != n:
        raise ValueError(f"plaintext must have {n} coefficients, got {len(m)}")
    delta = params.delta

    u = sample_ternary(n, q, rng)
    e1 = sample_error(n, q, rng)
    e2 = sample_error(n, q, rng)

    scaled = [(delta * (mi % t)) % q for mi in m]              # delta * m
    c0 = poly_add(poly_add(poly_mul(pk.p0, u, q, n), e1, q), scaled, q)
    c1 = poly_add(poly_mul(pk.p1, u, q, n), e2, q)
    return (c0, c1)


def decrypt(params: Params, sk: SecretKey, ct: Ciphertext) -> list[int]:
    """Decrypt a ciphertext back to a plaintext with coefficients in [0, t)."""
    n, q, t = params.n, params.q, params.t
    c0, c1 = ct

    v = poly_add(c0, poly_mul(c1, sk.s, q, n), q)    # delta*m + noise
    return [((t * v[i] + q // 2) // q) % t for i in range(n)]  # round(t*v/q) mod t


# --------------------------------------------------------------------------
# Homomorphic addition
# --------------------------------------------------------------------------

def add(ct1: Ciphertext, ct2: Ciphertext, params: Params) -> Ciphertext:
    """Homomorphic addition: decrypts to the sum of the two plaintexts (mod t)."""
    q = params.q
    return (poly_add(ct1[0], ct2[0], q),
            poly_add(ct1[1], ct2[1], q))


# --------------------------------------------------------------------------
# Homomorphic multiplication + relinearization
# --------------------------------------------------------------------------

def _lift(p: list[int], q: int) -> list[int]:
    """Lift coefficients from [0, q) to the centered range (-q/2, q/2]."""
    h = q // 2
    return [c - q if c > h else c for c in p]


def _mul_int(a: list[int], b: list[int], n: int) -> list[int]:
    """Exact negacyclic multiply over the integers (NO modular reduction)."""
    prod = [0] * (2 * n)
    for i in range(n):
        ai = a[i]
        if ai == 0:
            continue
        for j in range(n):
            prod[i + j] += ai * b[j]
    return [prod[i] - prod[i + n] for i in range(n)]


def _add_int(a: list[int], b: list[int]) -> list[int]:
    """Integer coefficient-wise addition (no reduction)."""
    return [x + y for x, y in zip(a, b)]


def _scale_round(p: list[int], t: int, q: int) -> list[int]:
    """Coefficient-wise round(t * c / q) mod q, for possibly-negative c."""
    return [((2 * t * c + q) // (2 * q)) % q for c in p]


def _decompose(p: list[int], base_bits: int, l: int) -> list[list[int]]:
    """Base-T digit decomposition of a ring element into l small polynomials."""
    mask = (1 << base_bits) - 1
    return [[(c >> (i * base_bits)) & mask for c in p] for i in range(l)]


def relinearize(params: Params, ct3: tuple, rlk: RelinKey) -> Ciphertext:
    """Fold a 3-term ciphertext (d0, d1, d2) back to a normal (c0, c1)."""
    n, q = params.n, params.q
    d0, d1, d2 = ct3
    digits = _decompose(d2, rlk.base_bits, rlk.l)
    c0, c1 = list(d0), list(d1)
    for i in range(rlk.l):
        b_i, a_i = rlk.key[i]
        c0 = poly_add(c0, poly_mul(b_i, digits[i], q, n), q)
        c1 = poly_add(c1, poly_mul(a_i, digits[i], q, n), q)
    return (c0, c1)


def multiply(params: Params, ct1: Ciphertext, ct2: Ciphertext, rlk: RelinKey) -> Ciphertext:
    """Homomorphic multiplication: decrypts to the product of the plaintexts (mod t).

    Product is taken in the plaintext ring R_t = Z_t[X]/(X^n+1).
    """
    n, q, t = params.n, params.q, params.t
    c0, c1 = ct1
    d0, d1 = ct2
    A0, A1 = _lift(c0, q), _lift(c1, q)
    B0, B1 = _lift(d0, q), _lift(d1, q)

    r0 = _mul_int(A0, B0, n)
    r1 = _add_int(_mul_int(A0, B1, n), _mul_int(A1, B0, n))
    r2 = _mul_int(A1, B1, n)

    e0 = _scale_round(r0, t, q)   # round(t/q * .) back to a single delta factor
    e1 = _scale_round(r1, t, q)
    e2 = _scale_round(r2, t, q)
    return relinearize(params, (e0, e1, e2), rlk)


# ==========================================================================
# DEMO: run this file to see OBLIVION work
# ==========================================================================
P = DEFAULT  # n = 256, q = 2^50 + 1537 (51-bit prime), t = 256


def line(title: str) -> None:
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


def noise_bits(sk: SecretKey, ct: Ciphertext, expected: list[int]) -> float:
    """How big the hidden noise is, in bits. Decryption works while it stays
    below log2(delta / 2), about 41 bits. (Needs the secret key: demo only.)"""
    q, t, n = P.q, P.t, P.n
    v = poly_add(ct[0], poly_mul(ct[1], sk.s, q, n), q)
    worst = 0
    for i in range(n):
        e = (v[i] - P.delta * (expected[i] % t)) % q
        if e > q // 2:
            e -= q
        worst = max(worst, abs(e))
    return worst.bit_length()


def demo_private_aggregation() -> None:
    line("1. Private aggregation: the server adds numbers it cannot read")
    rng = random.Random(2024)
    pk, sk = keygen(P, rng)                       # analyst's keys
    users = {
        "user_1": [4, 1, 0, 2],
        "user_2": [3, 3, 1, 0],
        "user_3": [0, 2, 5, 1],
        "user_4": [2, 0, 1, 4],
        "user_5": [1, 4, 2, 2],
    }
    width = 4
    cts = {name: encrypt(P, pk, encode_vector(vec, P), rng) for name, vec in users.items()}
    print("What the server sees for user_1 (first 3 numbers of 256):")
    print("   ", cts["user_1"][0][:3], "...")
    total_ct = None
    for ct in cts.values():                      # server: add ciphertexts only
        total_ct = ct if total_ct is None else add(total_ct, ct, P)
    total = decode_vector(decrypt(P, sk, total_ct), P, width)
    true_total = [sum(col) % P.t for col in zip(*users.values())]
    print("Decrypted total :", total)
    print("True total      :", true_total)
    print("Match           :", total == true_total)


def demo_encrypted_compute() -> None:
    line("2. Multiply and add while locked: 4*5 + 7*3 + 9*2")
    rng = random.Random(7)
    pk, sk = keygen(P, rng)
    rlk = gen_relin_key(P, sk, rng)
    enc = lambda v: encrypt(P, pk, encode_int(v, P), rng)
    xs, ws = [5, 3, 2], [4, 7, 9]
    acc = None
    for w, x in zip(ws, xs):
        term = multiply(P, enc(w), enc(x), rlk)
        acc = term if acc is None else add(acc, term, P)
    result = decode_int(decrypt(P, sk, acc), P)
    expected = sum(w * x for w, x in zip(ws, xs)) % P.t
    print("Decrypted :", result)
    print("Expected  :", expected)
    print("Match     :", result == expected)


def demo_noise_and_depth() -> None:
    line("3. Noise budget: why only 2 multiplications work")
    rng = random.Random(3000)
    pk, sk = keygen(P, rng)
    rlk = gen_relin_key(P, sk, rng)
    limit = (P.delta // 2).bit_length() - 1
    msg = encode_int(5, P)
    ct = encrypt(P, pk, msg, rng)
    print(f"Decryption works while noise stays under about 2^{limit}.")
    print(f"  fresh ciphertext        noise ~2^{noise_bits(sk, ct, msg):2d}   decrypts to {decode_int(decrypt(P, sk, ct), P):3d}")
    for d in (1, 2, 3):
        ct = multiply(P, ct, encrypt(P, pk, encode_int(1, P), rng), rlk)   # x 1 keeps the value 5
        got = decode_int(decrypt(P, sk, ct), P)
        status = "OK" if got == 5 else "FAILED (noise too big)"
        print(f"  after {d} multiplication{'s' if d > 1 else ' '}  noise ~2^{noise_bits(sk, ct, msg):2d}   decrypts to {got:3d}  {status}")


def demo_ntt() -> None:
    line("4. The fast NTT multiply gives the same answer, much faster")
    rng = random.Random(1)
    a = sample_uniform(P.n, P.q, rng)
    b = sample_uniform(P.n, P.q, rng)
    same = poly_mul_ntt(a, b) == poly_mul(a, b, P.q, P.n)
    t0 = time.perf_counter()
    for _ in range(5):
        poly_mul(a, b, P.q, P.n)
    slow = (time.perf_counter() - t0) / 5 * 1000
    t0 = time.perf_counter()
    for _ in range(20):
        poly_mul_ntt(a, b)
    fast = (time.perf_counter() - t0) / 20 * 1000
    print(f"Same result : {same}")
    print(f"Schoolbook  : {slow:7.2f} ms per ring multiply")
    print(f"NTT         : {fast:7.2f} ms per ring multiply  ({slow / fast:.1f}x faster)")


def demo_benchmark() -> None:
    line("5. Benchmark of every operation")
    rng = random.Random(0)
    pk, sk = keygen(P, rng)
    rlk = gen_relin_key(P, sk, rng)
    m = encode_int(123, P)
    ct = encrypt(P, pk, m, rng)
    ct2 = encrypt(P, pk, encode_int(45, P), rng)

    def ms(fn, reps: int) -> float:
        t0 = time.perf_counter()
        for _ in range(reps):
            fn()
        return (time.perf_counter() - t0) / reps * 1000

    rows = [
        ("keygen", lambda: keygen(P, rng), 10),
        ("relin keygen", lambda: gen_relin_key(P, sk, rng), 5),
        ("encrypt", lambda: encrypt(P, pk, m, rng), 10),
        ("decrypt", lambda: decrypt(P, sk, ct), 10),
        ("add", lambda: add(ct, ct2, P), 100),
        ("multiply+relin", lambda: multiply(P, ct, ct2, rlk), 5),
    ]
    print(f"Params: n={P.n}, q is {P.q.bit_length()} bits, t={P.t}")
    for name, fn, reps in rows:
        print(f"  {name:16s} {ms(fn, reps):8.2f} ms")


if __name__ == "__main__":
    print("OBLIVION: leveled BFV homomorphic encryption (educational parameters)")
    demo_private_aggregation()
    demo_encrypted_compute()
    demo_noise_and_depth()
    demo_ntt()
    demo_benchmark()
    print("\nDone. Every 'Match' above should say True.")
