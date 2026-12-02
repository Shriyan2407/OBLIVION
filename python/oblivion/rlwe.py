"""BFV-style RLWE: public-key encryption, decryption, and homomorphic add + multiply.

Keys
----
  secret key   s              (ternary, small)
  public key   (p0, p1) with
                 p1 = a                 (uniform random in R_q)
                 p0 = -(a*s + e)  mod q  (e small error)

Encrypt(m), where m is a plaintext with coefficients in [0, t)
-------------------------------------------------------------
  sample u (ternary), e1, e2 (small errors)
      c0 = p0*u + e1 + delta*m   (mod q)
      c1 = p1*u + e2             (mod q)

Decrypt(c0, c1)
---------------
      v = (c0 + c1*s) mod q        # equals delta*m + noise
      m = round(t * v / q) mod t   # divide by delta, rounding the noise away

Homomorphic addition
---------------------
  c0 + c1*s is linear, so adding two ciphertexts adds their plaintexts (mod t).

Homomorphic multiplication (the leveled-FHE core)
-------------------------------------------------
  Multiplying the *secret combinations* gives a quadratic in s:
      (c0+c1 s)(c0'+c1' s) = r0 + r1 s + r2 s^2
  so the product is a 3-term ciphertext (d0,d1,d2). Two subtleties:

    1. Scaling. Each side carries a factor delta, so the product carries
       delta^2. We rescale by t/q (~ 1/delta) and round, back to one delta.
       This must be done over the *integers* (lift coefficients to the
       centered range, multiply with NO modular reduction, then scale+round),
       which is why Python big integers are ideal here.

    2. Relinearization. The d2 * s^2 term must be folded back to a normal
       2-term ciphertext using a relinearization key -- a masked encryption of
       s^2 under a base-T decomposition that keeps the added noise small.
"""

from dataclasses import dataclass
import random

from . import ring
from .params import Params
from .sampling import sample_uniform, sample_ternary, sample_error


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

    a_s = ring.poly_mul(a, s, q, n)
    p0 = ring.poly_sub(ring.poly_zero(n), ring.poly_add(a_s, e, q), q)  # -(a*s + e)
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
    s2 = ring.poly_mul(s, s, q, n)                      # s^2 mod q
    l = (q.bit_length() + base_bits - 1) // base_bits

    key = []
    for i in range(l):
        a_i = sample_uniform(n, q, rng)
        e_i = sample_error(n, q, rng)
        Ti = pow(1 << base_bits, i, q)                  # T^i mod q
        a_s = ring.poly_mul(a_i, s, q, n)
        neg = ring.poly_sub(ring.poly_zero(n), ring.poly_add(a_s, e_i, q), q)
        Ti_s2 = [(Ti * c) % q for c in s2]
        b_i = ring.poly_add(neg, Ti_s2, q)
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
    c0 = ring.poly_add(ring.poly_add(ring.poly_mul(pk.p0, u, q, n), e1, q), scaled, q)
    c1 = ring.poly_add(ring.poly_mul(pk.p1, u, q, n), e2, q)
    return (c0, c1)


def decrypt(params: Params, sk: SecretKey, ct: Ciphertext) -> list[int]:
    """Decrypt a ciphertext back to a plaintext with coefficients in [0, t)."""
    n, q, t = params.n, params.q, params.t
    c0, c1 = ct

    v = ring.poly_add(c0, ring.poly_mul(c1, sk.s, q, n), q)    # delta*m + noise
    return [((t * v[i] + q // 2) // q) % t for i in range(n)]  # round(t*v/q) mod t


# --------------------------------------------------------------------------
# Homomorphic addition
# --------------------------------------------------------------------------

def add(ct1: Ciphertext, ct2: Ciphertext, params: Params) -> Ciphertext:
    """Homomorphic addition: decrypts to the sum of the two plaintexts (mod t)."""
    q = params.q
    return (ring.poly_add(ct1[0], ct2[0], q),
            ring.poly_add(ct1[1], ct2[1], q))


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
        c0 = ring.poly_add(c0, ring.poly_mul(b_i, digits[i], q, n), q)
        c1 = ring.poly_add(c1, ring.poly_mul(a_i, digits[i], q, n), q)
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
