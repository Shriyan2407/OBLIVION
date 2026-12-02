"""Random ring elements for RLWE.

Three distributions, all reduced into [0, q):

  sample_uniform  - a uniformly random ring element (the public 'a').
  sample_ternary  - coefficients in {-1, 0, 1}; used for the secret key and the
                    ephemeral 'u' in encryption. Small, so the noise stays small.
  sample_error    - a centered binomial, giving small values clustered near 0.
                    This is the LWE 'noise' that makes recovering the secret hard.

A `random.Random` instance is threaded through every function so that tests are
reproducible (same seed in, same keys and ciphertexts out). This is NOT a
cryptographically secure RNG; a real deployment would use a CSPRNG.
"""

import random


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
