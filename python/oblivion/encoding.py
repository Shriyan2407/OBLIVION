"""Encode Python integers into plaintext polynomials and back.

Plaintext lives in R_t = Z_t[X]/(X^n+1): a list of n coefficients in [0, t).
Two simple encodings:

  * a single integer in the constant coefficient (encode_int), and
  * a vector of integers across the first coefficients (encode_vector),

which is what the private-aggregation demo uses -- adding two such plaintexts
adds the vectors coefficient-wise.

decode_signed re-centers coefficients into (-t/2, t/2] so that small negative
results (and subtractions) read naturally instead of wrapping near t.
"""

from .params import Params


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
