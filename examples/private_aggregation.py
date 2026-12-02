"""Private aggregation: a server computes a total it is never able to read.

The scenario OBLIVION is built for. An analyst holds the secret key. Several
users each hold a private vector (say, survey answers). They encrypt under the
analyst's PUBLIC key and send ciphertexts to an untrusted aggregator. The
aggregator sums the ciphertexts homomorphically -- it only ever touches
ciphertext -- and returns one encrypted total. Only the analyst can decrypt it,
and only the aggregate, never an individual.

Run:  python examples/private_aggregation.py
"""

import random

import _bootstrap  # noqa: F401  (adds ../python to sys.path)
from oblivion.params import DEFAULT
from oblivion import rlwe, encoding


def main() -> None:
    rng = random.Random(2024)

    # --- Analyst sets up keys. Only the analyst ever holds the secret key. ---
    pk, sk = rlwe.keygen(DEFAULT, rng)

    # --- Each user has a private vector of small numbers. ---
    users = {
        "user_1": [4, 1, 0, 2],
        "user_2": [3, 3, 1, 0],
        "user_3": [0, 2, 5, 1],
        "user_4": [2, 0, 1, 4],
        "user_5": [1, 4, 2, 2],
    }
    width = len(next(iter(users.values())))

    # --- Users encrypt. The aggregator receives only ciphertexts. ---
    ciphertexts = {
        name: rlwe.encrypt(DEFAULT, pk, encoding.encode_vector(vec, DEFAULT), rng)
        for name, vec in users.items()
    }

    # What the aggregator actually sees for one user (gibberish):
    sample = ciphertexts["user_1"][0][:6]
    print("Aggregator's view of user_1 (first 6 ciphertext coeffs):")
    print("   ", sample, "...\n")

    # --- Aggregator sums the ciphertexts. No secret key involved. ---
    acc = None
    for ct in ciphertexts.values():
        acc = ct if acc is None else rlwe.add(acc, ct, DEFAULT)

    # --- Analyst decrypts ONLY the total. ---
    total = encoding.decode_vector(rlwe.decrypt(DEFAULT, sk, acc), DEFAULT, width)

    # --- Check against the true sum (which the aggregator never learned). ---
    true_total = [sum(col) % DEFAULT.t for col in zip(*users.values())]

    print("Decrypted aggregate :", total)
    print("True aggregate      :", true_total)
    print("Match               :", total == true_total)
    print("\nThe aggregator computed the correct total without ever "
          "seeing any user's values.")


if __name__ == "__main__":
    main()
