"""
prime_utils.py
Miller-Rabin primality test with 4-step trace.
"""

import secrets
from utils.math_utils import mod_exp_repeated_squaring


def miller_rabin_test(n: int, rounds: int = 1, label: str = "Candidate") -> dict:
    if n < 2 or (n > 3 and n % 2 == 0):
        return {
            "label": label, "n": str(n), "bits": n.bit_length(),
            "k": 0, "m": "0", "isPrime": False,
            "verdict": "Composite", "trace": None,
        }
    if n in (2, 3):
        return {
            "label": label, "n": str(n), "bits": n.bit_length(),
            "k": 0, "m": str(n), "isPrime": True,
            "verdict": "Prime", "trace": None,
        }

    # Step 1: n - 1 = 2^k * m (m odd)
    m, k = n - 1, 0
    while m % 2 == 0:
        m //= 2
        k += 1

    first_trace = None
    is_prime = True

    for r in range(1, max(1, rounds) + 1):
        a = 2 + secrets.randbelow(n - 3)
        b = mod_exp_repeated_squaring(a, m, n)
        b_steps = []

        if b == 1:
            b_steps.append({"index": 0, "value": str(b), "note": "1 → stop"})
            verdict_msg = "b0 = 1 → Prime"
        elif b == n - 1:
            b_steps.append({"index": 0, "value": str(b), "note": "n - 1 → stop"})
            verdict_msg = "b0 = n - 1 → Prime"
        else:
            b_steps.append({"index": 0, "value": str(b), "note": "continue"})
            passed = False
            for i in range(1, k):
                b = (b * b) % n
                if b == n - 1:
                    b_steps.append({"index": i, "value": str(b), "note": "n - 1 → stop"})
                    passed = True
                    break
                if b == 1:
                    b_steps.append({"index": i, "value": str(b), "note": "1 → composite"})
                    break
                b_steps.append({"index": i, "value": str(b), "note": "continue"})
            verdict_msg = "Hit n - 1 → Prime" if passed else "No n - 1 found → Composite"
            if not passed:
                is_prime = False

        if r == 1:
            first_trace = {"baseA": str(a), "bSteps": b_steps, "result": verdict_msg}
        if not is_prime:
            if r != 1:
                first_trace["result"] = f"Composite (failed round {r})"
            break

    return {
        "label": label, "n": str(n), "bits": n.bit_length(),
        "k": k, "m": str(m), "isPrime": is_prime,
        "verdict": "Probably Prime" if is_prime else "Composite",
        "trace": first_trace,
    }


def find_verified_prime(bits: int, rounds: int = 5, label: str = "Prime") -> tuple[int, dict]:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        trace = miller_rabin_test(candidate, rounds, label)
        if trace["isPrime"]:
            return candidate, trace
