"""
random_utils.py
Cryptographically secure random generators for keys, IVs, integers, and sample text.
"""

import secrets
import string


def generate_random_key(num_bytes: int) -> bytes:
    return secrets.token_bytes(num_bytes)


def generate_random_iv(num_bytes: int) -> bytes:
    return secrets.token_bytes(num_bytes)


def generate_random_int_in_range(low: int, high: int) -> int:
    if low > high:
        raise ValueError("low must be <= high")
    return low + secrets.randbelow(high - low + 1)


def generate_random_text(length: int = 48) -> str:
    alphabet = string.ascii_letters + string.digits + "_-"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_repeating_pattern_text(repeats: int = 4) -> str:
    block = "CSE721_BLOCK_16!"  # exact 16 bytes
    return block * max(1, repeats)
