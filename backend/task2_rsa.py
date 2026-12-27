"""
task2_rsa.py
Pure-Python RSA (~700-bit) implemented from scratch.
"""

import re
import time
from utils.math_utils import gcd, mod_inverse, mod_exp_repeated_squaring
from utils.prime_utils import find_verified_prime


def rsa_generate_keys(bits: int = 700, mr_rounds: int = 5) -> dict:
    half = bits // 2
    p, trace_p = find_verified_prime(half, mr_rounds, "RSA Prime p")
    q, trace_q = find_verified_prime(bits - half, mr_rounds, "RSA Prime q")
    while q == p:
        q, trace_q = find_verified_prime(bits - half, mr_rounds, "RSA Prime q")

    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1:
            e += 2
    d = mod_inverse(e, phi)

    return {
        "p": str(p),
        "q": str(q),
        "n": str(n),
        "e": str(e),
        "d": str(d),
        "keySizeBits": n.bit_length(),
        "pBits": p.bit_length(),
        "qBits": q.bit_length(),
        "eBits": e.bit_length(),
        "dBits": d.bit_length(),
        "primeTraces": [trace_p, trace_q],
    }


def rsa_encrypt_message(plaintext: str, keys: dict) -> str:
    n, e = int(keys["n"]), int(keys["e"])
    data = plaintext.encode("utf-8")
    max_chunk = max(1, (n.bit_length() - 1) // 8)
    blocks = []
    for idx, i in enumerate(range(0, len(data), max_chunk), start=1):
        chunk = data[i : i + max_chunk]
        c_int = mod_exp_repeated_squaring(int.from_bytes(chunk, "big"), e, n)
        blocks.append(f"Block {idx} (len = {len(chunk)} B)\nC = {hex(c_int)[2:]}")
    return "\n\n".join(blocks)


def rsa_decrypt_message(ciphertext_str: str, keys: dict) -> str:
    n, d = int(keys["n"]), int(keys["d"])
    pattern = re.compile(r"Block\s+\d+\s*\(\s*len\s*=\s*(\d+)\s*B\s*\)\s*\n\s*C\s*=\s*([0-9a-fA-F]+)")
    matches = list(pattern.finditer(ciphertext_str))
    if not matches:
        raise ValueError("Invalid RSA ciphertext format.")

    out = bytearray()
    for m in matches:
        orig_len = int(m.group(1))
        m_int = mod_exp_repeated_squaring(int(m.group(2), 16), d, n)
        out.extend(m_int.to_bytes(orig_len, "big"))
    return out.decode("utf-8")


def rsa_measure(data: bytes, keys: dict, runs: int = 3) -> dict:
    plaintext = data.decode("utf-8", errors="replace")
    t0 = time.perf_counter()
    for _ in range(runs):
        ct = rsa_encrypt_message(plaintext, keys)
    enc_ms = (time.perf_counter() - t0) * 1000 / runs

    t0 = time.perf_counter()
    for _ in range(runs):
        pt = rsa_decrypt_message(ct, keys)
    dec_ms = (time.perf_counter() - t0) * 1000 / runs

    return {
        "ciphertext": ct,
        "ciphertextBytes": len(ct.encode("utf-8")),
        "decrypted": pt,
        "encMs": round(enc_ms, 4),
        "decMs": round(dec_ms, 4),
        "totalMs": round(enc_ms + dec_ms, 4),
    }
