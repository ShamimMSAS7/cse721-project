"""
task2_ecc.py
Pure-Python ECC 128-bit (secp128r1) ElGamal point encryption:
  C1 = kG,  C2 = M + kQ,  M = C2 - dC1
"""

import random
import re
import time
from utils.prime_utils import miller_rabin_test

CURVE_NAME = "secp128r1"
P = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF
A = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFC
B = 0xE87579C11079F43DD824993C2CEE5ED3
GX = 0x161FF7528B899B2D0C28607CA52C5B86
GY = 0xCF5AC8395BAFEB13C02DA292DDED7A83
N = 0xFFFFFFFE0000000075A30D1B9038A115
G = (GX, GY)
EMBED_BLOCK_BYTES = 14


def check_non_singularity() -> dict:
    term_a = (4 * pow(A, 3, P)) % P
    term_b = (27 * pow(B, 2, P)) % P
    val = (term_a + term_b) % P
    ok = val != 0
    return {
        "curve": CURVE_NAME,
        "p": str(P),
        "a": str(A),
        "b": str(B),
        "term4a3ModP": str(term_a),
        "term27b2ModP": str(term_b),
        "value": str(val),
        "valueHex": hex(val),
        "isNonSingular": ok,
        "verdict": "Non-Singular (PASS)" if ok else "Singular (FAIL)",
    }


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = ((3 * x1 * x1 + A) * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _scalar_mul(k: int, pt):
    result = None
    addend = pt
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _sqrt_mod_p(rhs: int):
    rhs %= P
    if rhs == 0:
        return 0
    if pow(rhs, (P - 1) // 2, P) != 1:
        return None
    if P % 4 == 3:
        return pow(rhs, (P + 1) // 4, P)

    q, s = P - 1, 0
    while (q & 1) == 0:
        q >>= 1
        s += 1
    z = 2
    while pow(z, (P - 1) // 2, P) != P - 1:
        z += 1
    c, x, t, m = pow(z, q, P), pow(rhs, (q + 1) // 2, P), pow(rhs, q, P), s
    while t != 1:
        i, temp = 1, pow(t, 2, P)
        while temp != 1:
            temp = pow(temp, 2, P)
            i += 1
        b = pow(c, 1 << (m - i - 1), P)
        x, t, c, m = (x * b) % P, (t * b * b) % P, (b * b) % P, i
    return x


def _embed_bytes_to_point(block: bytes):
    base_x = int.from_bytes(block, "big") << 8
    for pad in range(256):
        x = base_x + pad
        if x >= P:
            break
        y = _sqrt_mod_p((pow(x, 3, P) + A * x + B) % P)
        if y is not None:
            return (x, y)
    raise ValueError("Failed to embed block onto curve.")


def ecc_generate_keys(mr_rounds: int = 5) -> dict:
    d = random.SystemRandom().randrange(1, N)
    qx, qy = _scalar_mul(d, G)
    return {
        "curve": CURVE_NAME,
        "p": str(P),
        "a": str(A),
        "b": str(B),
        "fieldPBits": P.bit_length(),
        "keySizeBits": N.bit_length(),
        "privateD": str(d),
        "privateDBits": d.bit_length(),
        "publicQx": str(qx),
        "publicQy": str(qy),
        "publicQBits": qx.bit_length() + qy.bit_length(),
        "primeTraces": [miller_rabin_test(P, mr_rounds, f"ECC {CURVE_NAME} Field Prime p")],
        "nonSingularity": check_non_singularity(),
    }


def _encrypt_bytes(raw: bytes, ecc_keys: dict) -> str:
    q_pt = (int(ecc_keys["publicQx"]), int(ecc_keys["publicQy"]))
    rng = random.SystemRandom()
    blocks = []
    for idx, off in enumerate(range(0, len(raw), EMBED_BLOCK_BYTES), start=1):
        chunk = raw[off : off + EMBED_BLOCK_BYTES]
        m_pt = _embed_bytes_to_point(chunk)
        k = rng.randrange(1, N)
        c1 = _scalar_mul(k, G)
        c2 = _point_add(m_pt, _scalar_mul(k, q_pt))
        blocks.append(f"Block {idx} (len = {len(chunk)})\nC1.x = {c1[0]}\nC1.y = {c1[1]}\nC2.x = {c2[0]}\nC2.y = {c2[1]}")
    return "\n\n".join(blocks)


def _decrypt_bytes(ciphertext: str, ecc_keys: dict) -> bytes:
    d = int(ecc_keys["privateD"])
    pattern = re.compile(
        r"Block\s+\d+\s*\(len\s*=\s*(\d+)\)\s*C1\.x\s*=\s*(\d+)\s*C1\.y\s*=\s*(\d+)\s*C2\.x\s*=\s*(\d+)\s*C2\.y\s*=\s*(\d+)",
        re.IGNORECASE,
    )
    matches = pattern.findall(ciphertext)
    if not matches:
        raise ValueError("Invalid ECC ciphertext format.")
    out = bytearray()
    for orig_len, c1x, c1y, c2x, c2y in matches:
        s_pt = _scalar_mul(d, (int(c1x), int(c1y)))
        m_pt = _point_add((int(c2x), int(c2y)), (s_pt[0], (-s_pt[1]) % P))
        out.extend((m_pt[0] >> 8).to_bytes(int(orig_len), "big"))
    return bytes(out)


def ecc_encrypt_message(plaintext: str, ecc_keys: dict) -> str:
    return _encrypt_bytes(plaintext.encode("utf-8"), ecc_keys)


def ecc_decrypt_message(ciphertext: str, ecc_keys: dict) -> str:
    return _decrypt_bytes(ciphertext, ecc_keys).decode("utf-8")


def ecc_measure(raw: bytes, ecc_keys: dict, runs: int = 3) -> dict:
    t0 = time.perf_counter()
    for _ in range(runs):
        ct = _encrypt_bytes(raw, ecc_keys)
    enc_ms = (time.perf_counter() - t0) * 1000 / runs

    t0 = time.perf_counter()
    for _ in range(runs):
        pt = _decrypt_bytes(ct, ecc_keys)
    dec_ms = (time.perf_counter() - t0) * 1000 / runs

    return {
        "ciphertext": ct,
        "ciphertextBytes": len(ct.encode("utf-8")),
        "decrypted": pt.decode("utf-8", errors="replace"),
        "encMs": round(enc_ms, 4),
        "decMs": round(dec_ms, 4),
        "totalMs": round(enc_ms + dec_ms, 4),
    }


def compare_rsa_ecc_scaled(rsa_keys: dict, ecc_keys: dict, rsa_measure_fn, plaintext: str | None = None) -> dict:
    sizes, runs = [64, 256, 512], 2
    used = plaintext if (plaintext and plaintext.strip()) else "CSE721 asymmetric comparison sample text. "
    base = used.encode("utf-8")
    results = []
    for size in sizes:
        buf = (base * ((size // len(base)) + 1))[:size]
        r_res = rsa_measure_fn(buf, rsa_keys, runs=runs)
        e_res = ecc_measure(buf, ecc_keys, runs=runs)
        results.append({
            "sizeBytes": size,
            "rsaEncMs": r_res["encMs"],
            "rsaDecMs": r_res["decMs"],
            "rsaTotalMs": r_res["totalMs"],
            "eccEncMs": e_res["encMs"],
            "eccDecMs": e_res["decMs"],
            "eccTotalMs": e_res["totalMs"],
        })
    return {"randomText": used, "baseSizeBytes": len(base), "runs": runs, "results": results}
