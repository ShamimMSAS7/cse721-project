"""
task3_modes.py
AES-ECB, AES-CBC, AES-OFB built from single-block AES calls with CBC-MAC (key K2).
"""

import time
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from utils.random_utils import generate_random_iv, generate_random_key

MODE_INFO = {
    "ECB": ("Yes (PKCS#7)", "Weak: leaks duplicate block patterns"),
    "CBC": ("Yes (PKCS#7)", "Strong w/ random IV + MAC"),
    "OFB": ("No (Stream)", "Strong w/ unique IV + MAC"),
}


def _pad(data: bytes) -> bytes:
    p = padding.PKCS7(128).padder()
    return p.update(data) + p.finalize()


def _unpad(data: bytes) -> bytes:
    u = padding.PKCS7(128).unpadder()
    return u.update(data) + u.finalize()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _blocks(data: bytes) -> list[bytes]:
    return [data[i : i + 16] for i in range(0, len(data), 16)]


def _aes_enc_block(key: bytes, b16: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(b16) + e.finalize()


def _aes_dec_block(key: bytes, b16: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(b16) + d.finalize()


def generate_mode_keys() -> dict:
    return {
        "keyHex": generate_random_key(16).hex(),
        "macKeyHex": generate_random_key(16).hex(),
        "ivHex": generate_random_iv(16).hex(),
    }


def _ecb_enc(pt: bytes, key: bytes, _iv: bytes) -> bytes:
    return b"".join(_aes_enc_block(key, b) for b in _blocks(_pad(pt)))


def _ecb_dec(ct: bytes, key: bytes, _iv: bytes) -> bytes:
    return _unpad(b"".join(_aes_dec_block(key, b) for b in _blocks(ct)))


def _cbc_enc(pt: bytes, key: bytes, iv: bytes) -> bytes:
    out, prev = [], iv
    for b in _blocks(_pad(pt)):
        prev = _aes_enc_block(key, _xor(b, prev))
        out.append(prev)
    return b"".join(out)


def _cbc_dec(ct: bytes, key: bytes, iv: bytes) -> bytes:
    out, prev = [], iv
    for c in _blocks(ct):
        out.append(_xor(_aes_dec_block(key, c), prev))
        prev = c
    return _unpad(b"".join(out))


def _ofb_crypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    out, reg = [], iv
    for b in _blocks(data):
        reg = _aes_enc_block(key, reg)
        out.append(_xor(b, reg))
    return b"".join(out)


_DISPATCH = {
    "ECB": (_ecb_enc, _ecb_dec),
    "CBC": (_cbc_enc, _cbc_dec),
    "OFB": (_ofb_crypt, _ofb_crypt),
}


def compute_cbc_mac(data: bytes, mac_key: bytes, iv: bytes) -> str:
    prev = iv
    for b in _blocks(_pad(data)):
        prev = _aes_enc_block(mac_key, _xor(b, prev))
    return prev.hex()


def _count_duplicates(blocks_hex: list[str]) -> int:
    counts = {}
    for h in blocks_hex:
        counts[h] = counts.get(h, 0) + 1
    return sum(c for c in counts.values() if c > 1)


def decrypt_with_mode(mode: str, ct_hex: str, mac_hex: str, key_hex: str, mac_key_hex: str, iv_hex: str) -> dict:
    if mode not in _DISPATCH:
        raise ValueError(f"Unsupported mode: {mode}")
    key, mac_key, iv = bytes.fromhex(key_hex), bytes.fromhex(mac_key_hex), bytes.fromhex(iv_hex)
    ct = bytes.fromhex(ct_hex.strip())
    computed_mac = compute_cbc_mac(ct, mac_key, iv)
    mac_valid = bool(mac_hex and mac_hex.strip()) and computed_mac == mac_hex.strip().lower()

    try:
        plaintext = _DISPATCH[mode][1](ct, key, iv).decode("utf-8", errors="replace")
        error = None
    except Exception as exc:
        plaintext, error = "", f"Decryption error: {exc}"

    blocks_hex = [b.hex() for b in _blocks(ct)]
    return {
        "mode": mode,
        "plaintext": plaintext,
        "blocksHex": blocks_hex,
        "duplicateCount": _count_duplicates(blocks_hex),
        "computedMacHex": computed_mac,
        "macValid": mac_valid,
        "error": error,
    }


def compare_all_modes(plaintext: str, key_hex: str, mac_key_hex: str, iv_hex: str, runs: int = 5) -> dict:
    key, mac_key, iv = bytes.fromhex(key_hex), bytes.fromhex(mac_key_hex), bytes.fromhex(iv_hex)
    pt = plaintext.encode("utf-8")
    results = []

    for mode, (enc_fn, dec_fn) in _DISPATCH.items():
        t0 = time.perf_counter()
        for _ in range(runs):
            ct = enc_fn(pt, key, iv)
        enc_ms = (time.perf_counter() - t0) * 1000 / runs

        t0 = time.perf_counter()
        for _ in range(runs):
            mac_hex = compute_cbc_mac(ct, mac_key, iv)
        mac_ms = (time.perf_counter() - t0) * 1000 / runs

        t0 = time.perf_counter()
        for _ in range(runs):
            pt_out = dec_fn(ct, key, iv)
        dec_ms = (time.perf_counter() - t0) * 1000 / runs

        blocks_hex = [b.hex() for b in _blocks(ct)]
        pad_label, sec_label = MODE_INFO[mode]
        results.append({
            "mode": mode,
            "ciphertextHex": ct.hex(),
            "blocksHex": blocks_hex,
            "duplicateCount": _count_duplicates(blocks_hex),
            "macHex": mac_hex,
            "computedMacHex": mac_hex,
            "macValid": True,
            "decryptedPlaintext": pt_out.decode("utf-8", errors="replace"),
            "encMs": round(enc_ms, 4),
            "decMs": round(dec_ms, 4),
            "macMs": round(mac_ms, 4),
            "totalMs": round(enc_ms + dec_ms + mac_ms, 4),
            "padding": pad_label,
            "security": sec_label,
        })

    return {"inputBytes": len(pt), "runs": runs, "modes": results}


def flip_bit_in_hex(ct_hex: str, block_index: int = 0, bit_index: int = 0) -> str:
    data = bytearray(bytes.fromhex(ct_hex.strip()))
    byte_idx = block_index * 16 + (bit_index // 8)
    if 0 <= byte_idx < len(data):
        data[byte_idx] ^= 1 << (7 - (bit_index % 8))
    return bytes(data).hex()
