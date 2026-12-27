"""
task1_aes_des.py
AES-128 (cryptography) and Single DES 56-bit (pyDes) with PKCS padding.
"""

import time
import pyDes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from utils.random_utils import generate_random_key, generate_random_text


def _pkcs7_pad(data: bytes, block_size_bytes: int) -> bytes:
    padder = padding.PKCS7(block_size_bytes * 8).padder()
    return padder.update(data) + padder.finalize()


def _pkcs7_unpad(data: bytes, block_size_bytes: int) -> bytes:
    unpadder = padding.PKCS7(block_size_bytes * 8).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def _expand_des_key_56_to_64(key7: bytes) -> bytes:
    """Expand a 7-byte (56-bit) DES key into 8 bytes with odd parity bits."""
    bits = "".join(f"{b:08b}" for b in key7)
    out = bytearray()
    for i in range(0, 56, 7):
        chunk = bits[i : i + 7]
        parity = "1" if chunk.count("1") % 2 == 0 else "0"
        out.append(int(chunk + parity, 2))
    return bytes(out)


def generate_symmetric_keys() -> dict:
    return {
        "aesKeyHex": generate_random_key(16).hex(),  # 128-bit
        "desKeyHex": generate_random_key(7).hex(),   # 56-bit
    }


def _aes_encrypt(data: bytes, key: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(_pkcs7_pad(data, 16)) + enc.finalize()


def _aes_decrypt(ct: bytes, key: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return _pkcs7_unpad(dec.update(ct) + dec.finalize(), 16)


def _des_encrypt(data: bytes, key64: bytes) -> bytes:
    return pyDes.des(key64, pyDes.ECB, padmode=pyDes.PAD_PKCS5).encrypt(data)


def _des_decrypt(ct: bytes, key64: bytes) -> bytes:
    return pyDes.des(key64, pyDes.ECB, padmode=pyDes.PAD_PKCS5).decrypt(ct)


def aes_encrypt_message(plaintext: str, key_hex: str) -> str:
    return _aes_encrypt(plaintext.encode("utf-8"), bytes.fromhex(key_hex)).hex()


def aes_decrypt_message(ciphertext_hex: str, key_hex: str) -> str:
    return _aes_decrypt(bytes.fromhex(ciphertext_hex.strip()), bytes.fromhex(key_hex)).decode("utf-8")


def des_encrypt_message(plaintext: str, key_hex: str) -> str:
    key64 = _expand_des_key_56_to_64(bytes.fromhex(key_hex))
    return _des_encrypt(plaintext.encode("utf-8"), key64).hex()


def des_decrypt_message(ciphertext_hex: str, key_hex: str) -> str:
    key64 = _expand_des_key_56_to_64(bytes.fromhex(key_hex))
    return _des_decrypt(bytes.fromhex(ciphertext_hex.strip()), key64).decode("utf-8")


def _measure_pair(data: bytes, aes_key: bytes, des_key64: bytes, runs: int = 5) -> dict:
    t0 = time.perf_counter()
    for _ in range(runs):
        aes_ct = _aes_encrypt(data, aes_key)
    aes_enc_ms = (time.perf_counter() - t0) * 1000 / runs

    t0 = time.perf_counter()
    for _ in range(runs):
        aes_pt = _aes_decrypt(aes_ct, aes_key)
    aes_dec_ms = (time.perf_counter() - t0) * 1000 / runs

    t0 = time.perf_counter()
    for _ in range(runs):
        des_ct = _des_encrypt(data, des_key64)
    des_enc_ms = (time.perf_counter() - t0) * 1000 / runs

    t0 = time.perf_counter()
    for _ in range(runs):
        des_pt = _des_decrypt(des_ct, des_key64)
    des_dec_ms = (time.perf_counter() - t0) * 1000 / runs

    return {
        "sizeBytes": len(data),
        "aesPaddedSizeBytes": len(aes_ct),
        "aesCiphertextHex": aes_ct.hex(),
        "aesDecrypted": aes_pt.decode("utf-8", errors="replace"),
        "aesEncMs": round(aes_enc_ms, 4),
        "aesDecMs": round(aes_dec_ms, 4),
        "aesTotalMs": round(aes_enc_ms + aes_dec_ms, 4),
        "desPaddedSizeBytes": len(des_ct),
        "desCiphertextHex": des_ct.hex(),
        "desDecrypted": des_pt.decode("utf-8", errors="replace"),
        "desEncMs": round(des_enc_ms, 4),
        "desDecMs": round(des_dec_ms, 4),
        "desTotalMs": round(des_enc_ms + des_dec_ms, 4),
    }


def compare_original_aes_des(plaintext: str, aes_key_hex: str, des_key_hex: str, runs: int = 5) -> dict:
    aes_key = bytes.fromhex(aes_key_hex)
    des_key64 = _expand_des_key_56_to_64(bytes.fromhex(des_key_hex))
    return {"original": _measure_pair(plaintext.encode("utf-8"), aes_key, des_key64, runs), "runs": runs}


def compare_random_aes_des(aes_key_hex: str, des_key_hex: str, plaintext: str | None = None, runs: int = 5) -> dict:
    target_sizes = [64, 512, 4096]
    aes_key = bytes.fromhex(aes_key_hex)
    des_key64 = _expand_des_key_56_to_64(bytes.fromhex(des_key_hex))
    used_text = plaintext if (plaintext and plaintext.strip()) else generate_random_text(32)
    base_bytes = used_text.encode("utf-8")

    results = []
    for size in target_sizes:
        buf = (base_bytes * ((size // len(base_bytes)) + 1))[:size]
        res = _measure_pair(buf, aes_key, des_key64, runs)
        results.append({
            "sizeBytes": res["sizeBytes"],
            "aesEncMs": res["aesEncMs"],
            "aesDecMs": res["aesDecMs"],
            "aesTotalMs": res["aesTotalMs"],
            "desEncMs": res["desEncMs"],
            "desDecMs": res["desDecMs"],
            "desTotalMs": res["desTotalMs"],
        })

    return {"randomText": used_text, "baseSizeBytes": len(base_bytes), "results": results, "runs": runs}
