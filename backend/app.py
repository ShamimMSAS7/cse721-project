import os
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

from utils.random_utils import generate_random_text, generate_repeating_pattern_text
from task1_aes_des import (
    generate_symmetric_keys,
    aes_encrypt_message,
    aes_decrypt_message,
    des_encrypt_message,
    des_decrypt_message,
    compare_original_aes_des,
    compare_random_aes_des,
)
from task2_rsa import rsa_generate_keys, rsa_encrypt_message, rsa_decrypt_message, rsa_measure
from task2_ecc import (
    ecc_generate_keys,
    ecc_encrypt_message,
    ecc_decrypt_message,
    ecc_measure,
    compare_rsa_ecc_scaled,
)
from task3_modes import generate_mode_keys, decrypt_with_mode, compare_all_modes, flip_bit_in_hex
from bonus import break_substitution_cipher

FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")
CORS(app)

KEY_STORE = {
    "task1": None,
    "task2_rsa": None,
    "task2_ecc": None,
    "task3": None,
}


@app.route("/")
def serve_index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/api/random-text", methods=["GET"])
def api_random_text():
    kind = request.args.get("type", "random")
    if kind == "pattern":
        return jsonify({"text": generate_repeating_pattern_text(4)})
    length = int(request.args.get("length", 48))
    return jsonify({"text": generate_random_text(length)})


# -------------------- TASK 1: AES-128 & DES --------------------
@app.route("/api/task1/generate-key", methods=["POST"])
def api_task1_generate_key():
    KEY_STORE["task1"] = generate_symmetric_keys()
    return jsonify(KEY_STORE["task1"])


@app.route("/api/task1/encrypt", methods=["POST"])
def api_task1_encrypt():
    keys = KEY_STORE["task1"]
    if not keys:
        return jsonify({"error": "Generate key first."}), 400
    data = request.get_json(silent=True) or {}
    algo = data.get("algorithm", "AES").upper()
    plaintext = data.get("plaintext", "")
    if algo == "AES":
        ct = aes_encrypt_message(plaintext, keys["aesKeyHex"])
    elif algo == "DES":
        ct = des_encrypt_message(plaintext, keys["desKeyHex"])
    else:
        return jsonify({"error": f"Unsupported algorithm: {algo}"}), 400
    return jsonify({"ciphertextHex": ct})


@app.route("/api/task1/decrypt", methods=["POST"])
def api_task1_decrypt():
    keys = KEY_STORE["task1"]
    if not keys:
        return jsonify({"error": "Generate key first."}), 400
    data = request.get_json(silent=True) or {}
    algo = data.get("algorithm", "AES").upper()
    ct_hex = data.get("ciphertextHex", "")
    try:
        if algo == "AES":
            pt = aes_decrypt_message(ct_hex, keys["aesKeyHex"])
        elif algo == "DES":
            pt = des_decrypt_message(ct_hex, keys["desKeyHex"])
        else:
            return jsonify({"error": f"Unsupported algorithm: {algo}"}), 400
        return jsonify({"plaintext": pt})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/task1/compare", methods=["POST"])
def api_task1_compare():
    keys = KEY_STORE["task1"]
    if not keys:
        return jsonify({"error": "Generate key first."}), 400
    plaintext = (request.get_json(silent=True) or {}).get("plaintext", "")
    if not plaintext:
        return jsonify({"error": "Enter plaintext first."}), 400
    return jsonify(compare_original_aes_des(plaintext, keys["aesKeyHex"], keys["desKeyHex"]))


@app.route("/api/task1/compare-random", methods=["POST"])
def api_task1_compare_random():
    keys = KEY_STORE["task1"]
    if not keys:
        return jsonify({"error": "Generate key first."}), 400
    plaintext = (request.get_json(silent=True) or {}).get("plaintext")
    return jsonify(compare_random_aes_des(keys["aesKeyHex"], keys["desKeyHex"], plaintext=plaintext))


# -------------------- TASK 2: RSA & ECC --------------------
@app.route("/api/task2/generate-keys", methods=["POST"])
def api_task2_generate_keys():
    rsa_keys = rsa_generate_keys(bits=700, mr_rounds=5)
    ecc_keys = ecc_generate_keys(mr_rounds=5)
    KEY_STORE["task2_rsa"] = rsa_keys
    KEY_STORE["task2_ecc"] = ecc_keys
    return jsonify({
        "rsa": rsa_keys,
        "ecc": ecc_keys,
        "allPrimeTraces": rsa_keys["primeTraces"] + ecc_keys["primeTraces"],
    })


@app.route("/api/task2/encrypt", methods=["POST"])
def api_task2_encrypt():
    data = request.get_json(silent=True) or {}
    algo = data.get("algorithm", "RSA").upper()
    plaintext = data.get("plaintext", "")
    try:
        if algo == "RSA":
            if not KEY_STORE["task2_rsa"]:
                return jsonify({"error": "Generate keys first."}), 400
            ct = rsa_encrypt_message(plaintext, KEY_STORE["task2_rsa"])
        elif algo == "ECC":
            if not KEY_STORE["task2_ecc"]:
                return jsonify({"error": "Generate keys first."}), 400
            ct = ecc_encrypt_message(plaintext, KEY_STORE["task2_ecc"])
        else:
            return jsonify({"error": f"Unsupported algorithm: {algo}"}), 400
        return jsonify({"ciphertext": ct})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/task2/decrypt", methods=["POST"])
def api_task2_decrypt():
    data = request.get_json(silent=True) or {}
    algo = data.get("algorithm", "RSA").upper()
    ciphertext = data.get("ciphertext", "")
    try:
        if algo == "RSA":
            if not KEY_STORE["task2_rsa"]:
                return jsonify({"error": "Generate keys first."}), 400
            pt = rsa_decrypt_message(ciphertext, KEY_STORE["task2_rsa"])
        elif algo == "ECC":
            if not KEY_STORE["task2_ecc"]:
                return jsonify({"error": "Generate keys first."}), 400
            pt = ecc_decrypt_message(ciphertext, KEY_STORE["task2_ecc"])
        else:
            return jsonify({"error": f"Unsupported algorithm: {algo}"}), 400
        return jsonify({"plaintext": pt})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/task2/compare", methods=["POST"])
def api_task2_compare():
    if not KEY_STORE["task2_rsa"] or not KEY_STORE["task2_ecc"]:
        return jsonify({"error": "Generate keys first."}), 400
    plaintext = (request.get_json(silent=True) or {}).get("plaintext", "")
    if not plaintext:
        return jsonify({"error": "Enter plaintext first."}), 400
    raw = plaintext.encode("utf-8")
    runs = 3
    return jsonify({
        "inputBytes": len(raw),
        "runs": runs,
        "rsaKeySizeBits": KEY_STORE["task2_rsa"]["keySizeBits"],
        "eccKeySizeBits": KEY_STORE["task2_ecc"]["keySizeBits"],
        "rsa": rsa_measure(raw, KEY_STORE["task2_rsa"], runs=runs),
        "ecc": ecc_measure(raw, KEY_STORE["task2_ecc"], runs=runs),
    })


@app.route("/api/task2/compare-scaled", methods=["POST"])
def api_task2_compare_scaled():
    if not KEY_STORE["task2_rsa"] or not KEY_STORE["task2_ecc"]:
        return jsonify({"error": "Generate keys first."}), 400
    plaintext = (request.get_json(silent=True) or {}).get("plaintext")
    return jsonify(compare_rsa_ecc_scaled(KEY_STORE["task2_rsa"], KEY_STORE["task2_ecc"], rsa_measure, plaintext))


# -------------------- TASK 3: AES MODES --------------------
@app.route("/api/task3/generate-key", methods=["POST"])
def api_task3_generate_key():
    KEY_STORE["task3"] = generate_mode_keys()
    return jsonify(KEY_STORE["task3"])


@app.route("/api/task3/compare-all", methods=["POST"])
def api_task3_compare_all():
    keys = KEY_STORE["task3"]
    if not keys:
        return jsonify({"error": "Generate key first."}), 400
    plaintext = (request.get_json(silent=True) or {}).get("plaintext", "")
    if not plaintext:
        return jsonify({"error": "Enter plaintext first."}), 400
    return jsonify(compare_all_modes(plaintext, keys["keyHex"], keys["macKeyHex"], keys["ivHex"]))


@app.route("/api/task3/decrypt", methods=["POST"])
def api_task3_decrypt():
    keys = KEY_STORE["task3"]
    if not keys:
        return jsonify({"error": "Generate key first."}), 400
    data = request.get_json(silent=True) or {}
    try:
        return jsonify(decrypt_with_mode(
            data.get("mode", "CBC").upper(),
            data.get("ciphertextHex", ""),
            data.get("macHex", ""),
            keys["keyHex"],
            keys["macKeyHex"],
            keys["ivHex"],
        ))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/task3/flip-bit", methods=["POST"])
def api_task3_flip_bit():
    data = request.get_json(silent=True) or {}
    try:
        tampered = flip_bit_in_hex(
            data.get("ciphertextHex", ""),
            int(data.get("blockIndex", 0)),
            int(data.get("bitIndex", 0)),
        )
        return jsonify({"ciphertextHex": tampered})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


# -------------------- TASK 4: BONUS --------------------
@app.route("/api/bonus/break", methods=["POST"])
def api_bonus_break():
    data = request.get_json(silent=True) or {}
    try:
        return jsonify(break_substitution_cipher(
            data.get("ciphertext", ""),
            restarts=int(data.get("restarts", 12)),
        ))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
