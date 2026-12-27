"""One-Time Pad: XOR the message bytes with a random key of at least the same length.

Works on UTF-8 bytes, so any Unicode text is supported. Key and ciphertext are hex.
The key-reuse experiment shows why a pad must never be used twice:
c1 XOR c2 = (m1 XOR k) XOR (m2 XOR k) = m1 XOR m2, and the key is gone.
"""
import secrets

MAX_BYTES = 4096
MAX_REUSE_BYTES = 1024
MAX_CRIB_BYTES = 64


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _from_hex(value, what):
    cleaned = "".join(value.split())
    if not cleaned:
        raise ValueError(f"{what} is empty")
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError(f"{what} must be hex characters only (0-9, A-F), two per byte.")


def _printable(data):
    """Show bytes as text; anything that is not printable ASCII becomes a dot."""
    return "".join(chr(b) if 32 <= b < 127 else "\u00b7" for b in data)


def generate_key(length):
    if not 1 <= length <= MAX_BYTES:
        raise ValueError(f"Key length must be between 1 and {MAX_BYTES} bytes.")
    return {"key": secrets.token_bytes(length).hex().upper(), "bytes": length}


def encrypt(text, key_hex):
    data = text.encode("utf-8")
    if not data:
        raise ValueError("Text is empty")
    if len(data) > MAX_BYTES:
        raise ValueError(f"Text is too long (max {MAX_BYTES} bytes).")
    key = _from_hex(key_hex, "Key")
    if len(key) < len(data):
        raise ValueError(f"Key is too short: the message is {len(data)} bytes but the key has "
                         f"only {len(key)}. A one-time pad key must be at least as long as the message.")
    return {
        "ciphertext": xor(data, key).hex().upper(),
        "plain_hex": data.hex().upper(),
        "key_used": key[:len(data)].hex().upper(),
        "bytes": len(data),
    }


def decrypt(ciphertext_hex, key_hex):
    data = _from_hex(ciphertext_hex, "Ciphertext")
    key = _from_hex(key_hex, "Key")
    if len(key) < len(data):
        raise ValueError(f"Key is too short: the ciphertext is {len(data)} bytes but the key "
                         f"has only {len(key)}.")
    plain = xor(data, key)
    try:
        text, valid = plain.decode("utf-8"), True
    except UnicodeDecodeError:
        # with a one-time pad every key "decrypts" to something; here it is not text
        text, valid = plain.decode("utf-8", errors="replace"), False
    return {"text": text, "valid_utf8": valid, "plain_hex": plain.hex().upper(),
            "bytes": len(data)}


def key_reuse(m1, m2):
    b1, b2 = m1.encode("utf-8"), m2.encode("utf-8")
    if not b1 or not b2:
        raise ValueError("Both messages are needed.")
    if max(len(b1), len(b2)) > MAX_REUSE_BYTES:
        raise ValueError(f"Messages are too long (max {MAX_REUSE_BYTES} bytes each).")
    key = secrets.token_bytes(max(len(b1), len(b2)))
    c1, c2 = xor(b1, key), xor(b2, key)
    return {
        "key": key.hex().upper(),
        "c1": c1.hex().upper(), "c2": c2.hex().upper(),
        "c1_xor_c2": xor(c1, c2).hex().upper(),
        "m1_xor_m2": xor(b1, b2).hex().upper(),
        "same": xor(c1, c2) == xor(b1, b2),
    }


def crib_drag(xor_hex, crib):
    """Slide a guessed word (crib) along c1 XOR c2 and show what falls out."""
    x = _from_hex(xor_hex, "c1 XOR c2")
    c = crib.encode("utf-8")
    if not c:
        raise ValueError("Crib is empty: type a word you guess is in one of the messages.")
    if len(c) > MAX_CRIB_BYTES:
        raise ValueError(f"Crib is too long (max {MAX_CRIB_BYTES} bytes).")
    if len(x) > MAX_REUSE_BYTES:
        raise ValueError(f"c1 XOR c2 is too long (max {MAX_REUSE_BYTES} bytes).")
    if len(c) > len(x):
        raise ValueError("The crib is longer than c1 XOR c2.")
    rows = []
    for pos in range(len(x) - len(c) + 1):
        piece = xor(x[pos:pos + len(c)], c)
        good = sum(b == 32 or 65 <= b <= 90 or 97 <= b <= 122 or b in b".,'!?-" for b in piece)
        rows.append({"position": pos, "text": _printable(piece),
                     "score": round(good / len(piece), 2)})
    return {"crib_bytes": len(c), "positions": rows}
