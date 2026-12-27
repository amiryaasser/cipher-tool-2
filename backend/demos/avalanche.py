"""Avalanche effect: flip one input bit and watch the difference spread.

The round loops of DES, AES and SHA-256 are written again here so we can record
the internal state after every round. Every building block (tables, S-boxes,
key schedules, round functions) is imported unchanged from algorithms/, and the
tests check that the final outputs equal the original implementations.

Everything works on bytes: a flipped bit is often not valid UTF-8 any more.
Bit numbering: bit 0 is the most significant bit of the first byte.
"""
from algorithms import aes, des, sha256

SHA_MAX_BYTES = 55          # 55 bytes + padding fit in one 512-bit block


def flip_bit(data, bit):
    out = bytearray(data)
    out[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(out)


def bit_diff(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def pkcs7(data, size):
    pad = size - len(data) % size
    return data + bytes([pad]) * pad


# ---------- round-by-round traces ----------
def des_trace(block, key):
    """Encrypt one 8-byte block. states[0] = after IP, states[r] = L||R after round r."""
    subkeys = des.make_subkeys(int.from_bytes(key, "big"))
    value = des.permute(int.from_bytes(block, "big"), des.IP, 64)
    left, right = (value >> 32) & 0xFFFFFFFF, value & 0xFFFFFFFF
    states = [value.to_bytes(8, "big")]
    for subkey in subkeys:
        left, right = right, left ^ des.feistel(right, subkey)
        states.append(((left << 32) | right).to_bytes(8, "big"))
    out = des.permute((right << 32) | left, des.FP, 64)
    return states, out.to_bytes(8, "big")


def aes_trace(block, key):
    """Encrypt one 16-byte block. states[0] = after the first AddRoundKey."""
    round_keys, nr = aes.expand_key(key)
    s = aes._add_round_key(list(block), round_keys[0])
    states = [bytes(s)]
    for r in range(1, nr + 1):
        s = [aes.SBOX[b] for b in s]
        s = aes._shift_rows(s)
        if r < nr:                                 # the last round has no MixColumns
            s = aes._mix(s, aes.MIX)
        s = aes._add_round_key(s, round_keys[r])
        states.append(bytes(s))
    return states, bytes(s)


def sha256_trace(message):
    """Hash a message of at most 55 bytes (one block). states = a..h after each round."""
    bit_len = len(message) * 8
    data = message + b"\x80"
    data += b"\x00" * ((56 - len(data) % 64) % 64) + bit_len.to_bytes(8, "big")
    rotr, mask = sha256._rotr, sha256.MASK

    w = [int.from_bytes(data[4 * i: 4 * i + 4], "big") for i in range(16)]
    for i in range(16, 64):
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)

    def pack(words):
        return b"".join(x.to_bytes(4, "big") for x in words)

    a, b, c, d, e, f, g, h = sha256.H0
    states = [pack(sha256.H0)]
    for i in range(64):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ (~e & mask & g)
        t1 = (h + S1 + ch + sha256.K[i] + w[i]) & mask
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & mask
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
        states.append(pack([a, b, c, d, e, f, g, h]))
    digest = [(x + y) & mask for x, y in zip(sha256.H0, [a, b, c, d, e, f, g, h])]
    return states, pack(digest)


# ---------- the demo ----------
def _inputs(algorithm, text, key):
    """Return (block bytes, key bytes, note) exactly as the original code would use them."""
    data = text.encode("utf-8")
    if algorithm == "sha256":
        if not data:
            raise ValueError("Text is empty")
        if len(data) > SHA_MAX_BYTES:
            raise ValueError(f"For SHA-256 the text must be at most {SHA_MAX_BYTES} bytes "
                             f"(yours is {len(data)}) so it fits in one 512-bit block.")
        return data, b"", ""
    size = 8 if algorithm == "des" else 16
    key_bytes = key.encode("utf-8")
    if algorithm == "des" and len(key_bytes) != 8:
        raise ValueError("DES key must be exactly 8 bytes in UTF-8.")
    if algorithm == "aes" and len(key_bytes) not in (16, 24, 32):
        raise ValueError("AES key must be exactly 16, 24 or 32 characters (AES-128 / 192 / 256).")
    padded = pkcs7(data, size)                      # same padding as des.encrypt / aes.encrypt
    note = ""
    if len(padded) > size:
        note = f"Only the first {size}-byte block of your text is used."
    return padded[:size], key_bytes, note


def avalanche(algorithm, target, bit, text, key=""):
    algorithm = algorithm.lower()
    if algorithm not in ("des", "aes", "sha256"):
        raise ValueError("Algorithm must be des, aes or sha256.")
    if target not in ("plaintext", "key"):
        raise ValueError("Target must be plaintext or key.")
    if algorithm == "sha256" and target == "key":
        raise ValueError("SHA-256 has no key: flip a bit of the text instead.")

    block, key_bytes, note = _inputs(algorithm, text, key)
    flipped_input = block if target == "plaintext" else key_bytes
    total_in = len(flipped_input) * 8
    if not 0 <= bit < total_in:
        raise ValueError(f"Bit must be between 0 and {total_in - 1}.")

    block_b, key_b = block, key_bytes
    if target == "plaintext":
        block_b = flip_bit(block, bit)
    else:
        key_b = flip_bit(key_bytes, bit)

    trace = {"des": des_trace, "aes": aes_trace}.get(algorithm)
    if trace:
        states_a, out_a = trace(block, key_bytes)
        states_b, out_b = trace(block_b, key_b)
    else:
        states_a, out_a = sha256_trace(block)
        states_b, out_b = sha256_trace(block_b)

    parity = algorithm == "des" and target == "key" and bit % 8 == 7
    if parity:
        note = ("You flipped a DES parity bit (the last bit of a key byte). DES throws these 8 "
                "bits away before making the round keys, so the output does not change at all. "
                "The effective DES key is only 56 bits.")

    changed = bit_diff(out_a, out_b)
    return {
        "algorithm": algorithm, "target": target, "bit": bit,
        "block": block.hex().upper(), "block_flipped": block_b.hex().upper(),
        "key": key_bytes.hex().upper(), "key_flipped": key_b.hex().upper(),
        "input_bits": total_in,
        "output_a": out_a.hex().upper(), "output_b": out_b.hex().upper(),
        "changed": changed, "total": len(out_a) * 8,
        "percent": round(100 * changed / (len(out_a) * 8), 1),
        "rounds": [{"round": i, "a": a.hex().upper(), "b": b.hex().upper(),
                    "changed": bit_diff(a, b)} for i, (a, b) in enumerate(zip(states_a, states_b))],
        "parity_bit": parity,
        "note": note,
    }
