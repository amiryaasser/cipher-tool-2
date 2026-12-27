"""Digital signature with the team's RSA and SHA-256 (a teaching scheme).

sign:   digest = SHA-256(message), split into chunks, s_i = m_i^d mod n
verify: m_i' = s_i^e mod n, and every m_i' must equal the chunk of SHA-256(message)

The RSA moduli here are small (n is much smaller than a 256-bit hash), so the
full digest is signed in chunks that each fit below n. Nothing is truncated or
reduced mod n. There is no padding (real systems use RSA-PSS), and chunks are
signed separately, so do not use this for anything real.
"""
from algorithms import rsa, sha256

MAX_MESSAGE = 10000


def chunk_size(n):
    """Bytes per chunk: a k-byte value is below 2^(8k) <= 2^(bits-1) <= n."""
    size = (n.bit_length() - 1) // 8
    if size < 1:
        raise ValueError("n is too small to sign with (it must be at least 256). "
                         "Generate keys from bigger primes.")
    return size


def _digest_chunks(message, n):
    if not message:
        raise ValueError("Message is empty")
    if len(message) > MAX_MESSAGE:
        raise ValueError(f"Message is too long (max {MAX_MESSAGE} characters).")
    digest = sha256.sha256_bytes(message.encode("utf-8"))
    size = chunk_size(n)
    return digest, size, [digest[i:i + size] for i in range(0, len(digest), size)]


def sign(message, private_key):
    d, n = rsa._parse_key(private_key)
    digest, size, chunks = _digest_chunks(message, n)
    signed = [rsa.encrypt_number(int.from_bytes(c, "big"), d, n) for c in chunks]
    return {
        "digest": digest.hex(),
        "chunk_bytes": size,
        "chunks": [{"hex": c.hex(), "value": str(int.from_bytes(c, "big")), "signed": str(s)}
                   for c, s in zip(chunks, signed)],
        "signature": " ".join(map(str, signed)),
    }


def verify(message, signature, public_key):
    e, n = rsa._parse_key(public_key)
    digest, size, chunks = _digest_chunks(message, n)
    try:
        numbers = [int(x) for x in signature.split()]
    except ValueError:
        raise ValueError("Signature must be numbers separated by spaces.")
    if not numbers:
        raise ValueError("Signature is empty")

    rows = []
    for i, chunk in enumerate(chunks):
        row = {"expected": chunk.hex(), "recovered": None, "match": False}
        if i < len(numbers) and 0 <= numbers[i] < n:
            value = rsa.decrypt_number(numbers[i], e, n)
            if value < 256 ** len(chunk):
                row["recovered"] = value.to_bytes(len(chunk), "big").hex()
            row["match"] = value == int.from_bytes(chunk, "big")
        rows.append(row)

    reason = ""
    if len(numbers) != len(chunks):
        reason = f"The signature has {len(numbers)} numbers but {len(chunks)} were expected."
    elif any(x >= n for x in numbers):
        reason = "Some signature numbers are not smaller than n."
    elif not all(r["match"] for r in rows):
        bad = sum(not r["match"] for r in rows)
        reason = f"{bad} of {len(rows)} chunks do not match the hash of this message."
    return {
        "valid": not reason,
        "reason": reason,
        "digest": digest.hex(),
        "chunk_bytes": size,
        "chunks": rows,
    }
