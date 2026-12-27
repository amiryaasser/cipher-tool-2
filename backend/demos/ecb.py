"""ECB vs CBC: why the mode of operation matters.

ECB and CBC are built here on top of aes.encrypt_block (the existing aes.encrypt
is CBC with text input, but this demo needs raw bytes). ECB encrypts every
16-byte block on its own, so equal plaintext blocks give equal ciphertext
blocks and the shapes of an image survive encryption. CBC mixes each block
with the previous ciphertext block, so the picture turns into noise.
"""
import os
import time

from PIL import Image, ImageDraw

from algorithms import aes
from common import png_data_url

SIZES = (64, 96, 128)            # pure-Python AES: keep images small
MAX_TEXT_BYTES = 2048


def pkcs7(data, size=16):
    pad = size - len(data) % size
    return data + bytes([pad]) * pad


def ecb_encrypt(data, key):
    """AES-ECB on bytes whose length is a multiple of 16 (no padding added here)."""
    round_keys, nr = aes.expand_key(key)
    cache, out = {}, bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        # ECB is deterministic, so a repeated block can be reused: that is the leak
        if block not in cache:
            cache[block] = aes.encrypt_block(block, round_keys, nr)
        out += cache[block]
    return bytes(out)


def cbc_encrypt(data, key, iv):
    """AES-CBC on bytes whose length is a multiple of 16 (no padding added here)."""
    round_keys, nr = aes.expand_key(key)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = aes.encrypt_block(block, round_keys, nr)
        out += prev
    return bytes(out)


def sample_image():
    """A padlock drawn with flat colours: large uniform areas make ECB leak clearly."""
    img = Image.new("RGB", (128, 128), (232, 228, 214))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 104, 127, 127], fill=(40, 44, 38))                   # ground strip
    d.rectangle([8, 110, 30, 122], fill=(255, 92, 57))
    d.rectangle([36, 110, 58, 122], fill=(240, 165, 0))
    d.ellipse([36, 12, 92, 68], outline=(40, 44, 38), width=11)          # shackle
    d.rectangle([24, 44, 104, 98], fill=(240, 165, 0))                   # body
    d.ellipse([56, 56, 72, 72], fill=(40, 44, 38))                       # keyhole
    d.polygon([(60, 68), (68, 68), (71, 88), (57, 88)], fill=(40, 44, 38))
    return img


def _key(key_text):
    return aes._key_bytes(key_text)       # same validation and message as AES


def image_demo(img, key_text, size=96):
    """Return original / ECB / CBC versions of the image as PNG data URLs."""
    key = _key(key_text)
    if size not in SIZES:
        raise ValueError(f"Size must be one of {', '.join(map(str, SIZES))} pixels.")
    start = time.perf_counter()
    if img is None:
        img = sample_image().resize((size, size), Image.NEAREST)
        source = "sample"
    else:
        img = img.convert("RGB")
        img.thumbnail((size, size), Image.LANCZOS)
        # photos are never perfectly flat; 16 colours make flat areas exact, like a logo
        img = img.quantize(colors=16).convert("RGB")
        source = "upload"

    raw = img.tobytes()
    data = pkcs7(raw)
    iv = os.urandom(16)
    ecb = ecb_encrypt(data, key)[:len(raw)]          # drop the padding bytes for display
    cbc = cbc_encrypt(data, key, iv)[:len(raw)]

    def picture(b):
        return png_data_url(Image.frombytes("RGB", img.size, b))

    blocks = len(data) // 16
    return {
        "source": source, "width": img.width, "height": img.height, "blocks": blocks,
        "distinct_plain": len({data[i:i + 16] for i in range(0, len(data), 16)}),
        "distinct_ecb": len({ecb[i:i + 16] for i in range(0, len(ecb) - 15, 16)}),
        "distinct_cbc": len({cbc[i:i + 16] for i in range(0, len(cbc) - 15, 16)}),
        "original": picture(raw), "ecb": picture(ecb), "cbc": picture(cbc),
        "iv": iv.hex().upper(), "seconds": round(time.perf_counter() - start, 2),
    }


def _groups(blocks):
    """Number each block value that appears more than once (1, 2, ...); others get 0."""
    counts = {}
    for b in blocks:
        counts[b] = counts.get(b, 0) + 1
    ids, out = {}, []
    for b in blocks:
        if counts[b] > 1:
            ids.setdefault(b, len(ids) + 1)
        out.append(ids.get(b, 0))
    return out


def text_demo(text, key_text):
    """Encrypt text with ECB and CBC and mark repeated ciphertext blocks."""
    key = _key(key_text)
    raw = text.encode("utf-8")
    if not raw:
        raise ValueError("Text is empty")
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError(f"Text is too long (max {MAX_TEXT_BYTES} bytes).")
    data = pkcs7(raw)
    iv = os.urandom(16)
    ecb, cbc = ecb_encrypt(data, key), cbc_encrypt(data, key, iv)

    def split(b):
        return [b[i:i + 16] for i in range(0, len(b), 16)]

    plain, ecb_blocks, cbc_blocks = split(data), split(ecb), split(cbc)
    printable = ["".join(chr(c) if 32 <= c < 127 else "." for c in blk) for blk in plain]
    return {
        "iv": iv.hex().upper(),
        "plain": [{"hex": b.hex().upper(), "text": t} for b, t in zip(plain, printable)],
        "plain_groups": _groups(plain),
        "ecb": [b.hex().upper() for b in ecb_blocks], "ecb_groups": _groups(ecb_blocks),
        "cbc": [b.hex().upper() for b in cbc_blocks], "cbc_groups": _groups(cbc_blocks),
    }
