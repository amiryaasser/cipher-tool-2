"""Hide text in the least significant bits (LSB) of an image.

Layout of the hidden bits (one bit per colour channel, pixels row by row, R G B):
    MAGIC (4 bytes "CTS1") | flags (1 byte, 1 = AES-encrypted) | length (4 bytes) | payload

Changing the lowest bit moves a channel value by at most 1 out of 255, which the
eye cannot see. The output is always PNG: JPG compression would destroy the bits.
With a password, the message is first encrypted with the team's AES (key derived
from the password with SHA-256; real tools use a slow KDF such as PBKDF2).
"""
from PIL import Image

from algorithms import aes, sha256
from common import png_data_url

MAGIC = b"CTS1"
HEADER_BYTES = len(MAGIC) + 1 + 4
MAX_HIDE_PIXELS = 500_000            # bigger covers are scaled down (keeps PNG responses < 4.5 MB)
MAX_MESSAGE_BYTES = 50_000
SAMPLE_PIXELS = 8                    # first pixels returned for the bit view


def _cover(img):
    """RGB version of the cover, scaled down if it has too many pixels."""
    img = img.convert("RGB")
    original = img.size
    if img.width * img.height > MAX_HIDE_PIXELS:
        scale = (MAX_HIDE_PIXELS / (img.width * img.height)) ** 0.5
        img = img.resize((max(1, int(img.width * scale)), max(1, int(img.height * scale))),
                         Image.LANCZOS)
    return img, (original if img.size != original else None)


def capacity_bytes(width, height):
    return max(0, width * height * 3 // 8 - HEADER_BYTES)


def capacity(img):
    img, resized_from = _cover(img)
    return {"width": img.width, "height": img.height,
            "capacity": capacity_bytes(img.width, img.height),
            "resized_from": list(resized_from) if resized_from else None}


def _password_key(password):
    return sha256.hash_text(password)[:32]        # 32 characters -> AES-256 key


def _read_bytes(raw, start, count):
    """Rebuild `count` bytes from the LSBs, starting at byte number `start`."""
    out = bytearray()
    for k in range(start, start + count):
        value = 0
        for i in range(8 * k, 8 * k + 8):
            value = (value << 1) | (raw[i] & 1)
        out.append(value)
    return bytes(out)


def hide(img, message, password=""):
    data = message.encode("utf-8")
    if not data:
        raise ValueError("Message is empty")
    if len(data) > MAX_MESSAGE_BYTES:
        raise ValueError(f"Message is too long (max {MAX_MESSAGE_BYTES} bytes).")
    flags = 0
    if password:
        data = bytes.fromhex(aes.encrypt(message, _password_key(password)))
        flags = 1
    payload = MAGIC + bytes([flags]) + len(data).to_bytes(4, "big") + data

    img, resized_from = _cover(img)
    raw = bytearray(img.tobytes())
    if len(payload) * 8 > len(raw):
        raise ValueError(f"Message too long for this image: it needs {len(payload) - HEADER_BYTES} "
                         f"bytes but the image holds {capacity_bytes(img.width, img.height)}.")

    original = bytes(raw)
    used = len(payload) * 8
    for i in range(used):
        bit = (payload[i // 8] >> (7 - i % 8)) & 1
        raw[i] = (raw[i] & 0xFE) | bit
    stego = Image.frombytes("RGB", img.size, bytes(raw))

    # amplified view: a dark copy of the image; used channels grey, changed channels full on
    diff = bytearray(Image.eval(img, lambda v: v // 6).tobytes())
    changed_bits = 0
    for i in range(used):
        if raw[i] != original[i]:
            diff[i] = 255
            changed_bits += 1
        else:
            diff[i] = 90
    changed_pixels = sum(raw[p:p + 3] != original[p:p + 3] for p in range(0, used + 2, 3))

    sample = []
    for p in range(min(SAMPLE_PIXELS, img.width * img.height)):
        sample.append({"x": p % img.width, "y": p // img.width,
                       "before": list(original[3 * p: 3 * p + 3]),
                       "after": list(raw[3 * p: 3 * p + 3])})

    return {
        "image": png_data_url(stego),
        "diff": png_data_url(Image.frombytes("RGB", img.size, bytes(diff))),
        "width": img.width, "height": img.height,
        "resized_from": list(resized_from) if resized_from else None,
        "capacity": capacity_bytes(img.width, img.height),
        "payload_bytes": len(data), "used_bits": used,
        "changed_bits": changed_bits, "changed_pixels": changed_pixels,
        "encrypted": bool(flags), "pixels": sample,
    }


def extract(img, password=""):
    img = img.convert("RGB")
    raw = img.tobytes()
    if len(raw) < HEADER_BYTES * 8:
        return {"found": False, "detail": "No hidden message found: the image is too small."}
    header = _read_bytes(raw, 0, HEADER_BYTES)
    if header[:4] != MAGIC:
        return {"found": False,
                "detail": "No hidden message found (the CTS1 header is not in this image). "
                          "If it was saved as JPG or edited, the hidden bits are lost."}
    flags, length = header[4], int.from_bytes(header[5:9], "big")
    if (HEADER_BYTES + length) * 8 > len(raw):
        return {"found": False, "detail": "The header was found but the length is broken."}
    payload = _read_bytes(raw, HEADER_BYTES, length)

    if flags & 1:
        if not password:
            raise ValueError("This message is protected with a password. Enter it to extract.")
        try:
            message = aes.decrypt(payload.hex(), _password_key(password))
        except ValueError:
            raise ValueError("Wrong password (or the image was changed after hiding).")
    else:
        try:
            message = payload.decode("utf-8")
        except UnicodeDecodeError:
            return {"found": False, "detail": "The header was found but the message is corrupted."}
    return {"found": True, "message": message, "encrypted": bool(flags),
            "payload_bytes": length, "width": img.width, "height": img.height}
