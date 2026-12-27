"""Tests for /api/labs: One-Time Pad and LSB steganography."""
import base64
import io

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from main import app
from labs import otp, stego

client = TestClient(app)


def image_bytes(size=(64, 48), fmt="PNG", color=(120, 80, 200)):
    img = Image.new("RGB", size, color)
    for x in range(size[0]):                       # a little texture
        img.putpixel((x, x % size[1]), (x * 3 % 256, 40, 90))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def decode_data_url(url):
    return base64.b64decode(url.split(",", 1)[1])


# ---------- One-Time Pad ----------
def test_otp_roundtrip_unicode():
    msg = "مرحبا Hello 👋"
    key = otp.generate_key(len(msg.encode()))["key"]
    enc = otp.encrypt(msg, key)
    assert enc["bytes"] == len(msg.encode())
    dec = otp.decrypt(enc["ciphertext"], key)
    assert dec["text"] == msg and dec["valid_utf8"]


def test_otp_longer_key_is_fine_and_short_key_rejected():
    key = otp.generate_key(32)["key"]
    assert otp.decrypt(otp.encrypt("hi", key)["ciphertext"], key)["text"] == "hi"
    with pytest.raises(ValueError, match="too short"):
        otp.encrypt("hello world", "AABBCC")


def test_otp_keys_are_random():
    assert otp.generate_key(16)["key"] != otp.generate_key(16)["key"]


def test_otp_key_reuse_removes_key():
    r = otp.key_reuse("attack at dawn", "defend the hill")
    assert r["same"] and r["c1_xor_c2"] == r["m1_xor_m2"]


def test_crib_drag_recovers_other_message():
    r = otp.key_reuse("attack at dawn", "meet me at ten")
    rows = otp.crib_drag(r["c1_xor_c2"], "attack")["positions"]
    assert rows[0]["text"] == "meet m" and rows[0]["score"] == 1.0


def test_api_otp_flow():
    key = client.get("/api/labs/otp/key?length=5").json()["key"]
    assert len(key) == 10
    enc = client.post("/api/labs/otp/encrypt", json={"text": "hello", "key": key}).json()
    dec = client.post("/api/labs/otp/decrypt", json={"ciphertext": enc["ciphertext"], "key": key})
    assert dec.status_code == 200 and dec.json()["text"] == "hello"
    reuse = client.post("/api/labs/otp/reuse", json={"m1": "hello", "m2": "world"}).json()
    crib = client.post("/api/labs/otp/crib", json={"xor": reuse["c1_xor_c2"], "crib": "hello"})
    assert crib.status_code == 200 and crib.json()["positions"][0]["text"] == "world"


@pytest.mark.parametrize("method,path,body", [
    ("get", "/api/labs/otp/key?length=0", None),
    ("get", "/api/labs/otp/key?length=99999", None),
    ("get", "/api/labs/otp/key?length=abc", None),
    ("post", "/api/labs/otp/encrypt", {"text": "", "key": "AA"}),
    ("post", "/api/labs/otp/encrypt", {"text": "hello", "key": "AABB"}),
    ("post", "/api/labs/otp/encrypt", {"text": "hello", "key": "not hex!"}),
    ("post", "/api/labs/otp/decrypt", {"ciphertext": "AABBCC", "key": "AA"}),
    ("post", "/api/labs/otp/decrypt", {"ciphertext": "XYZ", "key": "AA"}),
    ("post", "/api/labs/otp/reuse", {"m1": "hello", "m2": ""}),
    ("post", "/api/labs/otp/crib", {"xor": "AABB", "crib": ""}),
    ("post", "/api/labs/otp/crib", {"xor": "AABB", "crib": "too long"}),
])
def test_api_otp_errors(method, path, body):
    r = client.get(path) if method == "get" else client.post(path, json=body)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)


# ---------- Steganography ----------
@pytest.mark.parametrize("fmt", ["PNG", "BMP", "JPEG"])
def test_stego_hide_and_extract_every_format(fmt):
    cover = Image.open(io.BytesIO(image_bytes(fmt=fmt)))
    hidden = stego.hide(cover, "سر Secret message")
    out = Image.open(io.BytesIO(decode_data_url(hidden["image"])))
    assert out.format == "PNG" and out.size == (64, 48)
    assert stego.extract(out)["message"] == "سر Secret message"
    assert hidden["changed_bits"] <= hidden["used_bits"]
    for px in hidden["pixels"]:
        assert all(abs(a - b) <= 1 for a, b in zip(px["before"], px["after"]))


def test_stego_password():
    cover = Image.open(io.BytesIO(image_bytes()))
    out = Image.open(io.BytesIO(decode_data_url(stego.hide(cover, "top secret", "pa55")["image"])))
    assert stego.extract(out, "pa55")["message"] == "top secret"
    with pytest.raises(ValueError, match="Wrong password"):
        stego.extract(out, "wrong")
    with pytest.raises(ValueError, match="password"):
        stego.extract(out)


def test_stego_no_message_found():
    r = stego.extract(Image.open(io.BytesIO(image_bytes())))
    assert r["found"] is False and "No hidden message" in r["detail"]


def test_stego_capacity_and_too_long():
    cover = Image.open(io.BytesIO(image_bytes(size=(8, 8))))     # 8*8*3/8 - 9 = 15 bytes
    assert stego.capacity(cover)["capacity"] == 15
    with pytest.raises(ValueError, match="too long"):
        stego.hide(cover, "x" * 16)


def test_stego_big_cover_is_scaled_down():
    cover = Image.new("RGB", (2000, 1000), (10, 20, 30))
    info = stego.capacity(cover)
    assert info["width"] * info["height"] <= stego.MAX_HIDE_PIXELS and info["resized_from"] == [2000, 1000]


def test_api_stego_flow():
    files = {"file": ("cover.jpg", image_bytes(fmt="JPEG"), "image/jpeg")}
    cap = client.post("/api/labs/stego/capacity", files=files)
    assert cap.status_code == 200 and cap.json()["capacity"] == 64 * 48 * 3 // 8 - 9
    hide = client.post("/api/labs/stego/hide", files=files, data={"message": "hi there", "password": "k"})
    assert hide.status_code == 200
    png = decode_data_url(hide.json()["image"])
    ext = client.post("/api/labs/stego/extract", files={"file": ("s.png", png, "image/png")},
                      data={"password": "k"})
    assert ext.status_code == 200 and ext.json() == {**ext.json(), "found": True, "message": "hi there"}
    none = client.post("/api/labs/stego/extract", files={"file": ("c.png", image_bytes(), "image/png")})
    assert none.status_code == 200 and none.json()["found"] is False


@pytest.mark.parametrize("path,kwargs", [
    ("hide", {"data": {"message": "hi"}}),                                            # no file
    ("hide", {"files": {"file": ("c.png", image_bytes(), "image/png")}, "data": {"message": ""}}),
    ("hide", {"files": {"file": ("a.txt", b"not an image", "text/plain")}, "data": {"message": "hi"}}),
    ("hide", {"files": {"file": ("a.gif", image_bytes(fmt="GIF"), "image/gif")}, "data": {"message": "hi"}}),
    ("hide", {"files": {"file": ("big.png", b"0" * (5 * 1024 * 1024 + 1), "image/png")}, "data": {"message": "hi"}}),
    ("capacity", {"files": {"file": ("empty.png", b"", "image/png")}}),
    ("extract", {}),
])
def test_api_stego_errors(path, kwargs):
    r = client.post("/api/labs/stego/" + path, **kwargs)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)
