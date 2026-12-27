"""Tests for /api/demos: avalanche effect, ECB vs CBC and digital signatures."""
import base64
import io
import random

import pytest
from Crypto.Cipher import AES as RefAES
from fastapi.testclient import TestClient
from PIL import Image

from main import app
from algorithms import aes, des, rsa, sha256
from demos import avalanche, ecb, signature

client = TestClient(app)


def png_bytes(color=(200, 30, 30), size=(40, 30), fmt="PNG"):
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format=fmt)
    return buf.getvalue()


# ---------- Avalanche: traces must match the original implementations ----------
def test_des_trace_matches_original():
    rnd = random.Random(1)
    for _ in range(20):
        block, key = rnd.randbytes(8), rnd.randbytes(8)
        states, out = avalanche.des_trace(block, key)
        ref = des.des_block(int.from_bytes(block, "big"), des.make_subkeys(int.from_bytes(key, "big")))
        assert out == ref.to_bytes(8, "big") and len(states) == 17


def test_des_trace_matches_original_encrypt():
    block, _ = avalanche._inputs("des", "Hi DES!", "12345678")[:2]
    _, out = avalanche.des_trace(block, b"12345678")
    assert out.hex().upper() == des.encrypt("Hi DES!", "12345678")[:16]


@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_aes_trace_matches_original(key_len):
    rnd = random.Random(key_len)
    for _ in range(5):
        block, key = rnd.randbytes(16), rnd.randbytes(key_len)
        states, out = avalanche.aes_trace(block, key)
        rk, nr = aes.expand_key(key)
        assert out == aes.encrypt_block(block, rk, nr) and len(states) == nr + 1


def test_aes_trace_matches_original_encrypt():
    # CBC with an all-zero IV encrypts the first block exactly like a single block
    block, key, _ = avalanche._inputs("aes", "Avalanche demo", "0123456789abcdef")
    _, out = avalanche.aes_trace(block, key)
    assert out.hex().upper() == aes.encrypt("Avalanche demo", "0123456789abcdef", iv=bytes(16))[32:64]


def test_sha256_trace_matches_original():
    for msg in (b"a", b"abc", b"x" * 55, "مرحبا".encode()):
        states, digest = avalanche.sha256_trace(msg)
        assert digest == sha256.sha256_bytes(msg) and len(states) == 65


def test_flip_bit_numbering():
    assert avalanche.flip_bit(b"\x00\x00", 0) == b"\x80\x00"
    assert avalanche.flip_bit(b"\x00\x00", 15) == b"\x00\x01"


@pytest.mark.parametrize("algo,target,key", [
    ("des", "plaintext", "12345678"), ("des", "key", "12345678"),
    ("aes", "plaintext", "0123456789abcdef"), ("aes", "key", "0123456789abcdef"),
    ("sha256", "plaintext", ""),
])
def test_avalanche_changes_about_half(algo, target, key):
    r = avalanche.avalanche(algo, target, 2, "Hello", key)
    assert r["output_a"] != r["output_b"]
    assert 25 <= r["percent"] <= 75
    assert r["rounds"][-1]["changed"] > 0 and not r["parity_bit"]


def test_avalanche_des_parity_bit_changes_nothing():
    r = avalanche.avalanche("des", "key", 7, "Hello", "12345678")
    assert r["parity_bit"] and r["changed"] == 0 and r["output_a"] == r["output_b"]
    assert "parity" in r["note"]


def test_avalanche_works_on_bytes_not_utf8():
    # flipping bit 0 of "é" (0xC3 0xA9) gives 0x43 0xA9, which is not valid UTF-8
    r = avalanche.avalanche("sha256", "plaintext", 0, "é", "")
    assert r["block_flipped"] == "43A9" and r["changed"] > 0


def test_api_avalanche():
    r = client.post("/api/demos/avalanche", json={"algorithm": "aes", "target": "key", "bit": 100,
                                                  "text": "hello", "key": "0123456789abcdef"})
    assert r.status_code == 200 and len(r.json()["rounds"]) == 11


@pytest.mark.parametrize("body", [
    {"algorithm": "rc4", "text": "hi", "key": "12345678"},
    {"algorithm": "des", "text": "hi", "key": "short"},
    {"algorithm": "aes", "text": "hi", "key": "short"},
    {"algorithm": "des", "text": "hi", "key": "12345678", "bit": 64},
    {"algorithm": "des", "text": "hi", "key": "12345678", "bit": -1},
    {"algorithm": "des", "text": "hi", "key": "12345678", "target": "iv"},
    {"algorithm": "sha256", "text": "hi", "target": "key"},
    {"algorithm": "sha256", "text": "x" * 56},
    {"algorithm": "sha256", "text": ""},
    {"algorithm": "des", "text": "hi", "key": "12345678", "bit": "one"},
])
def test_api_avalanche_errors(body):
    r = client.post("/api/demos/avalanche", json=body)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)


# ---------- ECB vs CBC ----------
def test_ecb_matches_reference():
    key, data = b"YELLOW SUBMARINE", bytes(range(64)) * 2
    assert ecb.ecb_encrypt(data, key) == RefAES.new(key, RefAES.MODE_ECB).encrypt(data)


def test_cbc_matches_original_aes():
    key, iv = "0123456789abcdef", bytes(range(16))
    data = ecb.pkcs7("same text, same key".encode())
    assert (iv + ecb.cbc_encrypt(data, key.encode(), iv)).hex().upper() == \
        aes.encrypt("same text, same key", key, iv=iv)


def test_ecb_text_marks_repeats():
    r = ecb.text_demo("YELLOW SUBMARINE" * 3 + "end", "0123456789abcdef")
    assert r["ecb_groups"][:3] == [1, 1, 1] and r["ecb_groups"][3] == 0
    assert r["ecb"][0] == r["ecb"][1] == r["ecb"][2]
    assert r["cbc_groups"] == [0, 0, 0, 0]


def test_api_ecb_image_sample():
    r = client.post("/api/demos/ecb/image", data={"key": "YELLOW SUBMARINE", "size": "64"})
    body = r.json()
    assert r.status_code == 200 and body["source"] == "sample" and body["width"] == 64
    assert body["distinct_ecb"] < body["blocks"] / 4                      # ECB leaks repeats
    assert body["distinct_cbc"] >= body["blocks"] - 1                    # CBC: all different
                                                                          # (padding block is cut)
    for name in ("original", "ecb", "cbc"):
        raw = base64.b64decode(body[name].split(",", 1)[1])
        assert Image.open(io.BytesIO(raw)).size == (64, 64)


def test_api_ecb_image_upload_jpg():
    r = client.post("/api/demos/ecb/image", data={"key": "YELLOW SUBMARINE", "size": "64"},
                    files={"file": ("x.jpg", png_bytes(fmt="JPEG", size=(200, 100)), "image/jpeg")})
    assert r.status_code == 200 and r.json()["source"] == "upload"
    assert (r.json()["width"], r.json()["height"]) == (64, 32)


def test_api_ecb_text():
    r = client.post("/api/demos/ecb/text", json={"text": "A" * 32, "key": "0123456789abcdef"})
    assert r.status_code == 200 and r.json()["ecb_groups"][:2] == [1, 1]


@pytest.mark.parametrize("kwargs", [
    {"data": {"key": "short"}},
    {"data": {"key": "YELLOW SUBMARINE", "size": "1000"}},
    {"data": {"key": "YELLOW SUBMARINE", "size": "big"}},
    {"data": {"key": "YELLOW SUBMARINE"}, "files": {"file": ("a.txt", b"hello", "text/plain")}},
    {"data": {"key": "YELLOW SUBMARINE"}, "files": {"file": ("a.gif", png_bytes(fmt="GIF"), "image/gif")}},
])
def test_api_ecb_image_errors(kwargs):
    r = client.post("/api/demos/ecb/image", **kwargs)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)


@pytest.mark.parametrize("body", [{"text": "", "key": "0123456789abcdef"},
                                  {"text": "hi", "key": "short"},
                                  {"text": "x" * 3000, "key": "0123456789abcdef"}])
def test_api_ecb_text_errors(body):
    r = client.post("/api/demos/ecb/text", json=body)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)


# ---------- Digital signature ----------
def test_sign_and_verify_signs_full_digest():
    k = rsa.keys_from_primes(61, 53)                       # n = 3233 -> 1-byte chunks
    s = signature.sign("hello", k["private"])
    assert len(s["chunks"]) == 32 and s["chunk_bytes"] == 1
    assert "".join(c["hex"] for c in s["chunks"]) == sha256.hash_text("hello")
    v = signature.verify("hello", s["signature"], k["public"])
    assert v["valid"] and all(c["match"] for c in v["chunks"])


def test_signature_with_random_keys():
    k = rsa.random_keys()
    s = signature.sign("Pay Maria 100", k["private"])
    assert all(int(x) < k["n"] for x in s["signature"].split())
    assert signature.verify("Pay Maria 100", s["signature"], k["public"])["valid"]


def test_tampered_message_or_signature_fails():
    k = rsa.keys_from_primes(1009, 99991)
    s = signature.sign("Pay Maria 100", k["private"])
    assert not signature.verify("Pay Maria 900", s["signature"], k["public"])["valid"]
    nums = s["signature"].split()
    nums[0] = str((int(nums[0]) + 1) % k["n"])
    v = signature.verify("Pay Maria 100", " ".join(nums), k["public"])
    assert not v["valid"] and not v["chunks"][0]["match"] and v["chunks"][1]["match"]
    assert not signature.verify("Pay Maria 100", " ".join(nums[:-1]), k["public"])["valid"]


def test_api_signature_flow():
    keys = client.get("/api/rsa/keygen?p=1009&q=99991").json()
    s = client.post("/api/demos/signature/sign", json={"message": "hi", "private_key": keys["private"]})
    assert s.status_code == 200
    v = client.post("/api/demos/signature/verify", json={"message": "hi", "signature": s.json()["signature"],
                                                         "public_key": keys["public"]})
    assert v.status_code == 200 and v.json()["valid"]


@pytest.mark.parametrize("path,body", [
    ("sign", {"message": "", "private_key": "1783,3233"}),
    ("sign", {"message": "hi", "private_key": "nokey"}),
    ("sign", {"message": "hi", "private_key": "3,253"}),                # n < 256: too small
    ("verify", {"message": "hi", "signature": "abc", "public_key": "7,3233"}),
    ("verify", {"message": "hi", "signature": "", "public_key": "7,3233"}),
    ("verify", {"message": "hi", "signature": "1 2", "public_key": ""}),
])
def test_api_signature_errors(path, body):
    r = client.post("/api/demos/signature/" + path, json=body)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)
