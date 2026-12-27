"""Tests for /api/attacks: Break Caesar and Break RSA."""
import pytest
from fastapi.testclient import TestClient

from main import app
from algorithms import caesar, rsa
from attacks import caesar_break, rsa_break

client = TestClient(app)

LONG_TEXT = ("It was the best of times, it was the worst of times, it was the age of "
             "wisdom, it was the age of foolishness, it was the epoch of belief.")


# ---------- Break Caesar ----------
@pytest.mark.parametrize("shift", [0, 3, 13, 25])
def test_break_caesar_finds_shift(shift):
    r = caesar_break.break_caesar(caesar.encrypt(LONG_TEXT, str(shift)))
    assert r["best"] == shift
    assert r["candidates"][shift]["text"] == LONG_TEXT
    assert r["confidence"] == "high"


def test_break_caesar_returns_all_candidates_with_scores():
    r = caesar_break.break_caesar(caesar.encrypt(LONG_TEXT, "7"))
    assert [c["shift"] for c in r["candidates"]] == list(range(26))
    assert sorted(r["ranking"]) == list(range(26))
    assert all("chi2" in c and "score" in c and len(c["freq"]) == 26 for c in r["candidates"])
    assert len(r["english"]) == 26 and len(r["cipher_freq"]) == 26
    scores = [r["candidates"][s]["score"] for s in r["ranking"]]
    assert scores == sorted(scores)


def test_break_caesar_warns_on_short_text():
    r = caesar_break.break_caesar("Khoor")
    assert r["confidence"] == "low" and "short" in r["note"]


def test_break_caesar_warns_on_non_english():
    r = caesar_break.break_caesar("xqzj vkqp zzxw qjjv kqzx wvjq pzzq")
    assert r["confidence"] == "low"


def test_api_break_caesar():
    r = client.post("/api/attacks/caesar", json={"text": caesar.encrypt(LONG_TEXT, "5")})
    assert r.status_code == 200 and r.json()["best"] == 5


@pytest.mark.parametrize("body", [{"text": ""}, {"text": "   "}, {"text": "12345 !!"},
                                  {"text": "a" * 20001}, {"text": 5}, {}])
def test_api_break_caesar_errors(body):
    r = client.post("/api/attacks/caesar", json=body)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)


# ---------- Break RSA ----------
def test_pollard_brent_factors():
    import time
    n = 999983 * 1000003
    r = rsa_break.pollard_brent(n, time.perf_counter() + 5)
    assert int(r["factor"]) in (999983, 1000003)
    assert r["iterations"] > 0 and r["trace"]


def test_trial_division_gives_up_with_cap():
    r = rsa_break.trial_division(999983 * 1000003, cap=1000)
    assert r["gave_up"] and r["factor"] is None and r["tried"] == 1000


def test_break_rsa_recovers_key_and_plaintext():
    k = rsa.keys_from_primes(1009, 99991)
    c = rsa.encrypt("attack at dawn", k["public"])
    r = rsa_break.break_rsa(k["public"], c)
    assert r["factored"] and {r["p"], r["q"]} == {"1009", "99991"}
    assert r["d"] == str(k["d"]) and r["private"] == k["private"]
    assert r["plaintext"] == "attack at dawn"


def test_break_rsa_large_primes_near_limit():
    k = rsa.keys_from_primes(999999000001, 999999999989)        # both below 10^12
    r = rsa_break.break_rsa(k["public"], compare_trial=False)
    assert r["factored"] and r["p"] == "999999000001" and r["trial"] is None


def test_break_rsa_bad_ciphertext_still_returns_key():
    r = rsa_break.break_rsa("7,3233", "99999 1")
    assert r["factored"] and r["d"] == "1783" and "decrypt_error" in r


def test_api_break_rsa():
    r = client.post("/api/attacks/rsa", json={"public_key": "7,3233", "ciphertext": "2557"})
    assert r.status_code == 200
    body = r.json()
    assert body["p"] == "53" and body["q"] == "61" and body["plaintext"] == str(pow(2557, 1783, 3233))
    assert body["trial"]["factor"] == "53"


@pytest.mark.parametrize("key", [
    "", "hello", "7", "7,3", "7,3229",            # bad format, n < 4, n prime
    "3," + str(1000000007 ** 2),                   # n = p * p
    "7,30",                                        # 2 * 3 * 5: more than two primes
    "2,3233",                                      # e not invertible mod phi = 3120
    "7," + str(2 ** 120 + 1),                      # too large for the demo
])
def test_api_break_rsa_errors(key):
    r = client.post("/api/attacks/rsa", json={"public_key": key})
    assert r.status_code == 400 and isinstance(r.json()["detail"], str)
