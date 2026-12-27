"""Break small RSA keys by factoring n.

Steps: factor n = p * q, compute phi = (p-1)(q-1), invert e to get d, then
decrypt with the team's own rsa.decrypt. Trial division can be run next to
Pollard's rho (Brent's variant) to show how much faster rho is.

Pollard's rho needs about sqrt(p) steps, where p is the smaller prime. The app
allows primes up to 10^12, so that is at most about 10^6 steps: fine here, but
for a 2048-bit key (p around 2^1024) it would be about 2^512 steps.
"""
import math
import re
import time

from algorithms import rsa

MAX_N_BITS = 100            # about 1.3 * 10^30, well above (10^12)^2
TIME_LIMIT = 8.0            # seconds for the whole attack
TRIAL_CAP = 1_000_000       # divisors tried before trial division gives up
TRIAL_TIME = 2.0            # seconds trial division may use at most
BATCH = 64                  # Brent: multiply this many differences before one gcd
TRACE_ROWS = 40


def parse_public_key(key):
    nums = re.findall(r"\d+", key or "")
    if len(nums) != 2:
        raise ValueError('Public key must look like "e,n", for example 7,3233')
    e, n = int(nums[0]), int(nums[1])
    if n < 4:
        raise ValueError("n must be at least 4.")
    if n.bit_length() > MAX_N_BITS:
        raise ValueError(f"n is too large for this demo (max {MAX_N_BITS} bits, about 30 digits). "
                         "That is exactly why real 2048-bit keys are safe from this attack.")
    if not 1 < e < n:
        raise ValueError("e must be bigger than 1 and smaller than n.")
    return e, n


def is_probable_prime(n):
    """Miller-Rabin with fixed bases (deterministic far beyond the sizes used here)."""
    if n < 2:
        return False
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
    for p in bases:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def trial_division(n, cap=TRIAL_CAP, time_limit=TRIAL_TIME):
    """Try 2, 3, 5, 7, 9, ... until a divisor is found or we give up."""
    start = time.perf_counter()
    if n % 2 == 0:
        return {"factor": "2", "tried": 1, "checked_up_to": "2",
                "seconds": round(time.perf_counter() - start, 4), "gave_up": False}
    limit, d, tried, factor = math.isqrt(n), 3, 1, None
    while d <= limit and tried < cap:
        if n % d == 0:
            factor = d
            break
        d += 2
        tried += 1
        if tried % 20000 == 0 and time.perf_counter() - start > time_limit:
            break
    return {"factor": str(factor) if factor else None, "tried": tried,
            "checked_up_to": str(min(d, limit)),
            "seconds": round(time.perf_counter() - start, 4), "gave_up": factor is None}


def pollard_brent(n, deadline):
    """Pollard's rho with Brent's cycle detection. Returns a factor and real stats."""
    start = time.perf_counter()
    result = {"factor": None, "iterations": 0, "gcds": 0, "c": None, "trace": [],
              "timed_out": False}
    if n % 2 == 0:
        result.update(factor="2", c=0)
        result["seconds"] = 0.0
        return result

    for c in range(1, 20):                 # new constant if a cycle gives no factor
        result["c"] = c
        y, r, q, g = 2, 1, 1, 1
        x = ys = y
        while g == 1:
            x = y                          # x stays fixed while y walks r steps
            for _ in range(r):
                y = (y * y + c) % n
            result["iterations"] += r
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(BATCH, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                result["iterations"] += min(BATCH, r - k)
                g = math.gcd(q, n)
                result["gcds"] += 1
                k += BATCH
                if time.perf_counter() > deadline:
                    result["timed_out"] = True
                    result["seconds"] = round(time.perf_counter() - start, 4)
                    return result
            if len(result["trace"]) < TRACE_ROWS:
                result["trace"].append({"c": c, "r": r, "x": str(x), "y": str(y),
                                        "iterations": result["iterations"], "gcd": str(g)})
            r *= 2
        if g == n:                         # the batch overshot: redo it one step at a time
            g = 1
            while g == 1:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
                result["iterations"] += 1
                result["gcds"] += 1
        if g != n:
            result["factor"] = str(g)
            break
        # g == n: this constant cycled without splitting n, try the next one

    result["seconds"] = round(time.perf_counter() - start, 4)
    return result


def break_rsa(public_key, ciphertext="", compare_trial=True):
    e, n = parse_public_key(public_key)
    if is_probable_prime(n):
        raise ValueError("n is prime, so it is not an RSA modulus (n must be p x q).")

    start = time.perf_counter()
    trial = trial_division(n) if compare_trial else None
    rho = pollard_brent(n, start + TIME_LIMIT)
    out = {"e": str(e), "n": str(n), "bits": n.bit_length(), "digits": len(str(n)),
           "trial": trial, "rho": rho, "factored": False}

    if rho["factor"] is None:
        why = "ran out of time" if rho["timed_out"] else "found no factor"
        out["message"] = (f"Pollard's rho {why} after {rho['iterations']:,} iterations. "
                          "n is too hard for this demo.")
        return out

    p = int(rho["factor"])
    p, q = min(p, n // p), max(p, n // p)
    if p == q:
        raise ValueError("n = p x p. RSA needs two different primes, so this is not a valid key.")
    if not (is_probable_prime(p) and is_probable_prime(q)):
        raise ValueError(f"n = {p} x {q}, but these are not both prime: "
                         "n has more than two prime factors, so it is not an RSA modulus.")
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        raise ValueError("e has no inverse modulo phi(n), so this is not a valid RSA public key.")
    d = pow(e, -1, phi)

    out.update(factored=True, p=str(p), q=str(q), phi=str(phi), d=str(d),
               private=f"{d},{n}", seconds=round(time.perf_counter() - start, 4))
    if ciphertext.strip():
        try:
            out["plaintext"] = rsa.decrypt(ciphertext, out["private"])
        except ValueError as exc:
            out["decrypt_error"] = str(exc)
    return out
