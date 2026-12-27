# Cipher Tool

A full-stack educational cryptography and cryptanalysis workbench built with **Python + FastAPI** and a modular **vanilla HTML / CSS / JS** frontend.

It includes six ciphers (**Caesar**, **Playfair**, **Hill**, **DES**, **AES**, **RSA**), **SHA-256** hashing, two cryptanalysis attacks (**Break Caesar**, **Break RSA**), three interactive demos (**Avalanche Effect**, **ECB vs CBC**, **Digital Signature**), and two extra labs (**One-Time Pad**, **LSB Steganography**).

- **Backend:** Python + FastAPI (REST API, input validation, Swagger docs)
- **Frontend:** modular HTML / CSS / vanilla JS (ES modules, hash routing, zero build step) served by the backend
- **Algorithms:** implemented from scratch in plain Python (`Pillow` is used only for image I/O in the ECB and steganography endpoints)
- **Deployment:** Render (free tier, single service via `render.yaml`)

## Team

| # | Name |
|---|------|
| 1 | Romany fahmy (روماني فهمي) |
| 2 | Mariam Atef (مريم عاطف) |
| 3 | Maria Soliman (ماريا سليمان) |
| 4 | Amir Rushdy (امير رشدي) |

---

## Table of contents

1. [Project structure](#1-project-structure)
2. [Quick start](#2-quick-start)
3. [How it works](#3-how-it-works)
4. [API reference](#4-api-reference)
5. [Algorithms and key formats](#5-algorithms-and-key-formats)
6. [Attacks, demos and labs](#6-attacks-demos-and-labs)
7. [Testing](#7-testing)
8. [Known limitations](#8-known-limitations)
9. [Deployment](#9-deployment)

---

## 1. Project structure

```
crypto-web/
├── app.py                      # Vercel FastAPI entrypoint (puts backend/ on sys.path)
├── pyproject.toml              # Vercel Python 3.12+ config and runtime dependencies
├── backend/
│   ├── main.py                 # FastAPI app: original endpoints, router registration, static mount
│   ├── common.py               # Shared HTTP 400 validation route, MIME types, in-memory image helpers
│   ├── requirements.txt        # dependencies (runtime + tests)
│   ├── test_algorithms.py      # unit & API tests for the 7 core algorithms (unmodified)
│   ├── test_attacks.py         # unit & API tests for Break Caesar and Break RSA
│   ├── test_demos.py           # unit & API tests for Avalanche, ECB vs CBC, and Signature
│   ├── test_labs.py            # unit & API tests for One-Time Pad and LSB steganography
│   ├── algorithms/             # core cipher implementations (unmodified)
│   │   ├── __init__.py         # ALGORITHMS registry (+ Caesar key adapter)
│   │   ├── caesar.py
│   │   ├── playfair.py
│   │   ├── hill.py
│   │   ├── des.py
│   │   ├── aes.py
│   │   ├── rsa.py
│   │   └── sha256.py
│   ├── attacks/
│   │   ├── router.py           # /api/attacks/*
│   │   ├── caesar_break.py     # 26-shift chi-squared + common-words scoring
│   │   └── rsa_break.py        # Pollard's rho (Brent) + capped trial division comparison
│   ├── demos/
│   │   ├── router.py           # /api/demos/*
│   │   ├── avalanche.py        # bit-flip & round-by-round traces for DES, AES, SHA-256
│   │   ├── ecb.py              # ECB vs CBC on images and text blocks using aes.encrypt_block
│   │   └── signature.py        # chunked SHA-256 + RSA signing & verification
│   └── labs/
│       ├── router.py           # /api/labs/*
│       ├── otp.py              # secrets-based OTP + key reuse & crib-dragging
│       └── stego.py            # LSB steganography with magic header + optional AES encryption
├── frontend/
│   ├── index.html              # workbench shell
│   ├── css/
│   │   ├── base.css            # design tokens, typography, accessible controls
│   │   ├── layout.css          # sidebar rail, responsive drawer, workspace grid
│   │   └── tools.css           # bit grids, frequency bars, trace tables, diff views
│   └── js/
│       ├── app.js              # hash router, navigation, health check, keyboard shortcuts
│       ├── api.js              # fetch wrappers and safe DOM helpers (textContent only)
│       ├── state.js            # tool registry and cross-tool handoff queue
│       ├── ciphers.js          # Ciphers group (Caesar..SHA-256 + Arabic hints)
│       ├── attacks.js          # Break Caesar & Break RSA views
│       ├── demos.js            # Avalanche, ECB Demo & Digital Signature views
│       └── labs.js             # One-Time Pad & Hide in Image views
├── render.yaml                 # Render deployment config
├── .gitignore
└── README.md
```

## 2. Quick start

Requirements: **Python 3.9+**.

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Then open:

| URL | Description |
|---|---|
| http://localhost:8000 | the web workbench |
| http://localhost:8000/docs | interactive API docs (Swagger) |

## 3. How it works

All cryptography, cryptanalysis, and steganography logic runs in Python on the backend; the JavaScript frontend only renders UI state, drives data-backed animations, and calls the REST API.

Every invalid input raises `ValueError` (or fails Pydantic validation via `ReadableRoute`), which the API turns into HTTP `400` with a readable `{"detail": "..."}` message.

## 4. API reference

### Core endpoints (unchanged)

- `POST /api/encrypt` and `POST /api/decrypt` with `{"algorithm", "text", "key"}` -> `{"result"}`
- `GET /api/rsa/keygen?p=61&q=53` (or omit `p`/`q` for random primes) -> `p, q, n, phi, e, d, public, private`
- `GET /api/health` -> `{"status": "ok"}`

### Attacks (`/api/attacks`)

- `POST /api/attacks/caesar` (`{"text"}`): tries all 26 shifts, ranks them using chi-squared letter frequency plus common English word ratio, and returns all 26 candidates, letter frequency arrays, and a confidence assessment (`high` / `medium` / `low`).
- `POST /api/attacks/rsa` (`{"public_key", "ciphertext", "compare_trial"}`): factors `n` (up to 100 bits) with Pollard's rho (Brent's variant), optionally runs capped trial division (up to 1,000,000 divisors) for comparison, recovers `phi` and `d`, and decrypts `ciphertext` if provided.

### Demos (`/api/demos`)

- `POST /api/demos/avalanche` (`{"algorithm", "target", "bit", "text", "key"}`): flips one bit of the plaintext or key (for `des`, `aes`, or `sha256`), works on raw bytes, and returns round-by-round hex states and changed-bit counts.
- `POST /api/demos/ecb/image` (`multipart/form-data`: optional `file`, `key`, `size` in `64 | 96 | 128`): encrypts the built-in padlock sample or an uploaded PNG/BMP/JPG using both AES-ECB and AES-CBC and returns PNG data URLs plus block uniqueness counts.
- `POST /api/demos/ecb/text` (`{"text", "key"}`): encrypts text blocks with ECB and CBC and labels repeated ciphertext blocks.
- `POST /api/demos/signature/sign` (`{"message", "private_key"}`): hashes `message` with SHA-256 and signs the full digest in byte chunks smaller than `n`.
- `POST /api/demos/signature/verify` (`{"message", "signature", "public_key"}`): checks every signed chunk against the SHA-256 digest of `message`.

### More labs (`/api/labs`)

- `GET /api/labs/otp/key?length=16`: generates `length` random bytes using `secrets`.
- `POST /api/labs/otp/encrypt` (`{"text", "key"}`) and `POST /api/labs/otp/decrypt` (`{"ciphertext", "key"}`): XOR encryption/decryption over UTF-8 bytes with hex key/ciphertext. Rejects keys shorter than the payload.
- `POST /api/labs/otp/reuse` (`{"m1", "m2"}`): encrypts two messages under one shared key so `c1 XOR c2 = m1 XOR m2`.
- `POST /api/labs/otp/crib` (`{"xor", "crib"}`): slides a guessed word across `c1 XOR c2` and scores recovered ASCII substrings.
- `POST /api/labs/stego/capacity` (`multipart/form-data`: `file`): returns dimensions and LSB capacity in bytes.
- `POST /api/labs/stego/hide` (`multipart/form-data`: `file`, `message`, optional `password`): embeds header `CTS1` + flags + length + UTF-8 (or AES-encrypted) payload into RGB LSBs and returns a lossless PNG data URL, an amplified diff image, and sample pixel bit changes.
- `POST /api/labs/stego/extract` (`multipart/form-data`: `file`, optional `password`): extracts and verifies the `CTS1` header and returns the hidden message (or clearly reports when none is found).

## 5. Algorithms and key formats

| Algorithm | Key | Notes |
|---|---|---|
| **Caesar** | integer, e.g. `3` or `-3` | Shifts letters, keeps case, leaves non-letters unchanged. |
| **Playfair** | a word, e.g. `MONARCHY` | 5x5 square, J merged into I. Repeated pair gets `X`; odd length gets trailing `X`. |
| **Hill** | 4 or 9 integers, or 4/9-letter word | Matrix must be invertible mod 26 (`gcd(det, 26) = 1`). |
| **DES** | 8 UTF-8 bytes | ECB mode with PKCS#7 padding. Hex output. Note: every 8th key bit is a parity bit and ignored by DES. |
| **AES** | 16 / 24 / 32 UTF-8 bytes | CBC mode, PKCS#7 padding, random 16-byte IV prepended to hex output. |
| **RSA** | `e,n` (public) / `d,n` (private) | Educational RSA with primes `< 10^12` and up to 8-bit blocks. |
| **SHA-256** | no key | One-way hash, 64 lowercase hex characters. |

## 6. Attacks, demos and labs

- **Break Caesar:** Brute-forces all 26 shifts. Works reliably on English sentences (~30+ letters), and explicitly warns when text is too short or non-English.
- **Break RSA:** Pollard's rho (Brent's variant) runs in roughly `O(sqrt(p))` steps, breaking moduli with primes up to `10^12` in under a second, while 2048-bit RSA (`p ~ 2^1024`) would require `~2^512` steps. Input is capped at 100 bits and 8 seconds.
- **Avalanche Effect:** Flips any selected input or key bit on raw bytes (even when the flipped byte is invalid UTF-8) and verifies round-by-round propagation against the original algorithms.
- **ECB Demo:** Built directly on `aes.encrypt_block`. Images are downscaled (`64`, `96`, or `128` px) so pure-Python AES responds quickly.
- **Digital Signature:** Signs every byte chunk of the full 256-bit SHA-256 digest below `n` (teaching scheme without RSA-PSS padding).
- **One-Time Pad:** Uses `secrets.token_bytes`, full UTF-8 bytes, and includes a two-time pad crib-dragging lab.
- **Hide in Image (LSB):** Processes images strictly in memory (max 4 MB / 20 MP upload to stay within Vercel's 4.5 MB request limit, scaled to at most 500 KP when hiding so PNG responses stay under 4.5 MB), accepts PNG/BMP/JPG covers, and always outputs PNG so compression cannot destroy the LSBs.

## 7. Testing

```bash
cd backend
pip install -r requirements.txt
pytest
```

The test suite (**158 tests**) covers:

- All 47 original tests in `test_algorithms.py` (unmodified)
- Break Caesar (shifts, scoring, short/non-English warnings, 400 validation) and Break RSA (Brent trace, trial division cap, `10^12` primes, error cases) in `test_attacks.py`
- Avalanche trace parity against original `des.py`, `aes.py`, and `sha256.py`, DES parity bits, non-UTF-8 byte flips, ECB vs CBC reference parity, and signature tampering in `test_demos.py`
- OTP Unicode roundtrips, short-key rejection, key reuse & crib dragging, and LSB steganography across PNG/BMP/JPG with password protection and upload error handling in `test_labs.py`

## 8. Known limitations

This is an educational project.

1. **Playfair and Hill** normalize text (uppercase, J->I, inserted `X`).
2. **Educational RSA and Signatures** use small primes (`< 10^12`) and lack OAEP/PSS padding.
3. **DES** uses ECB mode and a 56-bit effective key; **stego password encryption** derives an AES key with a single SHA-256 hash rather than a slow KDF like PBKDF2/Argon2.
4. **Pure-Python AES** is intentionally slow on large images, so ECB Demo downscales inputs (`64/96/128` px) and Stego caps covers at 1 MP.
5. **Keys travel in plain JSON** and CORS is open (`*`) for development.

## 9. Deployment

The backend serves the frontend directly, so the entire app deploys as one service on either **Vercel** or **Render**.

### Vercel

The root [app.py](app.py) and [pyproject.toml](pyproject.toml) configure Vercel's Python runtime (`[tool.vercel] entrypoint = "app:app"`, Python 3.12+, runtime dependencies only) and serve both `/api/*` and `frontend/`:

1. Push the repository to GitHub (or run `vercel` / `vercel --prod` from the repo root).
2. In Vercel: **Add New -> Project** -> import the repository (leave Root Directory as `./`).
3. Deploy — Vercel detects `pyproject.toml` and `app:app` automatically.

### Render (free tier)

Uses [render.yaml](render.yaml):

1. Push the repository to GitHub.
2. Render -> **New +** -> **Blueprint** -> select the repository.
3. Open the generated `https://...onrender.com` URL.
