"""Vercel FastAPI entrypoint.

Adds `backend/` to sys.path so internal imports like `from algorithms import ...`
work identically whether launched via `app:app` at the repo root (Vercel) or
`uvicorn main:app` inside `backend/` (local dev and Render).
"""
from pathlib import Path
import sys

BACKEND_DIR = str(Path(__file__).resolve().parent / "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from main import app  # noqa: E402, F401
