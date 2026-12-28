"""Read-only endpoint to inspect the backend Python source of each tool.

Uses an explicit allowlist mapping tool IDs to their backend source files so
arbitrary paths can never be read.
"""
from pathlib import Path
from fastapi import APIRouter

from common import ReadableRoute

BACKEND_ROOT = Path(__file__).resolve().parent

TOOL_FILES = {
    "caesar": "algorithms/caesar.py",
    "playfair": "algorithms/playfair.py",
    "hill": "algorithms/hill.py",
    "des": "algorithms/des.py",
    "aes": "algorithms/aes.py",
    "rsa": "algorithms/rsa.py",
    "sha256": "algorithms/sha256.py",
    "break-caesar": "attacks/caesar_break.py",
    "break-rsa": "attacks/rsa_break.py",
    "avalanche": "demos/avalanche.py",
    "ecb": "demos/ecb.py",
    "signature": "demos/signature.py",
    "otp": "labs/otp.py",
    "stego": "labs/stego.py",
}

router = APIRouter(prefix="/api/source", tags=["source"], route_class=ReadableRoute)


@router.get("/{tool_id}")
def get_tool_source(tool_id: str):
    """Return the Python source code for one of the 14 workbench tools."""
    rel = TOOL_FILES.get(tool_id.lower())
    if not rel:
        raise ValueError(f"Unknown tool '{tool_id}'.")
    path = (BACKEND_ROOT / rel).resolve()
    if BACKEND_ROOT not in path.parents or not path.is_file():
        raise ValueError("Source file is unavailable.")
    code = path.read_text(encoding="utf-8")
    return {
        "tool": tool_id.lower(),
        "path": f"backend/{rel}",
        "lines": code.count("\n") + 1,
        "code": code,
    }
