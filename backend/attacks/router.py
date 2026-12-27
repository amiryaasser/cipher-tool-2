"""HTTP routes for the attacks: /api/attacks/..."""
from fastapi import APIRouter
from pydantic import BaseModel

from common import ReadableRoute
from . import caesar_break, rsa_break

router = APIRouter(prefix="/api/attacks", tags=["attacks"], route_class=ReadableRoute)


class CaesarReq(BaseModel):
    text: str = ""


class RsaReq(BaseModel):
    public_key: str = ""
    ciphertext: str = ""
    compare_trial: bool = True


@router.post("/caesar")
def break_caesar(req: CaesarReq):
    """Try all 26 shifts and rank them by how English they look."""
    return caesar_break.break_caesar(req.text)


@router.post("/rsa")
def break_rsa(req: RsaReq):
    """Factor n from a public key "e,n", recover d and (optionally) decrypt."""
    return rsa_break.break_rsa(req.public_key, req.ciphertext, req.compare_trial)
