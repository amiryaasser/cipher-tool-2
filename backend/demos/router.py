"""HTTP routes for the demos: /api/demos/..."""
from typing import Optional

from fastapi import APIRouter, File, Form, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from common import ReadableRoute, read_image
from . import avalanche, ecb, signature

router = APIRouter(prefix="/api/demos", tags=["demos"], route_class=ReadableRoute)


class AvalancheReq(BaseModel):
    algorithm: str = ""
    target: str = "plaintext"
    bit: int = 0
    text: str = ""
    key: str = ""


class EcbTextReq(BaseModel):
    text: str = ""
    key: str = ""


class SignReq(BaseModel):
    message: str = ""
    private_key: str = ""


class VerifyReq(BaseModel):
    message: str = ""
    signature: str = ""
    public_key: str = ""


@router.post("/avalanche")
def run_avalanche(req: AvalancheReq):
    """Flip one bit of the text or key and compare both outputs round by round."""
    return avalanche.avalanche(req.algorithm, req.target, req.bit, req.text, req.key)


@router.post("/ecb/image")
async def ecb_image(file: Optional[UploadFile] = File(None),
                    key: str = Form("YELLOW SUBMARINE"), size: int = Form(96)):
    """Encrypt an image (or the built-in sample) with AES-ECB and AES-CBC."""
    img = await read_image(file) if file is not None and file.filename else None
    # pure-Python AES takes a moment: run it off the event loop
    return await run_in_threadpool(ecb.image_demo, img, key, size)


@router.post("/ecb/text")
def ecb_text(req: EcbTextReq):
    """Encrypt text with ECB and CBC and mark repeated ciphertext blocks."""
    return ecb.text_demo(req.text, req.key)


@router.post("/signature/sign")
def sign(req: SignReq):
    return signature.sign(req.message, req.private_key)


@router.post("/signature/verify")
def verify(req: VerifyReq):
    return signature.verify(req.message, req.signature, req.public_key)
