"""HTTP routes for the labs: /api/labs/..."""
from typing import Optional

from fastapi import APIRouter, File, Form, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from common import ReadableRoute, read_image
from . import otp, stego

router = APIRouter(prefix="/api/labs", tags=["labs"], route_class=ReadableRoute)


class OtpEncryptReq(BaseModel):
    text: str = ""
    key: str = ""


class OtpDecryptReq(BaseModel):
    ciphertext: str = ""
    key: str = ""


class ReuseReq(BaseModel):
    m1: str = ""
    m2: str = ""


class CribReq(BaseModel):
    xor: str = ""
    crib: str = ""


async def _image(file):
    if file is None or not file.filename:
        raise ValueError("Choose an image first (PNG, BMP or JPG).")
    return await read_image(file)


# ---------- One-Time Pad ----------
@router.get("/otp/key")
def otp_key(length: int = 16):
    """Random key of `length` bytes from the `secrets` module, as hex."""
    return otp.generate_key(length)


@router.post("/otp/encrypt")
def otp_encrypt(req: OtpEncryptReq):
    return otp.encrypt(req.text, req.key)


@router.post("/otp/decrypt")
def otp_decrypt(req: OtpDecryptReq):
    return otp.decrypt(req.ciphertext, req.key)


@router.post("/otp/reuse")
def otp_reuse(req: ReuseReq):
    """Encrypt two messages with the SAME key and show that c1 XOR c2 = m1 XOR m2."""
    return otp.key_reuse(req.m1, req.m2)


@router.post("/otp/crib")
def otp_crib(req: CribReq):
    return otp.crib_drag(req.xor, req.crib)


# ---------- LSB steganography ----------
@router.post("/stego/capacity")
async def stego_capacity(file: Optional[UploadFile] = File(None)):
    return stego.capacity(await _image(file))


@router.post("/stego/hide")
async def stego_hide(file: Optional[UploadFile] = File(None),
                     message: str = Form(""), password: str = Form("")):
    img = await _image(file)
    return await run_in_threadpool(stego.hide, img, message, password)


@router.post("/stego/extract")
async def stego_extract(file: Optional[UploadFile] = File(None), password: str = Form("")):
    img = await _image(file)
    return await run_in_threadpool(stego.extract, img, password)
