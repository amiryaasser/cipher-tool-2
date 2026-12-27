"""Small helpers shared by the new routers (attacks/, demos/, labs/).

- ReadableRoute: any ValueError raised by our modules, and any request that does
  not match the expected fields, becomes HTTP 400 with one readable `detail`
  sentence, just like the original /api/encrypt endpoint.
- read_image / png_data_url: in-memory image upload and output (nothing is saved).
"""
import base64
import io
import mimetypes

from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from PIL import Image, ImageOps

# Some Windows machines map .js / .css to text/plain in the registry, and the
# browser then refuses to load the frontend files. Register the right types.
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("text/css", ".css")

MAX_UPLOAD_BYTES = 4 * 1000 * 1000       # 4 MB (fits under Vercel's 4.5 MB request limit)
MAX_UPLOAD_PIXELS = 20_000_000           # about a 12-20 MP phone photo
IMAGE_FORMATS = ("PNG", "BMP", "JPEG")


class ReadableRoute(APIRoute):
    """Route class that turns ValueError and validation errors into HTTP 400."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def wrapped(request):
            try:
                return await handler(request)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            except RequestValidationError as exc:
                err = exc.errors()[0]
                field = ".".join(str(p) for p in err.get("loc", [])[1:]) or "request"
                raise HTTPException(400, f"Invalid {field}: {err.get('msg', 'bad value')}")

        return wrapped


async def read_image(upload):
    """Read an uploaded PNG / BMP / JPG fully in memory and return a PIL image."""
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if not data:
        raise ValueError("The uploaded file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("Image is too large: the limit is 4 MB.")
    try:
        img = Image.open(io.BytesIO(data))
    except Exception:
        raise ValueError("Could not read this file as an image. Use PNG, BMP or JPG.")
    if img.format not in IMAGE_FORMATS:
        raise ValueError(f"Unsupported image type ({img.format}). Use PNG, BMP or JPG.")
    if img.width * img.height > MAX_UPLOAD_PIXELS:
        raise ValueError("Image has too many pixels: the limit is 20 megapixels.")
    try:
        img.load()
        # phones store rotation in EXIF; apply it so we match what the browser shows
        img = ImageOps.exif_transpose(img)
    except Exception:
        raise ValueError("The image file is damaged or incomplete.")
    return img


def png_data_url(img):
    """Encode a PIL image as a PNG data URL the browser can show directly."""
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=False)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
