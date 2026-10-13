"""Static application files; never expose files outside the web root."""
from __future__ import annotations

import os
import mimetypes
from functools import lru_cache
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import Response


def web_root() -> Path:
    return Path(os.environ.get('O3_WEB_ROOT', Path(__file__).resolve().parent.parent / 'web')).resolve()


@lru_cache(maxsize=64)
def _static_bytes(path: str) -> bytes:
    return Path(path).read_bytes()


def static_file(name: str) -> Response:
    root = web_root()
    path = (root / name).resolve()
    if not path.is_relative_to(root) or any(part.startswith('.') for part in Path(name).parts):
        raise HTTPException(status_code=404, detail='Not found')
    if not path.is_file() or path.suffix.lower() not in {'.html','.css','.js','.svg','.png','.ico','.woff','.woff2','.webmanifest'}:
        raise HTTPException(status_code=404, detail='Not found')
    # A plain ASGI response is intentional here. FileResponse may abort its
    # send when minimal ASGI clients report disconnect immediately after the
    # request body; that made otherwise healthy replicas return a zero-byte UI
    # under some Python/Starlette combinations. Static assets are small and the
    # bounded process-local cache avoids repeated disk reads.
    media_type = mimetypes.guess_type(path.name)[0] or 'application/octet-stream'
    return Response(
        content=_static_bytes(str(path)), media_type=media_type,
        headers={'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'},
    )
