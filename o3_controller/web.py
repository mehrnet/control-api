"""Static application files; never expose files outside the web root."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import FileResponse


def web_root() -> Path:
    return Path(os.environ.get('O3_WEB_ROOT', Path(__file__).resolve().parent.parent / 'web')).resolve()


def static_file(name: str) -> FileResponse:
    root = web_root()
    path = (root / name).resolve()
    if not path.is_relative_to(root) or any(part.startswith('.') for part in Path(name).parts):
        raise HTTPException(status_code=404, detail='Not found')
    if not path.is_file() or path.suffix.lower() not in {'.html','.css','.js','.svg','.png','.ico','.woff','.woff2','.webmanifest'}:
        raise HTTPException(status_code=404, detail='Not found')
    return FileResponse(path, headers={'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'})
