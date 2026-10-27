from __future__ import annotations

import hashlib
import os
import secrets
import stat
import time
from pathlib import Path
from typing import Any


class BlobSpoolError(RuntimeError):
    """Raised when a staged Flow payload is missing or fails verification."""


class FileBlobSpool:
    """Private, content-verified storage for payloads too large for job JSON."""

    def __init__(self, root: Path, *, max_bytes: int = 16 << 20):
        self.root = Path(root)
        self.max_bytes = int(max_bytes)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)

    def _path(self, blob_id: str) -> Path:
        selected = str(blob_id or "")
        if len(selected) != 48 or any(ch not in "0123456789abcdef" for ch in selected):
            raise BlobSpoolError("invalid staged blob id")
        return self.root / f"{selected}.blob"

    def stage(self, body: bytes) -> dict[str, Any]:
        value = bytes(body)
        if len(value) > self.max_bytes:
            raise BlobSpoolError("staged blob exceeds the configured size limit")
        blob_id = secrets.token_hex(24)
        destination = self._path(blob_id)
        temporary = self.root / f".{blob_id}.{secrets.token_hex(8)}.tmp"
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
        )
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            destination.chmod(0o600)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return {
            "blob_id": blob_id,
            "sha256": hashlib.sha256(value).hexdigest(),
            "size": len(value),
        }

    def read(self, blob_id: str, *, sha256: str, size: int) -> bytes:
        path = self._path(blob_id)
        try:
            metadata = path.lstat()
        except FileNotFoundError as exc:
            raise BlobSpoolError("staged blob is missing or expired") from exc
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != int(size):
            raise BlobSpoolError("staged blob metadata does not match")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            value = stream.read(self.max_bytes + 1)
        if len(value) > self.max_bytes or len(value) != int(size):
            raise BlobSpoolError("staged blob size does not match")
        if not secrets.compare_digest(
            hashlib.sha256(value).hexdigest(), str(sha256 or ""),
        ):
            raise BlobSpoolError("staged blob digest does not match")
        return value

    def delete(self, blob_id: str) -> None:
        self._path(blob_id).unlink(missing_ok=True)

    def prune(self, *, older_than_seconds: int = 86_400) -> dict[str, int]:
        cutoff = time.time() - max(60, int(older_than_seconds))
        removed = 0
        removed_bytes = 0
        for path in self.root.glob("*.blob"):
            try:
                metadata = path.lstat()
                if (
                    stat.S_ISREG(metadata.st_mode)
                    and metadata.st_mtime < cutoff
                ):
                    path.unlink()
                    removed += 1
                    removed_bytes += int(metadata.st_size)
            except FileNotFoundError:
                continue
        return {"removed": removed, "removed_bytes": removed_bytes}


__all__ = ["BlobSpoolError", "FileBlobSpool"]
