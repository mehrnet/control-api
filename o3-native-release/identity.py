"""Certificate-bound sessions for native node adapters.

The caller must validate the TLS certificate chain before calling this module.
"""
import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping

_PANEL = re.compile(r"[a-zA-Z0-9_.-]{1,128}\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")

@dataclass(frozen=True)
class _Session:
    panel: str
    fingerprint: str
    deadline: float

class NativeIdentity:
    """Map validated peer certificates to panels and bind sessions to certificates."""

    def __init__(self, certificates: Mapping[str, str], *, ttl: float = 300,
                 clock: Callable[[], float] = time.monotonic):
        if ttl <= 0 or not certificates:
            raise ValueError("a positive TTL and certificate identities are required")
        self._certificates = {}
        for fingerprint, panel in certificates.items():
            if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint):
                raise ValueError("invalid SHA-256 certificate fingerprint")
            if not isinstance(panel, str) or not _PANEL.fullmatch(panel):
                raise ValueError("invalid panel identity")
            self._certificates[fingerprint] = panel
        self._ttl, self._clock = ttl, clock
        self._sessions = {}
        self._lock = threading.Lock()

    def _identity(self, certificate: bytes) -> tuple[str, str]:
        if not isinstance(certificate, bytes) or not certificate:
            raise PermissionError("client certificate required")
        fingerprint = hashlib.sha256(certificate).hexdigest()
        panel = self._certificates.get(fingerprint)
        if panel is None:
            raise PermissionError("unknown client certificate")
        return fingerprint, panel

    def identify(self, verified_certificate: bytes) -> str:
        """Return the panel for a certificate already validated by TLS."""
        return self._identity(verified_certificate)[1]

    def connect(self, verified_certificate: bytes) -> str:
        fingerprint, panel = self._identity(verified_certificate)
        token = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            self._sessions = {k: v for k, v in self._sessions.items() if v.deadline > now}
            self._sessions[token] = _Session(panel, fingerprint, now + self._ttl)
        return token

    def authenticate(self, verified_certificate: bytes, token: str) -> str:
        fingerprint, panel = self._identity(verified_certificate)
        if not isinstance(token, str) or not token.isascii() or len(token) > 256:
            raise PermissionError("invalid session")
        with self._lock:
            session = self._sessions.get(token)
            if session is None or session.deadline <= self._clock():
                self._sessions.pop(token, None)
                raise PermissionError("expired or unknown session")
            if session.panel != panel or not hmac.compare_digest(session.fingerprint, fingerprint):
                raise PermissionError("session is bound to another certificate")
            self._sessions[token] = _Session(panel, fingerprint, self._clock() + self._ttl)
            return panel

    def disconnect(self, verified_certificate: bytes, token: str) -> None:
        self.authenticate(verified_certificate, token)
        with self._lock:
            self._sessions.pop(token, None)

class APIKeyIdentity:
    """Authenticate PasarGuard UUID keys against unique panel identities.

    Keys are stored as SHA-256 digests, not plaintext. The transport must use
    TLS; this class does not authenticate the server or encrypt requests.
    """

    def __init__(self, digests: Mapping[str, str]):
        if not digests:
            raise ValueError("API key identities are required")
        self._entries = []
        for digest, panel in digests.items():
            if not isinstance(digest, str) or not _FINGERPRINT.fullmatch(digest):
                raise ValueError("invalid SHA-256 key digest")
            if not isinstance(panel, str) or not _PANEL.fullmatch(panel):
                raise ValueError("invalid panel identity")
            self._entries.append((digest, panel))

    def authenticate(self, key: str) -> str:
        import uuid
        try:
            if not isinstance(key, str):
                raise ValueError("invalid key")
            canonical = str(uuid.UUID(key))
            if not hmac.compare_digest(key, canonical):
                raise ValueError("noncanonical key")
            digest = hashlib.sha256(key.encode("ascii")).hexdigest()
        except (ValueError, AttributeError, UnicodeError):
            raise PermissionError("invalid API key") from None
        result = None
        for candidate, panel in self._entries:
            if hmac.compare_digest(candidate, digest):
                result = panel
        if result is None:
            raise PermissionError("unknown API key")
        return result
