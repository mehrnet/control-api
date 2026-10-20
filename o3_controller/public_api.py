"""Small, credential-free compatibility surface for MehrControl clients.

The static frontend used to talk to the retired MehrControl API directly.
Keeping the response construction outside ``app.py`` makes the compatibility
boundary explicit and prevents public routes from accidentally serializing
controller store objects containing credentials.
"""
from __future__ import annotations

from typing import Any


def public_health(*, version: str, ready: bool) -> dict[str, Any]:
    return {
        "ok": bool(ready),
        "service": "o3-controller",
        "version": str(version or "unknown"),
        "website": {
            "name": "MehrControl",
            "url": "https://control.mehrnet.com",
        },
        # Retained for the old shell contract. Provider/account details are
        # deliberately never exposed by this unauthenticated endpoint.
        "currencies": [],
        "networks": [],
        "providerTypes": [],
        "rates": {
            "baseCurrency": "USD",
            "provider": None,
            "status": "unavailable",
            "fetchedAt": None,
            "expiresAt": None,
            "assets": [],
        },
    }


def public_plans(config: Any = None) -> dict[str, Any]:
    """Return only an explicitly configured public plan catalog.

    An empty mapping tells current clients to retain their bundled catalog.
    This is safer than deriving billing data from private account state.
    """
    return {
        "ok": True,
        "plansConfig": dict(config) if isinstance(config, dict) else {},
    }


def public_panels() -> dict[str, Any]:
    """Compatibility response without leaking customer panel inventory."""
    return {"ok": True, "panels": []}
