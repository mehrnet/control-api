from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


BEDROCK_PORT = 63002


class BedrockError(RuntimeError):
    pass


def _address(zone: dict[str, Any]) -> str:
    return str(zone.get("observed_ipv4") or zone.get("address") or "").strip()


def _request(zone: dict[str, Any], path: str, *, method: str = "GET",
             body: bytes | None = None, headers: dict[str, str] | None = None,
             timeout: float = 8.0) -> tuple[bytes, dict[str, str]]:
    address = _address(zone)
    node_id = str(zone.get("bedrock_id") or "")
    secret = str(zone.get("bedrock_secret") or "")
    if not address or not node_id or not secret:
        raise BedrockError("Bedrock credentials or node address are missing")
    request = urllib.request.Request(
        f"http://{address}:{BEDROCK_PORT}{path}", data=body, method=method,
        headers={"Authorization": f"Bearer {node_id}:{secret}", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read(), dict(response.headers.items())
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        detail = ""
        if isinstance(exc, urllib.error.HTTPError):
            try:
                detail = exc.read(2048).decode(errors="replace")
            except OSError:
                pass
        raise BedrockError(f"Bedrock request failed: {exc}{': ' + detail if detail else ''}") from exc


def status(zone: dict[str, Any]) -> dict[str, Any]:
    body, _ = _request(zone, "/v1/status", timeout=4)
    value = json.loads(body)
    if str(value.get("node_id")) != str(zone.get("bedrock_id")):
        raise BedrockError("Bedrock returned a different node identity")
    return value


def execute(zone: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    body, _ = _request(
        zone, "/v1/exec", method="POST",
        body=json.dumps(payload, separators=(",", ":")).encode(),
        headers={"Content-Type": "application/json"},
        timeout=min(310, max(10, int(payload.get("timeout_seconds") or 30) + 5)),
    )
    return json.loads(body)


def read_file(zone: dict[str, Any], path: str) -> tuple[bytes, dict[str, str]]:
    return _request(zone, "/v1/files?" + urllib.parse.urlencode({"path": path}), timeout=15)


def write_file(zone: dict[str, Any], path: str, body: bytes, *, sha256: str,
               mode: str = "0600") -> dict[str, Any]:
    result, _ = _request(
        zone, "/v1/files?" + urllib.parse.urlencode({"path": path}), method="PUT",
        body=body, headers={"Content-Type": "application/octet-stream",
                            "X-O3-SHA256": sha256, "X-O3-Mode": mode}, timeout=30,
    )
    return json.loads(result)
