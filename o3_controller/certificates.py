from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

from .dns import CloudflareClient, CloudflareError, normalize_name
from .store import Store


class CertificateError(RuntimeError):
    pass


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat()


def _hostname(value: str) -> str | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    host: str | None = None
    try:
        parsed = urllib.parse.urlsplit(raw if "://" in raw else "//" + raw)
        host = parsed.hostname or raw.split("/", 1)[0].rsplit(":", 1)[0]
        host = normalize_name(host.removeprefix("*."))
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host if host and "." in host else None


class CertificateService:
    """Issue and retain panel-scoped wildcard certificates via DNS-01.

    The controller is the only component that receives Cloudflare credentials.
    Agents and panel APIs receive certificate files only in a later deployment
    stage, which keeps DNS authority out of the data plane.
    """

    def __init__(self, store: Store, data_dir: Path, *,
                 cloudflare_factory: Callable[..., CloudflareClient] = CloudflareClient,
                 runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                 propagation_seconds: int = 30):
        self.store = store
        self.root = Path(data_dir) / "certificates"
        self.cloudflare_factory = cloudflare_factory
        self.runner = runner
        self.propagation_seconds = max(10, int(propagation_seconds))
        self._issuance_lock = threading.Lock()
        self._zones_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    @staticmethod
    def _cert_name(panel_id: str, domain: str) -> str:
        panel = re.sub(r"[^a-z0-9-]+", "-", panel_id.lower()).strip("-")[:20] or "panel"
        digest = hashlib.sha256(f"{panel_id}\0{domain}".encode()).hexdigest()[:12]
        return f"o3-{panel}-{digest}"

    def _dns(self, panel_id: str) -> tuple[dict[str, Any], CloudflareClient]:
        config = self.store.panel_dns_connection(panel_id)
        if not config or config.get("dns_provider") != "cloudflare" or not config.get("dns_api_token"):
            raise CertificateError("panel has no usable Cloudflare DNS credentials")
        proxy_url = str(config.get("proxy_url") or "")
        client = (
            self.cloudflare_factory(str(config["dns_account_id"]), str(config["dns_api_token"]),
                                    proxy_url=proxy_url)
            if proxy_url else self.cloudflare_factory(
                str(config["dns_account_id"]), str(config["dns_api_token"])
            )
        )
        return config, client

    def _zones(self, panel_id: str, *, refresh: bool = False) -> list[dict[str, Any]]:
        import time

        config, client = self._dns(panel_id)
        key = str(config["dns_account_id"])
        cached = self._zones_cache.get(key)
        if not refresh and cached and time.monotonic() - cached[0] < 300:
            return cached[1]
        try:
            zones = [
                {**zone, "name": normalize_name(str(zone["name"]))}
                for zone in client.list_zones()
                if zone.get("name")
            ]
        except CloudflareError as exc:
            raise CertificateError(str(exc)) from exc
        zones.sort(key=lambda row: len(row["name"]), reverse=True)
        self._zones_cache[key] = (time.monotonic(), zones)
        return zones

    def inventory(self, panel_id: str) -> dict[str, Any]:
        if self.store.panel_config(panel_id) is None:
            raise KeyError(panel_id)
        try:
            zones = self._zones(panel_id)
            dns_configured = True
            dns_error = None
        except CertificateError as exc:
            zones = []
            dns_configured = False
            dns_error = str(exc)
        counts: dict[str, set[str]] = {}
        for raw in self.store.panel_hostnames(panel_id):
            host = _hostname(raw)
            if not host:
                continue
            zone = next(
                (item for item in zones if host == item["name"] or host.endswith("." + item["name"])),
                None,
            )
            if zone:
                counts.setdefault(str(zone["name"]), set()).add(host)
        current = {
            row["domain"]: row for row in self.store.managed_certificates(panel_id)
        }
        domains = []
        for domain in sorted(set(counts) | set(current)):
            row = current.get(domain) or {
                "panel_id": panel_id, "domain": domain, "managed": False,
                "include_apex": True, "include_wildcard": True,
                "status": "disabled", "generation": 0,
                "not_before": None, "not_after": None, "next_renewal_at": None,
                "last_attempt_at": None, "last_success_at": None, "last_error": None,
            }
            row = dict(row)
            hosts = sorted(counts.get(domain, set()))
            row["associated_hosts"] = hosts
            row["associated"] = bool(hosts)
            if row.get("generation"):
                base = f"/api/v1/panels/{urllib.parse.quote(panel_id, safe='')}/certificates/{urllib.parse.quote(domain, safe='')}"
                row["downloads"] = {
                    "fullchain": base + "/fullchain.pem",
                    "privkey": base + "/privkey.pem",
                }
            else:
                row["downloads"] = None
            domains.append(row)
        summary = {
            "total": len(domains),
            "managed": sum(1 for row in domains if row.get("managed")),
            "active": sum(1 for row in domains if row.get("status") == "active"),
            "errors": sum(1 for row in domains if row.get("status") == "error"),
        }
        return {
            "domains": domains, "summary": summary,
            "dns_configured": dns_configured, "error": dns_error,
        }

    def configure(self, panel_id: str, domain: str, *, managed: bool,
                  include_apex: bool = True, include_wildcard: bool = True) -> dict[str, Any]:
        normalized = normalize_name(domain)
        available = {row["domain"] for row in self.inventory(panel_id)["domains"] if row["associated"]}
        existing = self.store.managed_certificate(panel_id, normalized)
        if normalized not in available and existing is None:
            raise CertificateError("domain is not associated with this panel's current hosts")
        if managed:
            zones = {str(row["name"]) for row in self._zones(panel_id, refresh=True)}
            if normalized not in zones:
                raise CertificateError("domain is not an active zone in this panel's Cloudflare account")
        return self.store.set_managed_certificate(
            panel_id, normalized, managed=managed,
            include_apex=include_apex, include_wildcard=include_wildcard,
            cert_name=self._cert_name(panel_id, normalized),
        )

    def _run_certbot(self, row: dict[str, Any], token: str, *, force: bool) -> tuple[Path, Path]:
        config_dir = self.root / "acme"
        work_dir = self.root / "work"
        logs_dir = self.root / "logs"
        for directory in (config_dir, work_dir, logs_dir):
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
        credentials_fd, credentials_name = tempfile.mkstemp(prefix="cf-", suffix=".ini", dir=self.root)
        credentials = Path(credentials_name)
        try:
            os.fchmod(credentials_fd, 0o600)
            with os.fdopen(credentials_fd, "w") as handle:
                handle.write("dns_cloudflare_api_token = " + token + "\n")
            identifiers = []
            if row["include_apex"]:
                identifiers.extend(["-d", str(row["domain"])])
            if row["include_wildcard"]:
                identifiers.extend(["-d", "*." + str(row["domain"])])
            command = [
                "certbot", "certonly", "--non-interactive", "--agree-tos",
                "--register-unsafely-without-email", "--no-eff-email",
                "--dns-cloudflare", "--dns-cloudflare-credentials", str(credentials),
                "--dns-cloudflare-propagation-seconds", str(self.propagation_seconds),
                "--preferred-challenges", "dns-01", "--key-type", "ecdsa",
                "--elliptic-curve", "secp256r1", "--cert-name", str(row["cert_name"]),
                "--config-dir", str(config_dir), "--work-dir", str(work_dir),
                "--logs-dir", str(logs_dir), *identifiers,
            ]
            if force:
                command.append("--force-renewal")
            result = self.runner(
                command, text=True, capture_output=True, timeout=600, check=False,
            )
            if result.returncode:
                output = (result.stderr or result.stdout or "certbot failed").strip()
                raise CertificateError(output[-1800:])
            live = config_dir / "live" / str(row["cert_name"])
            fullchain, privkey = live / "fullchain.pem", live / "privkey.pem"
            if not fullchain.is_file() or not privkey.is_file():
                raise CertificateError("certbot completed without producing the certificate files")
            return fullchain, privkey
        finally:
            credentials.unlink(missing_ok=True)

    def _activate(self, row: dict[str, Any], source_chain: Path,
                  source_key: Path) -> dict[str, Any]:
        fullchain = source_chain.read_bytes()
        private_key = source_key.read_bytes()
        certificate = x509.load_pem_x509_certificate(fullchain)
        key = serialization.load_pem_private_key(private_key, password=None)
        cert_public = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        key_public = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if cert_public != key_public:
            raise CertificateError("issued certificate and private key do not match")
        names = {
            value.value.lower()
            for value in certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
        }
        expected = set()
        if row["include_apex"]:
            expected.add(str(row["domain"]).lower())
        if row["include_wildcard"]:
            expected.add("*." + str(row["domain"]).lower())
        if not expected.issubset(names):
            raise CertificateError("issued certificate does not contain every requested identifier")
        generation = int(row["generation"]) + 1
        target = self.root / "managed" / str(row["cert_name"]) / f"g{generation}"
        target.mkdir(parents=True, exist_ok=True)
        os.chmod(target, 0o700)
        chain_target, key_target = target / "fullchain.pem", target / "privkey.pem"
        for path, content, mode in (
            (chain_target, fullchain, 0o644), (key_target, private_key, 0o600),
        ):
            temporary = path.with_suffix(path.suffix + ".tmp")
            temporary.write_bytes(content)
            os.chmod(temporary, mode)
            temporary.replace(path)
        not_before = _utc(certificate.not_valid_before_utc)
        not_after = _utc(certificate.not_valid_after_utc)
        lifetime = not_after - not_before
        renewal = not_before + lifetime * 2 / 3
        minimum = datetime.now(timezone.utc) + timedelta(hours=1)
        if renewal < minimum:
            renewal = minimum
        result = self.store.complete_certificate_issuance(
            str(row["panel_id"]), str(row["domain"]),
            fullchain_path=str(chain_target), privkey_path=str(key_target),
            fingerprint=certificate.fingerprint(hashes.SHA256()).hex(),
            serial_number=format(certificate.serial_number, "x"),
            not_before=_iso(not_before), not_after=_iso(not_after),
            next_renewal_at=_iso(renewal),
        )
        # Keep the current and previous activated copies for rollback.
        generations = sorted(target.parent.glob("g*"), key=lambda path: path.name, reverse=True)
        for stale in generations[2:]:
            shutil.rmtree(stale, ignore_errors=True)
        return result

    def issue(self, panel_id: str, domain: str, *, force: bool = False) -> dict[str, Any]:
        with self._issuance_lock:
            row = self.store.begin_certificate_issuance(panel_id, normalize_name(domain), force=force)
            if row is None:
                current = self.store.managed_certificate(panel_id, normalize_name(domain))
                if current is None:
                    raise KeyError((panel_id, domain))
                if not current.get("managed"):
                    raise CertificateError("managed TLS is disabled for this domain")
                return current
            try:
                config, _ = self._dns(panel_id)
                zones = {str(item["name"]) for item in self._zones(panel_id, refresh=True)}
                if row["domain"] not in zones:
                    raise CertificateError("domain is no longer available in the Cloudflare account")
                chain, key = self._run_certbot(
                    row, str(config["dns_api_token"]), force=force or bool(row["generation"])
                )
                return self._activate(row, chain, key)
            except Exception as exc:
                retry = datetime.now(timezone.utc) + timedelta(hours=1)
                self.store.fail_certificate_issuance(
                    panel_id, str(row["domain"]), str(exc), _iso(retry)
                )
                if isinstance(exc, CertificateError):
                    raise
                raise CertificateError(str(exc)) from exc

    def process_due(self, limit: int = 1) -> dict[str, Any]:
        results = []
        for row in self.store.due_certificates(limit):
            try:
                results.append({"panel_id": row["panel_id"], "domain": row["domain"],
                                "status": "active", "certificate": self.issue(
                                    str(row["panel_id"]), str(row["domain"])
                                )})
            except Exception as exc:
                results.append({"panel_id": row["panel_id"], "domain": row["domain"],
                                "status": "error", "error": str(exc)})
        return {"processed": len(results), "results": results}

    def file(self, panel_id: str, domain: str, kind: str) -> Path:
        row = self.store.managed_certificate(panel_id, normalize_name(domain), include_paths=True)
        if row is None or not row.get("generation"):
            raise KeyError((panel_id, domain))
        key = "fullchain_path" if kind == "fullchain" else "privkey_path"
        path = Path(str(row.get(key) or "")).resolve()
        managed_root = (self.root / "managed").resolve()
        if managed_root not in path.parents or not path.is_file():
            raise CertificateError("certificate artifact is unavailable")
        return path
