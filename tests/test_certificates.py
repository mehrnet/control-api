from __future__ import annotations

import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from o3_controller.certificates import CertificateError, CertificateService
from o3_controller.store import Store, utc_now


class FakeCloudflare:
    def __init__(self, account_id: str, token: str):
        assert account_id == "a" * 32
        assert token == "cfat_test"

    def list_zones(self):
        return [{"id": "zone-1", "name": "kovira.tr", "status": "active"}]


def seed(tmp_path: Path) -> Store:
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel({
        "id": "kovira", "name": "Kovira", "base_url": "https://panel.test",
        "dns_provider": "cloudflare", "dns_account_id": "a" * 32,
        "dns_api_token": "cfat_test", "panel_type": "xui",
        "external_target": "203.0.113.10", "external_slot": 1,
    })
    with store.connect() as db:
        now = utc_now()
        scan = db.execute(
            "INSERT INTO scans(started_at,finished_at,status) VALUES (?,?,?)",
            (now, now, "ok"),
        ).lastrowid
        db.execute(
            """INSERT INTO hosts(scan_id,panel_id,host_id,remark,address,port,inbound_tag,payload)
               VALUES (?,?,?,?,?,?,?,?)""",
            (scan, "kovira", "h1", "Germany", "movies.kovira.tr", 8082, "de", "{}"),
        )
        db.execute(
            """INSERT INTO hosts(scan_id,panel_id,host_id,remark,address,port,inbound_tag,payload)
               VALUES (?,?,?,?,?,?,?,?)""",
            (scan, "kovira", "h2", "Route", "n-abcd.o3.w4r.app", 30102, "route", "{}"),
        )
    return store


def fake_certbot(command, **kwargs):
    def value(flag):
        return command[command.index(flag) + 1]

    config = Path(value("--config-dir"))
    cert_name = value("--cert-name")
    domains = [command[index + 1] for index, item in enumerate(command) if item == "-d"]
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in domains]), False)
        .sign(key, hashes.SHA256())
    )
    live = config / "live" / cert_name
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (live / "privkey.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return subprocess.CompletedProcess(command, 0, "issued", "")


def test_inventory_discovers_cloudflare_zone_from_panel_hosts(tmp_path):
    service = CertificateService(
        seed(tmp_path), tmp_path, cloudflare_factory=FakeCloudflare, runner=fake_certbot,
    )
    inventory = service.inventory("kovira")

    assert inventory["dns_configured"] is True
    assert [row["domain"] for row in inventory["domains"]] == ["kovira.tr"]
    assert inventory["domains"][0]["associated_hosts"] == ["movies.kovira.tr"]
    assert inventory["domains"][0]["managed"] is False


def test_managed_certificate_is_issued_and_downloadable(tmp_path):
    store = seed(tmp_path)
    service = CertificateService(
        store, tmp_path, cloudflare_factory=FakeCloudflare, runner=fake_certbot,
        propagation_seconds=10,
    )
    queued = service.configure("kovira", "kovira.tr", managed=True)
    assert queued["status"] == "pending"

    issued = service.issue("kovira", "kovira.tr")
    assert issued["status"] == "active"
    assert issued["generation"] == 1
    assert issued["not_after"]
    assert service.file("kovira", "kovira.tr", "fullchain").name == "fullchain.pem"
    key = service.file("kovira", "kovira.tr", "privkey")
    assert key.name == "privkey.pem"
    assert os.stat(key).st_mode & 0o777 == 0o600
    assert not list((tmp_path / "certificates").glob("cf-*.ini"))
    public = store.managed_certificate("kovira", "kovira.tr")
    assert "privkey_path" not in public
    assert "fullchain_path" not in public


def test_failed_issuance_is_retryable_without_losing_configuration(tmp_path):
    store = seed(tmp_path)

    def fail(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "dns propagation failed")

    service = CertificateService(
        store, tmp_path, cloudflare_factory=FakeCloudflare, runner=fail,
    )
    service.configure("kovira", "kovira.tr", managed=True)
    with pytest.raises(CertificateError, match="dns propagation failed"):
        service.issue("kovira", "kovira.tr")
    row = store.managed_certificate("kovira", "kovira.tr")
    assert row["managed"] is True
    assert row["status"] == "error"
    assert row["next_renewal_at"]


def test_disabling_preserves_last_certificate_for_download(tmp_path):
    store = seed(tmp_path)
    service = CertificateService(
        store, tmp_path, cloudflare_factory=FakeCloudflare, runner=fake_certbot,
    )
    service.configure("kovira", "kovira.tr", managed=True)
    service.issue("kovira", "kovira.tr")
    disabled = service.configure("kovira", "kovira.tr", managed=False)

    assert disabled["status"] == "disabled"
    assert disabled["generation"] == 1
    assert service.file("kovira", "kovira.tr", "privkey").is_file()
