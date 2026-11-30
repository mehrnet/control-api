"""Create short-lived OpenSSH control tunnels to O3 agent APIs."""

import fcntl
import hashlib
import json
import os
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit


def _settings(node_id):
    config_root = Path(os.environ.get("O3_SHARED_NODE_CONFIG_DIR", "/opt/o3-shared-pilot/config"))
    identity_map = config_root / "ssh-identities.json"
    identities = json.loads(identity_map.read_text()) if identity_map.exists() else {}
    if not isinstance(identities, dict):
        raise ValueError("shared-node SSH identities must be a node-to-path map")
    identity_name = identities.get(node_id, os.environ.get(
        "O3_SHARED_NODE_SSH_IDENTITY_FILE", "/root/.ssh/o3-new-project",
    ))
    if not isinstance(identity_name, str) or not Path(identity_name).is_absolute():
        raise ValueError("shared-node SSH identity path must be absolute")
    identity = Path(identity_name)
    known_hosts = Path(os.environ.get(
        "O3_SHARED_NODE_SSH_KNOWN_HOSTS", "/root/.ssh/known_hosts",
    ))
    if not identity.is_file() or not known_hosts.is_file():
        raise RuntimeError("shared-node SSH identity or pinned host keys are missing")
    return identity, known_hosts


def validate(target):
    tunnel = target.get("ssh_tunnel")
    if not isinstance(tunnel, dict):
        return None
    parsed = urlsplit(str(target.get("url") or ""))
    local_port = tunnel.get("local_port")
    ssh_port = tunnel.get("port", 22)
    remote_port = tunnel.get("remote_port", 63003)
    host = tunnel.get("host")
    user = tunnel.get("user", "root")
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
            or type(local_port) is not int or parsed.port != local_port
            or type(ssh_port) is not int or not 1 <= ssh_port <= 65535
            or type(remote_port) is not int or not 1 <= remote_port <= 65535
            or tunnel.get("remote_host", "127.0.0.1") != "127.0.0.1"
            or not isinstance(host, str) or not host or any(char in host for char in " /?#@\n\r")
            or not isinstance(user, str) or not user or user.startswith("-")
            or any(char in user for char in " /\n\r")):
        raise ValueError("invalid shared-node SSH tunnel target")
    return tunnel


@contextmanager
def prepare(target, state_dir):
    """Ensure an encrypted tunnel exists while a request uses its local URL."""
    tunnel = validate(target)
    if tunnel is None:
        yield
        return

    identity, known_hosts = _settings(target["node_id"])
    control_dir = Path(state_dir) / "ssh-control"
    control_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    control_dir.chmod(0o700)
    digest = hashlib.sha256(str(target["node_id"]).encode()).hexdigest()[:20]
    control_path = control_dir / (digest + ".sock")
    lock_path = control_dir / (digest + ".lock")
    local_port = tunnel["local_port"]
    ssh_port = tunnel.get("port", 22)
    destination = f'{tunnel.get("user", "root")}@{tunnel["host"]}'
    common = [
        "ssh", "-i", str(identity), "-p", str(ssh_port),
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=5",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
        "-o", "LogLevel=ERROR", "-S", str(control_path),
    ]
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        checked = subprocess.run(
            common + ["-O", "check", destination],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=4, check=False,
        )
        if checked.returncode:
            control_path.unlink(missing_ok=True)
            started = subprocess.run(
                common + [
                    "-M", "-o", "ControlPersist=45s", "-fN", "-L",
                    f"127.0.0.1:{local_port}:127.0.0.1:{tunnel.get('remote_port', 63003)}",
                    destination,
                ],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=12, check=False,
            )
            if started.returncode:
                raise RuntimeError("shared-node SSH tunnel could not be established")
        deadline = time.monotonic() + 3
        while True:
            checked = subprocess.run(
                common + ["-O", "check", destination],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=4, check=False,
            )
            if checked.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("shared-node SSH tunnel did not become ready")
            time.sleep(0.1)
        try:
            with socket.create_connection(("127.0.0.1", local_port), timeout=1):
                pass
        except OSError as error:
            raise RuntimeError("shared-node SSH forward is not accepting connections") from error
    yield
