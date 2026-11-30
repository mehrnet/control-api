import copy
import base64
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import uuid
from collections import Counter
from pathlib import Path
from state import NAME

API_ADDRESS = "127.0.0.1:62051"


class CoreError(Exception):
    pass


class Core:
    def __init__(self, config_path):
        self.template = json.loads(config_path.read_text())
        self.binary = os.environ.get("O3_XRAY", "xray")
        self.process = None
        self.epoch = str(uuid.uuid4())
        self.ss_specs = {}
        for ss_config in sorted(config_path.parent.glob("ss*.json")):
            inbound = json.loads(ss_config.read_text())
            settings = inbound.get("settings") or {}
            tag = str(inbound.get("tag") or "")
            derivation = settings.pop("credential_derivation", None)
            seed_value = settings.pop("credential_seed", None)
            try:
                seed = bytes.fromhex(seed_value) if seed_value is not None else None
            except (TypeError, ValueError):
                raise ValueError("invalid shared Shadowsocks credential seed") from None
            existing = settings.pop("existing_credentials", {})
            source_tag = settings.pop("source_tag", "o3-443")
            if (
                (derivation != "uuid-sha256-v1" and (seed is None or len(seed) < 32))
                or settings.get("clients")
                or not isinstance(existing, dict)
            ):
                raise ValueError("Shadowsocks needs managed credentials and a supported derivation")
            if inbound.get("protocol") != "shadowsocks" or not NAME.fullmatch(tag):
                raise ValueError("invalid shared Shadowsocks inbound")
            if tag in self.ss_specs:
                raise ValueError("duplicate shared Shadowsocks inbound tag")
            self.ss_specs[tag] = {
                "seed": seed, "derivation": derivation,
                "existing": existing, "source_tag": source_tag,
            }
            self.template["inbounds"].append(inbound)
        self.configure()

    def configure(self):
        inbounds = self.template["inbounds"]
        if not isinstance(inbounds, list) or not inbounds:
            raise ValueError("shared Xray template must define at least one inbound")
        self.inbound_by_tag = {}
        self.protocol_by_tag = {}
        for inbound in inbounds:
            tag = str(inbound.get("tag") or "")
            protocol = inbound.get("protocol")
            settings = inbound.get("settings")
            if not NAME.fullmatch(tag) or tag in self.inbound_by_tag:
                raise ValueError("shared Xray inbound tags must be valid and unique")
            if protocol not in {"vless", "shadowsocks"} or not isinstance(settings, dict):
                raise ValueError("shared Xray supports managed VLESS and Shadowsocks inbounds")
            if settings.get("clients"):
                raise ValueError("shared Xray inbounds cannot contain static users")
            if protocol == "shadowsocks" and tag not in self.ss_specs:
                raise ValueError("Shadowsocks inbounds need a managed credential seed")
            self.inbound_by_tag[tag] = inbound
            self.protocol_by_tag[tag] = protocol
        self.tags = set(self.inbound_by_tag)
        for tag, spec in self.ss_specs.items():
            source = spec["source_tag"]
            if source not in self.tags or self.protocol_by_tag[source] != "vless":
                raise ValueError(f"Shadowsocks inbound {tag} has an unknown VLESS source tag")
        self.template["api"] = {
            "tag": "o3-management", "listen": API_ADDRESS,
            "services": ["HandlerService", "StatsService"],
        }
        self.template["stats"] = {}
        level = self.template.setdefault("policy", {}).setdefault("levels", {}).setdefault("0", {})
        level.update(statsUserUplink=True, statsUserDownlink=True)

    def effective_users(self, wanted):
        result = {tag: dict(wanted.get(tag, {})) for tag in self.tags}
        for tag, spec in self.ss_specs.items():
            allowed_identities = set(wanted.get(tag, {}))
            result[tag] = {
                identity: spec["existing"].get(identity)
                or self.shadowsocks_key(tag, identity, credential, spec)
                for identity, credential in wanted.get(spec["source_tag"], {}).items()
                if identity in allowed_identities
            }
        return result

    @staticmethod
    def shadowsocks_key(tag, identity, credential, spec):
        if spec["derivation"] == "uuid-sha256-v1":
            try:
                user_uuid = uuid.UUID(credential)
            except (ValueError, TypeError, AttributeError):
                raise ValueError("invalid VLESS UUID for shared Shadowsocks user") from None
            material = b"o3-shared-ss-v1\0" + tag.encode() + b"\0" + user_uuid.bytes
            return base64.b64encode(hashlib.sha256(material).digest()).decode("ascii")
        return hmac.new(spec["seed"], identity.encode(), hashlib.sha256).hexdigest()

    def start(self, wanted):
        wanted = self.effective_users(wanted)
        config = copy.deepcopy(self.template)
        for inbound in config["inbounds"]:
            inbound["settings"]["clients"] = self.user_config(
                inbound["tag"], wanted.get(inbound["tag"], {})
            )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as runtime:
            json.dump(config, runtime)
            runtime.flush()
            with open(runtime.name, "rb") as source:
                # Xray reads stdin before serving. No generated config is left on disk.
                self.process = subprocess.Popen([self.binary, "run", "-config", "stdin:"], stdin=source)

    def user_config(self, tag, users):
        if tag in self.ss_specs:
            method = self.inbound_by_tag[tag]["settings"]["method"]
            client_method = "" if method.startswith("2022-") else method
            return [{"email": email, "password": key, "method": client_method}
                    for email, key in sorted(users.items())]
        return [{"email": email, "id": key} for email, key in sorted(users.items())]

    def api(self, operation, *args, decode=False):
        try:
            result = subprocess.run(
                [self.binary, "api", operation, "-s", API_ADDRESS, "-t", "5", *args],
                capture_output=True, text=True, timeout=12, check=True,
            )
            if decode:
                return json.loads(result.stdout)
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            raise CoreError(f"Xray {operation} failed") from exc

    def current_users(self, tag):
        response = self.api("inbounduser", f"-tag={tag}", decode=True)
        key = "password" if self.protocol_by_tag[tag] == "shadowsocks" else "id"
        return {user["email"]: user["account"][key] for user in response.get("users", [])}

    def sync(self, wanted):
        wanted = self.effective_users(wanted)
        actual = {tag: self.current_users(tag) for tag in sorted(self.tags)}
        for tag in sorted(self.tags):
            obsolete = [email for email, key in actual[tag].items() if wanted[tag].get(email) != key]
            for offset in range(0, len(obsolete), 250):
                self.api("rmu", f"-tag={tag}", *obsolete[offset:offset + 250])
        for tag in sorted(self.tags):
            missing = {email: key for email, key in wanted[tag].items() if actual[tag].get(email) != key}
            self.add_users(tag, self.user_config(tag, missing))
        if any(self.current_users(tag) != wanted[tag] for tag in sorted(self.tags)):
            raise CoreError("Xray user reconciliation incomplete")

    def add_users(self, tag, users):
        for offset in range(0, len(users), 250):
            # The CLI builds an inbound to decode the users before sending
            # only the user records to HandlerService.
            if self.protocol_by_tag[tag] == "shadowsocks":
                inbound = copy.deepcopy(self.inbound_by_tag[tag])
                inbound["settings"]["clients"] = users[offset:offset + 250]
                config = {"inbounds": [inbound]}
            else:
                config = {"inbounds": [{
                    "tag": tag, "port": 1, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": users[offset:offset + 250]},
                }]}
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as change:
                json.dump(config, change)
                change.flush()
                self.api("adu", change.name)

    def user_counters(self, panel=None):
        prefix = "user>>>"
        pattern = f"{prefix}{panel}:" if panel else prefix
        response = self.api("statsquery", "-pattern", pattern, decode=True)
        totals = {}
        for stat in response.get("stat", []):
            if not isinstance(stat, dict):
                continue
            name = stat.get("name")
            if not isinstance(name, str) or not name.startswith(prefix):
                continue
            identity, separator, direction = name[len(prefix):].partition(">>>traffic>>>")
            owner, divider, user_id = identity.partition(":")
            if separator and divider and direction in ("uplink", "downlink"):
                value = stat.get("value")
                if isinstance(value, bool):
                    continue
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    continue
                if value < 0:
                    continue
                totals.setdefault(owner, {}).setdefault(user_id, {})[direction] = value
        return totals

    def counters(self, panel):
        return {"epoch": self.epoch, "users": self.user_counters(panel).get(panel, {})}

    def listener_state(self, applied):
        applied = self.effective_users(applied) if applied else {}
        established = Counter()
        for protocol in ("tcp", "tcp6"):
            table = Path("/proc/net") / protocol
            if table.exists():
                for line in table.read_text().splitlines()[1:]:
                    record = line.split()
                    if record[3] == "01":
                        established[int(record[1].rsplit(":", 1)[1], 16)] += 1
        return {
            inbound["tag"]: {
                "internal_port": inbound["port"],
                "established_tcp": established[inbound["port"]],
                "applied_users": len(applied.get(inbound["tag"], {})),
                "protocol": inbound["protocol"],
            }
            for inbound in self.template["inbounds"]
        }
