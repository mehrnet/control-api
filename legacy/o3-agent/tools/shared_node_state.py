"""Compile the agent-managed shared Xray runtime and its fleet control files."""
from __future__ import annotations

import base64
import fcntl
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


SETTING = "shared_o3_node"
CONTAINER = "o3-shared-node"
MANAGEMENT_PORT = 62050
TOKEN_BYTES = 32
NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")


def _private(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.parent.chmod(0o700)
    fd, raw = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    temporary = Path(raw)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)


def _durable_seed(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.with_suffix(path.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.exists():
            value = path.read_bytes()
            if len(value) != TOKEN_BYTES:
                raise ValueError(f"invalid shared-node token seed: {path.name}")
            return value
        value = secrets.token_bytes(TOKEN_BYTES)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return value


def _token(seed: bytes, scope: str) -> str:
    return hmac.new(seed, scope.encode(), hashlib.sha256).hexdigest()


def _write_material(materials: list[dict], container: str, name: str,
                    value: Any, mode: int = 0o600) -> None:
    content = (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    materials.append({
        "container": container,
        "path": name,
        "content_base64": base64.b64encode(content).decode(),
        "mode": mode,
    })


def _write_raw_material(materials: list[dict], container: str, name: str,
                        value: str, mode: int = 0o600) -> None:
    materials.append({
        "container": container,
        "path": name,
        "content_base64": base64.b64encode(value.encode()).decode(),
        "mode": mode,
    })


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, raw = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    temporary = Path(raw)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, separators=(",", ":"), ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)


def _active_inbounds(db, panel_id: str, scan_id: int) -> list[str]:
    rows = db.execute(
        """SELECT i.tag FROM inbounds i
           LEFT JOIN o3_core_settings cs
             ON cs.panel_id=i.panel_id AND cs.core_id=i.core_id
           LEFT JOIN o3_inbound_settings ins
             ON ins.panel_id=i.panel_id AND ins.core_id=i.core_id AND ins.tag=i.tag
           WHERE i.scan_id=? AND i.panel_id=?
             AND lower(coalesce(i.protocol,''))='vless'
             AND coalesce(cs.enabled,1)=1 AND coalesce(ins.enabled,1)=1
           ORDER BY i.tag""",
        (scan_id, panel_id),
    ).fetchall()
    return sorted({str(row[0]) for row in rows})


def _matches(source_tags: list[str], patterns: list[str]) -> list[str]:
    if not patterns or any(not isinstance(item, str) or not item for item in patterns):
        raise ValueError("shared inbound source tag patterns must be non-empty strings")
    return sorted(tag for tag in source_tags if any(fnmatch.fnmatchcase(tag, pattern) for pattern in patterns))


def _validate_listener_config(config: dict, node_config: dict) -> tuple[dict[str, dict], dict[str, dict]]:
    declarations = config.get("inbounds")
    if not isinstance(declarations, list) or not declarations:
        raise ValueError("shared O3 node needs at least one declared inbound")
    by_id: dict[str, dict] = {}
    by_tag: dict[str, dict] = {}
    for item in declarations:
        if not isinstance(item, dict):
            raise ValueError("shared-node inbound declaration must be an object")
        inbound_id, tag = str(item.get("id") or ""), str(item.get("tag") or "")
        protocol = str(item.get("protocol") or "")
        host_port, container_port = item.get("host_port"), item.get("container_port")
        if (not NAME.fullmatch(inbound_id) or not NAME.fullmatch(tag)
                or protocol not in {"vless", "shadowsocks"}
                or type(host_port) is not int or not 1 <= host_port <= 65535
                or type(container_port) is not int or not 1 <= container_port <= 65535
                or inbound_id in by_id or tag in by_tag):
            raise ValueError("invalid or duplicate shared-node inbound declaration")
        transports = item.get("transports", ["tcp"] if protocol == "vless" else ["tcp", "udp"])
        if (not isinstance(transports, list) or not transports or
                any(value not in {"tcp", "udp"} for value in transports) or
                len(set(transports)) != len(transports) or "tcp" not in transports or
                (protocol == "vless" and transports != ["tcp"])):
            raise ValueError(f"invalid shared-node transports for {inbound_id}")
        item["transports"] = transports
        by_id[inbound_id] = item
        by_tag[tag] = item

    core = node_config.get("core")
    if not isinstance(core, dict) or not isinstance(core.get("inbounds"), list):
        raise ValueError("every O3 node needs a complete shared Xray core template")
    xray_by_tag = {}
    for inbound in core["inbounds"]:
        if not isinstance(inbound, dict):
            raise ValueError("shared Xray inbounds must be objects")
        tag = str(inbound.get("tag") or "")
        if tag in xray_by_tag:
            raise ValueError("duplicate tag in shared Xray core template")
        xray_by_tag[tag] = inbound
    ss_by_tag = {}
    ss_inbounds = node_config.get("ss_inbounds", [])
    if not isinstance(ss_inbounds, list):
        raise ValueError("ss_inbounds must be an array")
    for inbound in ss_inbounds:
        if not isinstance(inbound, dict):
            raise ValueError("shared Shadowsocks inbounds must be objects")
        tag = str(inbound.get("tag") or "")
        if tag in ss_by_tag:
            raise ValueError("duplicate shared Shadowsocks inbound tag")
        ss_by_tag[tag] = inbound

    if set(xray_by_tag) != {tag for tag, row in by_tag.items() if row["protocol"] == "vless"}:
        raise ValueError("shared Xray VLESS template does not match declared VLESS inbound tags")
    if set(ss_by_tag) != {tag for tag, row in by_tag.items() if row["protocol"] == "shadowsocks"}:
        raise ValueError("shared Xray Shadowsocks inbounds do not match declarations")
    for tag, declaration in by_tag.items():
        inbound = xray_by_tag.get(tag) or ss_by_tag.get(tag)
        if (inbound.get("protocol") != declaration["protocol"]
                or inbound.get("port") != declaration["container_port"]
                or inbound.get("listen", "0.0.0.0") not in ("0.0.0.0", "::", "")):
            raise ValueError(f"shared inbound declaration differs from Xray template: {tag}")
        settings = inbound.get("settings") or {}
        if settings.get("clients"):
            raise ValueError(f"static clients are not allowed in shared inbound {tag}")
    return by_id, by_tag


def _node_public_address(node: dict, node_config: dict) -> str:
    address = str(node_config.get("public_address") or node.get("address") or "")
    if (not address or len(address) > 253 or any(char in address for char in "/?#@ ")):
        raise ValueError(f"shared-node public address is missing or invalid for {node['node_id']}")
    return address


def _shared_listener_order(listener: dict, node_order: dict[str, int] | None = None) -> tuple[int, int]:
    if listener.get("protocol") == "shadowsocks":
        transport = 1
    elif listener.get("network") == "tcp":
        transport = 0
    else:
        transport = 2
    node_id = str(listener.get("id") or "").partition("/")[0]
    return transport, (node_order or {}).get(node_id, 2**31 - 1)


def _subscription_nodes(config: dict, panel_id: str, eligible_nodes: list[str]) -> list[str]:
    scopes = config.get("panel_subscription_nodes") or {}
    if not isinstance(scopes, dict):
        raise ValueError("panel_subscription_nodes must be an object")
    nodes = scopes.get(panel_id, eligible_nodes)
    if (not isinstance(nodes, list) or not nodes
            or any(not isinstance(node_id, str) for node_id in nodes)
            or len(set(nodes)) != len(nodes) or not set(nodes) <= set(eligible_nodes)):
        raise ValueError(f"invalid subscription node scope for panel {panel_id}")
    return nodes


def _shared_public_listener(node: dict, node_config: dict, declaration: dict,
                            source_tags: list[str], server_key: str | None = None,
                            panel_id: str | None = None) -> dict:
    addresses = node_config.get("panel_public_addresses") or {}
    labels = node_config.get("panel_subscription_labels") or {}
    if not isinstance(addresses, dict) or not isinstance(labels, dict):
        raise ValueError("shared-node panel addresses and labels must be objects")
    address = _node_public_address(node, {
        **node_config, "public_address": addresses.get(panel_id) or node_config.get("public_address"),
    })
    label = labels.get(panel_id) or node_config.get("subscription_label") or node.get("name") or node["node_id"]
    prefix = "👻 " if declaration["protocol"] == "shadowsocks" else ""
    listener = {
        "id": f"{node['node_id']}/{declaration['id']}",
        "tag": declaration["tag"], "protocol": declaration["protocol"],
        "address": address, "port": declaration["host_port"],
        "source_tags": source_tags,
        "prefix": prefix,
        "remark": f"{prefix}{label}",
    }
    if declaration["protocol"] == "shadowsocks":
        template = next(item for item in node_config.get("ss_inbounds", [])
                        if item.get("tag") == declaration["tag"])
        settings = template.get("settings") or {}
        method = str(settings.get("method") or "")
        listener["method"] = method
        legacy_keys = (node_config.get("legacy_ss_user_keys") or {}).get(panel_id, {})
        if legacy_keys:
            if not isinstance(legacy_keys, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) and v for k, v in legacy_keys.items()):
                raise ValueError(f"invalid legacy Shadowsocks keys for {panel_id}")
            listener["legacy_user_keys"] = legacy_keys
        if method.startswith("2022-"):
            listener["server_key"] = server_key or settings.get("password", "")
            if not listener["server_key"]:
                raise ValueError(f"shared Shadowsocks server key is missing for {listener['id']}")
        return listener

    inbound = next(item for item in node_config["core"]["inbounds"]
                   if item.get("tag") == declaration["tag"])
    stream = inbound.get("streamSettings") or {}
    settings = inbound.get("settings") or {}
    network = str(stream.get("network") or "")
    security = str(stream.get("security") or "none")
    if security == "none" and network in {"raw", "tcp"}:
        transport = stream.get("rawSettings") or stream.get("tcpSettings") or {}
        header = transport.get("header") or {}
        request = header.get("request") or {}
        paths = request.get("path") or []
        decryption = settings.get("decryption")
        encryption = node_config.get("client_encryption")
        if (header.get("type") != "http" or not isinstance(paths, list) or not paths
                or not isinstance(paths[0], str) or not paths[0].startswith("/")
                or not isinstance(decryption, str) or not decryption
                or decryption == "none" or decryption.startswith("REPLACE_WITH_")
                or not isinstance(encryption, str) or encryption == decryption
                or len(encryption.split(".")) < 4
                or encryption.split(".")[0:2] != decryption.split(".")[0:2]
                or encryption.split(".")[2] not in {"0rtt", "1rtt"}):
            raise ValueError(f"shared VLESS/TCP camouflage parameters are incomplete for {listener['id']}")
        listener.update({
            "network": "tcp", "security": "none", "header_type": "http",
            "encryption": encryption, "path": paths[0], "prefix": "🔒 ",
        })
        return listener

    reality = stream.get("realitySettings") or {}
    transport = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
    server_names = reality.get("serverNames") or []
    short_ids = reality.get("shortIds") or []
    public_key = node_config.get("reality_public_key") or reality.get("publicKey")
    sni = node_config.get("public_sni") or (server_names[0] if server_names else "")
    short_id = node_config.get("reality_short_id") or (short_ids[0] if short_ids else "")
    if (stream.get("security") != "reality" or stream.get("network") not in {"xhttp", "splithttp"}
            or not isinstance(public_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{40,48}", public_key)
            or not isinstance(sni, str) or not sni or not isinstance(short_id, str) or not short_id
            or not isinstance(transport.get("path"), str) or not transport["path"]):
        raise ValueError(f"shared VLESS subscription parameters are incomplete for {listener['id']}")
    extra_keys = {
        "scMaxEachPostBytes", "scMaxConcurrentPosts", "scMinPostsIntervalMs", "xPaddingBytes",
        "noGRPCHeader", "xmux", "keepAlivePeriod",
    }
    nested_extra = transport.get("extra") or {}
    if not isinstance(nested_extra, dict):
        raise ValueError(f"invalid XHTTP extras for {listener['id']}")
    extra = {key: value for key, value in {**transport, **nested_extra}.items()
             if key in extra_keys}
    listener.update({
        "network": "xhttp", "security": "reality", "encryption": "none",
        "sni": sni, "fingerprint": str(node_config.get("client_fingerprint") or "chrome"),
        "public_key": public_key, "short_id": short_id,
        "path": transport["path"], "mode": str(transport.get("mode") or "auto"),
        "prefix": "🌐 ",
    })
    if transport.get("host"):
        listener["host"] = transport["host"]
    if transport.get("alpn"):
        listener["alpn"] = transport["alpn"] if isinstance(transport["alpn"], str) else ",".join(transport["alpn"])
    if reality.get("spiderX"):
        listener["spider_x"] = reality["spiderX"]
    if extra:
        listener["extra"] = extra
    listener["prefix"] = "🌐 "
    listener["remark"] = f"🌐 {label}"
    return listener


def _fleet_nodes(db, configured: dict) -> list[dict]:
    rows = db.execute(
        """SELECT zone_id,name,address,api_url,api_token FROM o3_zones
           WHERE enabled=1 AND role='physical' AND node_number IS NOT NULL
             AND coalesce(lifecycle_state,'active')='active'
           ORDER BY zone_id"""
    ).fetchall()
    nodes = []
    for row in rows:
        node_id = str(row["zone_id"])
        if node_id not in configured:
            raise ValueError(f"active physical O3 node has no shared-node core configuration: {node_id}")
        base = str(row["api_url"] or "").rstrip("/")
        if not base or not row["api_token"]:
            raise ValueError(f"O3 agent credentials are missing for {node_id}")
        nodes.append({
            "node_id": node_id, "name": str(row["name"] or node_id),
            "address": str(row["address"] or ""), "url": base,
            "agent_token": str(row["api_token"]),
        })
    if not nodes:
        raise ValueError("no active physical O3 nodes are registered")
    return nodes


def compile_shared_node(db, state: dict, materials: list[dict], credentials: Path,
                        output: Path, allocated_ip) -> dict | None:
    """Append one shared runtime to this node state and refresh fleet bridge files.

    The setting is deliberately opt-in: enabling it requires complete node
    templates and stable cryptographic seeds for the full physical fleet.
    """
    row = db.execute("SELECT value_json FROM controller_settings WHERE setting_key=?", (SETTING,)).fetchone()
    config = json.loads(row[0]) if row else {}
    if not config.get("enabled"):
        return None
    image = str(config.get("image") or "")
    if not re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("shared O3 node image must be pinned by digest")
    node_configs = config.get("node_configs")
    if not isinstance(node_configs, dict) or state["node_id"] not in node_configs:
        raise ValueError("shared O3 node template is missing for this physical node")
    configured_ids = {str(key) for key in node_configs}
    active_fleet = _fleet_nodes(db, node_configs)
    active_ids = {item["node_id"] for item in active_fleet}
    if active_ids != configured_ids:
        raise ValueError("shared node configuration must exactly match the active physical O3 fleet")

    rollout_node_ids = config.get("rollout_node_ids")
    if rollout_node_ids is None:
        rollout_node_ids = sorted(active_ids)
    if (not isinstance(rollout_node_ids, list) or not rollout_node_ids
            or any(not isinstance(node_id, str) for node_id in rollout_node_ids)
            or len(rollout_node_ids) != len(set(rollout_node_ids))
            or not set(rollout_node_ids) <= active_ids):
        raise ValueError("rollout_node_ids must be a non-empty unique subset of the active O3 fleet")
    rollout_node_ids = sorted(rollout_node_ids)

    declarations = by_tag = None
    for node in active_fleet:
        node_declarations, node_tags = _validate_listener_config(
            config, node_configs[node["node_id"]],
        )
        if declarations is None:
            declarations, by_tag = node_declarations, node_tags
        elif node_declarations != declarations or node_tags != by_tag:
            raise ValueError("shared listener declarations differ between physical O3 nodes")

    # Keep excluded nodes out of a staged rollout until their existing
    # listeners and in-memory counters have been handed off.
    if state["node_id"] not in rollout_node_ids:
        return None
    fleet = [node for node in active_fleet if node["node_id"] in rollout_node_ids]

    bind_ip = str(config.get("bind_ip") or "0.0.0.0")
    try:
        import ipaddress
        address = ipaddress.ip_address(bind_ip)
    except ValueError:
        raise ValueError("shared O3 node bind_ip must be an IPv4 address") from None
    if address.version != 4 or address.is_loopback or address.is_multicast or address.is_link_local:
        raise ValueError("shared O3 public listener bind_ip must be a usable IPv4 address or 0.0.0.0")
    container = CONTAINER
    ipv4 = allocated_ip(container, "172.31.0.249")
    management_host_port = int(config.get("management_host_port") or MANAGEMENT_PORT)
    management_container_port = int(config.get("management_container_port") or MANAGEMENT_PORT)
    if management_host_port != MANAGEMENT_PORT or management_container_port != MANAGEMENT_PORT:
        raise ValueError("shared-node management port is reserved at 62050")
    mounts = [
        {"source": f"/var/lib/o3/{container}/config", "target": "/etc/o3-shared", "read_only": True},
        {"source": f"/var/lib/o3/{container}/state", "target": "/var/lib/o3-shared"},
    ]
    bindings = [{
        "host_ip": "127.0.0.1", "host_port": management_host_port,
        "container_port": management_container_port, "protocol": "tcp",
    }]
    inbound_specs = []
    for inbound_id, declaration in sorted(declarations.items()):
        if int(declaration["host_port"]) in {management_host_port}:
            raise ValueError("shared inbound conflicts with the management port")
        inbound_specs.append({
            "id": inbound_id, "tag": declaration["tag"],
            "protocol": declaration["protocol"],
            "transports": list(declaration["transports"]),
            "host_port": int(declaration["host_port"]),
            "container_port": int(declaration["container_port"]),
        })
        for transport in declaration["transports"]:
            bindings.append({
                "host_ip": bind_ip, "host_port": int(declaration["host_port"]),
                "container_port": int(declaration["container_port"]), "protocol": transport,
            })
    # The agent hashes container specs before Docker creates them, then sorts
    # specs before persisting applied state. Keep the published-port order
    # canonical here so a newly created shared container has the same hash on
    # its first post-apply plan.
    bindings.sort(key=lambda item: (
        item["host_ip"], item["host_port"], item["container_port"], item["protocol"],
    ))

    core = json.loads(json.dumps(node_configs[state["node_id"]]["core"]))
    core["inbounds"] = [
        inbound for inbound in core["inbounds"]
        if str(inbound.get("tag") or "") in by_tag
        and by_tag[str(inbound["tag"])]["protocol"] == "vless"
    ]
    panels: dict[str, dict] = {}
    panel_scopes = config.get("panel_scopes") or {}
    source_patterns = config.get("source_tag_patterns") or {}
    panel_source_patterns = config.get("panel_source_tag_patterns") or {}
    scan_id = int(state.get("inventory_scan_id") or 0)
    if not scan_id:
        scan = db.execute("SELECT max(id) FROM scans WHERE status IN ('ok','degraded','partial')").fetchone()
        scan_id = int(scan[0] or 0)
    if not scan_id:
        raise ValueError("shared-node panel scopes require a current inventory scan")
    panel_rows = db.execute(
        """SELECT panel_id,panel_type,managed_core_ids FROM panel_registry
           WHERE enabled=1 AND deleted=0 AND o3_enabled=1 AND coalesce(panel_type,'managed')<>'xui'
           ORDER BY panel_id"""
    ).fetchall()
    active_panel_ids = {str(row["panel_id"]) for row in panel_rows}
    rollout_panel_ids = config.get("rollout_panel_ids")
    if rollout_panel_ids is None:
        rollout_panel_ids = sorted(active_panel_ids)
    if (not isinstance(rollout_panel_ids, list) or not rollout_panel_ids
            or any(not isinstance(panel_id, str) for panel_id in rollout_panel_ids)
            or len(rollout_panel_ids) != len(set(rollout_panel_ids))
            or not set(rollout_panel_ids) <= active_panel_ids):
        raise ValueError("rollout_panel_ids must be a non-empty unique subset of active O3 panels")
    rollout_panel_ids = set(rollout_panel_ids)
    rollout_user_allowlist = config.get("rollout_user_allowlist", {})
    if (not isinstance(rollout_user_allowlist, dict)
            or not set(rollout_user_allowlist) <= rollout_panel_ids):
        raise ValueError("rollout_user_allowlist must map rollout O3 panel IDs to usernames")
    for panel_id, usernames in rollout_user_allowlist.items():
        if (not isinstance(usernames, list) or len(usernames) != 1
                or any(not isinstance(name, str) or not name for name in usernames)
                or len(usernames) != len(set(usernames))):
            raise ValueError(f"canary rollout needs one valid username for {panel_id}")
    panel_seed = _durable_seed(credentials / "shared-node-panel-token-seed")
    stats_seed = _durable_seed(credentials / "shared-node-stats-token-seed")
    all_panels_json = {}
    panel_node_scopes = config.get("panel_nodes") or {}
    for panel_row in panel_rows:
        panel_id = str(panel_row["panel_id"])
        if panel_id not in rollout_panel_ids:
            continue
        source_tags = _active_inbounds(db, panel_id, scan_id)
        scope = panel_scopes.get(panel_id, config.get("default_panel_inbounds"))
        if scope is None:
            scope = list(declarations)
        if not isinstance(scope, list) or not scope or any(item not in declarations for item in scope):
            raise ValueError(f"invalid shared inbound scope for panel {panel_id}")
        tag_map = {}
        scope_ids = []
        for inbound_id in scope:
            patterns = (panel_source_patterns.get(panel_id) or {}).get(
                inbound_id, source_patterns.get(inbound_id, ["*"]),
            )
            selected_sources = _matches(source_tags, patterns)
            if not selected_sources:
                continue
            tag = declarations[inbound_id]["tag"]
            tag_map[tag] = selected_sources
            scope_ids.append(inbound_id)
        if not tag_map:
            # A panel can temporarily have no matching listener and should not
            # be admitted to snapshots until its source inbound configuration is fixed.
            continue
        explicit_node_scope = panel_node_scopes.get(panel_id)
        if explicit_node_scope is None:
            explicit_node_scope = sorted(rollout_node_ids)
        if (not isinstance(explicit_node_scope, list) or not explicit_node_scope
                or any(not isinstance(node_id, str) for node_id in explicit_node_scope)
                or len(explicit_node_scope) != len(set(explicit_node_scope))
                or not set(explicit_node_scope) <= set(rollout_node_ids)):
            raise ValueError(f"invalid rollout node scope for panel {panel_id}")
        panel_nodes = db.execute(
            "SELECT payload FROM nodes WHERE scan_id=? AND panel_id=?",
            (scan_id, panel_id),
        ).fetchall()
        is_pasarguard = panel_row["managed_core_ids"] is not None or any(
            "core_config_id" in json.loads(node[0]) for node in panel_nodes
        )
        token = _token(panel_seed, "panel:" + panel_id)
        allowed_usernames = rollout_user_allowlist.get(panel_id)
        all_panels_json[panel_id] = {
            "token": token,
            "inbounds": sorted(tag_map),
            "inbound_ids": sorted(scope_ids),
            "source_tags": tag_map,
            "source": panel_id,
            "platform": "pasarguard" if is_pasarguard else "marzyar",
            "bulk_enrollment_reads": allowed_usernames is None,
            "bulk_all_users": allowed_usernames is None,
            "nodes": sorted(explicit_node_scope),
        }
        if allowed_usernames is not None:
            all_panels_json[panel_id]["username"] = allowed_usernames[0]

    if not set(panel_node_scopes) <= set(all_panels_json):
        raise ValueError("panel_nodes contains a panel outside the active O3 inventory")
    panels_json = {
        panel: value for panel, value in all_panels_json.items()
        if state["node_id"] in value["nodes"]
    }
    if not panels_json:
        raise ValueError("no O3 panels match the shared-node inbound configuration")
    material_start = len(materials)
    ss_templates = node_configs[state["node_id"]].get("ss_inbounds", [])
    ss_seed = _durable_seed(credentials / "shared-node-shadowsocks-seed")
    ss_server_keys = {}
    for declaration in declarations.values():
        if declaration["protocol"] != "shadowsocks":
            continue
        template = next(item for item in ss_templates
                        if item.get("tag") == declaration["tag"])
        method = str((template.get("settings") or {}).get("method") or "")
        if method.startswith("2022-"):
            ss_server_keys[str(declaration["id"])] = base64.b64encode(hmac.new(
                ss_seed, b"o3-shared-ss-server-v1\0" + str(declaration["id"]).encode(),
                hashlib.sha256,
            ).digest()).decode("ascii")
    for item in ss_templates:
        tag = str(item["tag"])
        declaration = by_tag[tag]
        config_for_file = json.loads(json.dumps(item))
        settings = config_for_file.setdefault("settings", {})
        source_tag = str(settings.pop("source_tag", ""))
        if not source_tag:
            source_tag = next((entry["tag"] for entry in declarations.values()
                               if entry["protocol"] == "vless"), "")
        if source_tag not in {entry["tag"] for entry in declarations.values()
                              if entry["protocol"] == "vless"}:
            raise ValueError(f"Shadowsocks inbound {tag} needs a declared VLESS identity source")
        source_id = by_tag[source_tag]["id"]
        for panel, panel_config in all_panels_json.items():
            if (declaration["id"] in panel_config["inbound_ids"]
                    and source_id not in panel_config["inbound_ids"]):
                raise ValueError(
                    f"panel {panel} scopes Shadowsocks inbound {declaration['id']} "
                    f"without its VLESS identity source {source_id}"
                )
        settings["credential_derivation"] = "uuid-sha256-v1"
        method = str(settings.get("method") or "")
        if method.startswith("2022-"):
            settings["password"] = ss_server_keys[str(declaration["id"])]
        else:
            settings.pop("password", None)
        settings["source_tag"] = source_tag
        _write_material(materials, container, f"ss-{declaration['id']}.json", config_for_file)
    _write_material(materials, container, "core.json", core)
    stats_token = _token(stats_seed, "node:" + state["node_id"])
    _write_raw_material(materials, container, "stats-token", stats_token)
    _write_material(materials, container, "panels.json", {
        panel: {"token": value["token"], "inbounds": value["inbounds"]}
        for panel, value in panels_json.items()
    })
    _write_material(materials, container, "panel-source-map.json", {
        panel: {"source_tags": value["source_tags"]}
        for panel, value in panels_json.items()
    })
    _write_material(materials, container, "agent-config.json", {
        "node_id": state["node_id"], "billing_mode": "xray-user-counters-v1",
        "listeners": inbound_specs,
    })
    pending_materials = materials[material_start:]
    material_manifest = sorted(
        (item["path"], item["content_base64"], item["mode"])
        for item in pending_materials
    )
    material_revision = hashlib.sha256(json.dumps(
        material_manifest, separators=(",", ":"), ensure_ascii=True,
    ).encode()).hexdigest()[:20]
    for item in pending_materials:
        item["path"] = f"revisions/{material_revision}/{item['path']}"
    mounts[0]["source"] = f"/var/lib/o3/{container}/config/revisions/{material_revision}"
    state["containers"].append({
        "name": container, "panel_id": "shared-o3", "image": image, "ipv4": ipv4,
        "environment": {
            "O3_NODE_ID": state["node_id"],
            "O3_CONFIG_DIR": "/etc/o3-shared",
            "O3_STATE_DIR": "/var/lib/o3-shared",
            "O3_MATERIAL_REVISION": material_revision,
        },
        "mounts": mounts, "published_ports": bindings,
        "health_tcp_port": management_container_port,
        "health_timeout_seconds": 90, "pull": "if-not-present", "recreate": True,
    })
    state["shared_node"] = {
        "container": container,
        "management_host_port": management_host_port,
        "management_container_port": management_container_port,
        "billing_mode": "xray-user-counters-v1",
        "inbounds": inbound_specs,
        "panels": [
            {
                "panel_id": panel,
                "inbounds": panels_json[panel]["inbound_ids"],
            }
            for panel in sorted(panels_json)
        ],
    }
    state["retire_containers"] = [
        name for name in state.get("retire_containers", []) if name != container
    ]

    # Controller-owned bridge material is shared by the existing API clients;
    # per-node agent tokens and per-node shared stats tokens stay in mode-0600 files.
    fleet_dir = Path(os.environ.get(
        "O3_SHARED_NODE_CONFIG_DIR", str(output.parent / "shared-node-fleet"),
    ))
    fleet_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fleet_dir.chmod(0o700)
    node_targets = []
    tunnel_ports = {}
    for node in sorted(fleet, key=lambda item: item["node_id"]):
        node_id = node["node_id"]
        token = node["agent_token"]
        endpoint = urlsplit(node["url"])
        if (endpoint.scheme != "http" or not endpoint.hostname or endpoint.port is None
                or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment):
            raise ValueError(f"shared-node agent endpoint is invalid for {node_id}")
        local_port = 45000 + int(hashlib.sha256(node_id.encode()).hexdigest()[:8], 16) % 10000
        if local_port in tunnel_ports:
            raise ValueError(f"shared-node SSH forward port collision: {node_id} and {tunnel_ports[local_port]}")
        tunnel_ports[local_port] = node_id
        suffix = hashlib.sha256(node_id.encode()).hexdigest()[:12]
        safe_node = re.sub(r"[^a-zA-Z0-9_.-]", "_", node_id)
        token_name = f"agent-token-{safe_node}-{suffix}"
        stats_name = f"stats-token-{safe_node}-{suffix}"
        _private(fleet_dir / token_name, token.encode())
        _private(fleet_dir / stats_name, _token(stats_seed, "node:" + node_id).encode())
        node_target = {
            "node_id": node_id,
            "url": f"http://127.0.0.1:{local_port}/v1/shared-node",
            "stats_url": f"http://127.0.0.1:{local_port}/v1/shared-node/stats",
            "agent_token_file": token_name,
            "stats_token_file": stats_name,
            "ssh_tunnel": {
                "host": node["address"], "user": "root", "port": 22,
                "local_port": local_port, "remote_host": "127.0.0.1",
                "remote_port": endpoint.port,
            },
        }
        node_target["panels"] = {
            panel: value["inbounds"]
            for panel, value in all_panels_json.items()
            if node_id in value["nodes"]
        }
        node_targets.append(node_target)
    _atomic_json(fleet_dir / "node-targets.json", {"nodes": node_targets})
    _atomic_json(fleet_dir / "panels.json", all_panels_json)
    fleet_by_id = {node["node_id"]: node for node in fleet}
    subscription_dir = fleet_dir / "subscriptions"
    subscription_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    subscription_dir.chmod(0o700)
    for panel_id, panel_config in all_panels_json.items():
        listeners = []
        subscription_nodes = _subscription_nodes(config, panel_id, panel_config["nodes"])
        for node_id in subscription_nodes:
            node_config = node_configs[node_id]
            for inbound_id in panel_config["inbound_ids"]:
                declaration = declarations[inbound_id]
                source_tags = panel_config["source_tags"].get(declaration["tag"], [])
                listeners.append(_shared_public_listener(
                    fleet_by_id[node_id], node_config, declaration, source_tags,
                    ss_server_keys.get(inbound_id),
                    panel_id,
                ))
        # Keep each transport together in exported subscriptions.
        order = {node_id: (node_configs[node_id].get("panel_subscription_order") or {}).get(
            panel_id, node_configs[node_id].get("subscription_order", 2**31 - 1))
                 for node_id in subscription_nodes}
        if any(type(value) is not int or value < 0 for value in order.values()):
            raise ValueError("shared-node subscription_order must be a non-negative integer")
        listeners.sort(key=lambda listener: _shared_listener_order(listener, order))
        manifest = {"panel_id": panel_id, "listeners": listeners}
        if panel_id in rollout_user_allowlist:
            manifest["user_allowlist"] = rollout_user_allowlist[panel_id]
        _private(subscription_dir / f"{panel_id}.json", (
            json.dumps(manifest, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode())
    return state["shared_node"]
