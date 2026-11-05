"""Controller-only interpretation of original Docker/Xray access records."""
from datetime import datetime
import json
import re

ACCESS = re.compile(r"\bfrom\s+(\S+)\s+(accepted|rejected)\s+(tcp|udp):([^\s]+)(?:\s+\[([^\]]+)\])?")
EMAIL = re.compile(r"\bemail:\s*([^\s]+)")


def endpoint(value):
    value = re.sub(r"^(tcp|udp):", "", value)
    host, _, port = value.rpartition(":")
    number = int(port)
    if not 0 <= number <= 65535:
        raise ValueError("invalid endpoint port")
    return host.strip("[]"), number


def parse_records(payload):
    from .outbound_attribution import parse_socket, parse_conntrack
    result = []
    for record in payload["events"]:
        if "raw_docker" not in record:
            result.append(record)  # Compatibility with already queued v1 batches/edge counters.
            continue
        wrapped = json.loads(record["raw_docker"])
        text = wrapped.get("log", "")
        observed = record['observed_at_ms']
        if wrapped.get('time'):
            observed = int(datetime.fromisoformat(wrapped['time'].replace('Z', '+00:00')).timestamp()*1000)
        special = parse_socket(text)
        if special is None and record.get('container_name') == '__host_conntrack__':
            special = parse_conntrack(text)
        if special:
            result.append({**special, 'sequence':record['sequence'], 'observed_at_ms':int(special.get('observed_at_ms') or observed),
                           'panel_id':record.get('panel_id',''), 'container_name':record['container_name'],
                           'outcome':special['kind']})
            continue
        match = ACCESS.search(text)
        if not match:
            continue  # Unmatched lines remain available in the immutable archive.
        source, outcome, network, destination, route = match.groups()
        source_ip, source_port = endpoint(source)
        destination_ip, destination_port = endpoint(destination)
        email = EMAIL.search(text)
        observed = record["observed_at_ms"]
        if wrapped.get("time"):
            observed = int(datetime.fromisoformat(wrapped["time"].replace("Z", "+00:00")).timestamp()*1000)
        result.append({"sequence": record["sequence"], "observed_at_ms": observed,
            "panel_id": record["panel_id"], "container_name": record["container_name"],
            "user_key": email[1] if email else "", "inbound_tag": re.split(r"\s+(?:>>|->)\s+", route or "")[0],
            "source_ip": source_ip, "source_port": source_port, "destination": destination_ip,
            "destination_port": destination_port, "network": network, "outcome": outcome, "outbound_tag": re.split(r"\s+(?:>>|->)\s+", route or "")[-1]})
    return result
