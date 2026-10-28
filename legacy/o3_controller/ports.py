"""Stable O³ control- and data-plane port assignments."""

AGENT_API_PORT = 63003
BEDROCK_API_PORT = 63002
LEGACY_AGENT_API_PORT = 30000

DATA_PLANE_MIN_PORT = 10000
DATA_PLANE_MAX_PORT = 59999
CONTAINER_MANAGEMENT_MIN_PORT = 60000
CONTAINER_MANAGEMENT_MAX_PORT = 62999


def agent_api_url(address: str, port: int = AGENT_API_PORT) -> str:
    return f"http://{address}:{port}"
