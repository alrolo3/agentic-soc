"""
Wazuh REST API connection and Syscollector client.

Provides :class:`WazuhAPIConnection` for authenticated HTTP communication
with the Wazuh manager REST API, and :class:`WazuhAPISyscollector` for
querying the per-agent syscollector endpoints (hardware, OS, packages, ports,
processes, network, users, groups, hotfixes).
"""

import json
from base64 import b64encode
from typing import Any, Optional

import requests


class WazuhAPIError(Exception):
    """Raised when the Wazuh REST API returns an unexpected response."""


class WazuhAPIConnection:
    """Authenticated session to the Wazuh manager REST API."""

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        verify_ssl: bool = False,
        timeout: int = 20,
    ):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        self.base_url = f"https://{self.host}:{self.port}"
        self.session = requests.Session()
        self.session.verify = self.verify_ssl
        self.token: Optional[str] = None

        self._authenticate()

    def _authenticate(self) -> None:
        login_url = f"{self.base_url}/security/user/authenticate"
        basic_auth = f"{self.user}:{self.password}".encode()

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Basic {b64encode(basic_auth).decode()}",
        }

        response = self.session.post(
            login_url,
            headers=headers,
            timeout=self.timeout,
        )
        response.raise_for_status()

        payload = response.json()
        try:
            self.token = payload["data"]["token"]
        except KeyError as e:
            raise WazuhAPIError(
                f"No se pudo obtener el token de Wazuh. Respuesta: {payload}"
            ) from e

        self.session.headers.update(
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
            }
        )

    def get(self, path: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        response = self.session.get(url, params=params, timeout=self.timeout)
        response.raise_for_status()
        return response.json()


class WazuhAPISyscollector:
    """High-level client for the Wazuh Syscollector REST endpoints."""

    ENDPOINTS: dict[str, str] = {
        "hardware": "Hardware inventory of the agent",
        "os": "Operating system information",
        "packages": "Installed packages/software",
        "ports": "Open/listening ports",
        "processes": "Running processes",
        "netaddr": "Network addresses",
        "netiface": "Network interfaces",
        "netproto": "Network protocols",
        "users": "Local users",
        "groups": "Local groups",
        "hotfixes": "Installed hotfixes/patches",
    }

    def __init__(self, connection: WazuhAPIConnection):
        self.connection = connection

    def list_endpoints(self) -> dict[str, Any]:
        return {
            "available_endpoints": [
                {"name": name, "description": description}
                for name, description in self.ENDPOINTS.items()
            ],
            "usage_hint": (
                "Use action='fetch' with agent_id and one endpoint name from this list."
            ),
        }

    def fetch(self, agent_id: str | int, endpoint: str) -> dict[str, Any]:
        if endpoint not in self.ENDPOINTS:
            raise ValueError(
                f"Unsupported syscollector endpoint '{endpoint}'. "
                f"Valid values: {', '.join(sorted(self.ENDPOINTS))}"
            )

        params = {"pretty": "true"}
        path = f"syscollector/{agent_id}/{endpoint}"
        data = self.connection.get(path, params=params)

        return {
            "agent_id": str(agent_id),
            "endpoint": endpoint,
            "description": self.ENDPOINTS[endpoint],
            "data": data,
        }
