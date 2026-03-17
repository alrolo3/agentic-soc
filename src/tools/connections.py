"""
Connection factory helpers.

Centralises the credentials and construction of the two external
connections used by the SOC tools:

* :func:`get_wazuh_connection` — Wazuh REST API (JWT-authenticated).
* :func:`get_opensearch_client` — OpenSearch client for Wazuh indices.

Credentials are read from environment variables (set via a ``.env`` file):

  WAZUH_API_HOST       — Wazuh manager host (default: 100.85.91.26)
  WAZUH_API_PORT       — Wazuh manager REST port (default: 55000)
  WAZUH_API_USER       — Wazuh API username (default: wazuh)
  WAZUH_API_PASSWORD   — Wazuh API password

  OPENSEARCH_HOST      — OpenSearch host (default: 100.114.197.22)
  OPENSEARCH_PORT      — OpenSearch port (default: 9200)
  OPENSEARCH_USER      — OpenSearch username (default: admin)
  OPENSEARCH_PASSWORD  — OpenSearch password
"""

import os
import ssl

from dotenv import load_dotenv
from opensearchpy import OpenSearch, RequestsHttpConnection

from src.wazuh.api import WazuhAPIConnection

load_dotenv()


# ---------------------------------------------------------------------------
# Wazuh REST API
# ---------------------------------------------------------------------------

def get_wazuh_connection() -> WazuhAPIConnection:
    """Return an authenticated :class:`WazuhAPIConnection` instance.

    Connection parameters are read from environment variables.
    """
    return WazuhAPIConnection(
        host=os.environ.get("WAZUH_API_HOST", "100.85.91.26"),
        port=int(os.environ.get("WAZUH_API_PORT", "55000")),
        user=os.environ.get("WAZUH_API_USER", "wazuh"),
        password=os.environ["WAZUH_API_PASSWORD"],
        verify_ssl=False,
    )


# ---------------------------------------------------------------------------
# OpenSearch (Wazuh indices)
# ---------------------------------------------------------------------------

def get_opensearch_client() -> OpenSearch:
    """Return an :class:`OpenSearch` client configured for the Wazuh indices.

    Connection parameters are read from environment variables.
    """
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    opensearch_auth = (
        os.environ.get("OPENSEARCH_USER", "admin"),
        os.environ["OPENSEARCH_PASSWORD"],
    )

    return OpenSearch(
        hosts=[
            {
                "host": os.environ.get("OPENSEARCH_HOST", "100.114.197.22"),
                "port": int(os.environ.get("OPENSEARCH_PORT", "9200")),
            }
        ],
        http_compress=True,
        http_auth=opensearch_auth,
        use_ssl=True,
        ssl_context=ssl_ctx,
        verify_certs=False,
        ssl_assert_hostname=False,
        ssl_show_warn=False,
        connection_class=RequestsHttpConnection,
    )
