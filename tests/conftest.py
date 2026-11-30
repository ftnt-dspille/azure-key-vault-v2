"""Test fixtures for the Azure Key Vault v2 connector.

- Stubs the FortiSOAR connector SDK so the connector imports standalone.
- Registers the hyphenated connector directory as the importable package ``akv``.
- Serves a FakeAzure on a loopback ephemeral port (standard library only): the Entra ID token endpoint,
  the Azure Resource Manager and the Key Vault data plane. Each operation is answered with its live capture
  from fixtures/live/ unless a test overrides the status for that operation.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent
LIVE = CONNECTOR_DIR / "fixtures" / "live"
SYNTH = CONNECTOR_DIR / "fixtures" / "synthetic"

# --- stub the FortiSOAR SDK ----------------------------------------------------------------------
if "connectors" not in sys.modules:
    _connectors = types.ModuleType("connectors")
    _connectors.__path__ = []
    _core = types.ModuleType("connectors.core")
    _core.__path__ = []
    _connector_mod = types.ModuleType("connectors.core.connector")

    class ConnectorError(Exception):
        pass

    import logging

    class Connector:
        pass

    _connector_mod.ConnectorError = ConnectorError
    _connector_mod.get_logger = lambda name: logging.getLogger(name)
    _connector_mod.Connector = Connector
    _core.connector = _connector_mod
    _connectors.core = _core
    sys.modules["connectors"] = _connectors
    sys.modules["connectors.core"] = _core
    sys.modules["connectors.core.connector"] = _connector_mod

# --- make the hyphenated directory importable as the 'akv' package -------------------------------
if "akv" not in sys.modules:
    _pkg = types.ModuleType("akv")
    _pkg.__path__ = [str(CONNECTOR_DIR)]
    sys.modules["akv"] = _pkg

from akv import connections  # noqa: E402

TENANT = "00000000-0000-0000-0000-000000000000"
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
VAULT = "contoso-kv"
RG = "rg-contoso-lab"

#: operation -> (HTTP method, path regex) served by the fake, in the order the server checks them.
OP_ROUTES = {
    "list_key_vault": ("GET", r"^/subscriptions/[^/]+/providers/Microsoft\.KeyVault/vaults$"),
    "get_key_vault": ("GET", r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.KeyVault/vaults/[^/]+$"),
    "delete_key_vault": ("DELETE", r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.KeyVault/vaults/[^/]+$"),
    "create_key_vault": ("PUT", r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.KeyVault/vaults/[^/]+$"),
    "create_key": ("POST", r"^/keys/[^/]+/create$"),
    "create_certificate": ("POST", r"^/certificates/[^/]+/create$"),
    "purge_deleted_key_vault": ("POST", r"/deletedVaults/[^/]+/purge$"),
    "update_vault_access_policy": ("PUT", r"/accessPolicies/(add|replace|remove)$"),
    "list_keys": ("GET", r"^/keys$"),
    "get_key": ("GET", r"^/keys/[^/]+(/[0-9a-f]{32})?$"),
    "delete_key": ("DELETE", r"^/keys/[^/]+$"),
    "list_secret": ("GET", r"^/secrets$"),
    "get_secret": ("GET", r"^/secrets/[^/]+(/[0-9a-f]{32})?$"),
    "set_secret": ("PUT", r"^/secrets/[^/]+$"),
    "update_secret_version": ("PATCH", r"^/secrets/[^/]+/[0-9a-f]{32}$"),
    "delete_secret": ("DELETE", r"^/secrets/[^/]+$"),
    "list_certificate": ("GET", r"^/certificates$"),
    "get_certificate": ("GET", r"^/certificates/[^/]+(/[0-9a-f]{32})?$"),
    "delete_certificate": ("DELETE", r"^/certificates/[^/]+$"),
    "get_certificate_policy": ("GET", r"^/certificates/[^/]+/policy$"),
    "get_versions": ("GET", r"^/(secrets|keys|certificates)/[^/]+/versions$"),
    "execute_api_request": ("GET", r"^/__generic__$"),
}
#: ops whose route is matched on the method and path regex above; these also serve as the picker sources.
PLANE_BY_OP = {"get_key_vault": "management", "delete_key_vault": "management",
               "purge_deleted_key_vault": "management",
               "create_key_vault": "management",
               "update_vault_access_policy": "management", "list_key_vault": "management"}


class FakeState:
    def __init__(self):
        self.port = 0
        self.reset()

    def reset(self):
        self.requests = []          # dicts: method, path, query, headers, body
        self.token_hits = 0
        self.token_status = 200     # set to 401 to simulate a wrong client secret
        self.overrides = {}         # op -> (status, body) to answer instead of the capture
        self.generic_body = None    # body answered for the generic route


STATE = FakeState()


def load_mock(op: str):
    synthetic = SYNTH / (op + ".json")
    if synthetic.exists():
        return json.loads(synthetic.read_text())
    return json.loads((LIVE / (op + ".json")).read_text())


def _op_for(method: str, path: str, plane: str) -> str | None:
    for op, (verb, pattern) in OP_ROUTES.items():
        if verb != method or not re.search(pattern, path):
            continue
        if op in PLANE_BY_OP and PLANE_BY_OP[op] != plane:
            continue
        if op not in PLANE_BY_OP and plane == "management":
            continue
        return op
    return None


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        return

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        return json.loads(raw) if raw else None

    def _send(self, status, body):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path.endswith("/oauth2/v2.0/token"):
            STATE.token_hits += 1
            if STATE.token_status != 200:
                return self._send(STATE.token_status, {"error": "invalid_client",
                                                       "error_description": "AADSTS7000215: Invalid client secret provided."})
            return self._send(200, {"access_token": "fake-token-%d" % STATE.token_hits, "expires_in": 3600})
        return self._route("POST")

    def _route(self, method):
        parsed = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        headers = {k.lower(): v for k, v in self.headers.items()}
        if not headers.get("authorization", "").startswith("Bearer fake-token-"):
            return self._send(401, {"error": {"code": "AuthenticationFailed", "message": "no bearer"}})
        path = parsed.path
        if path.startswith("/vault/"):           # data plane: the fake serves it under /vault/<name>
            path = "/" + "/".join(path.split("/")[3:])
            plane = "vault"
        else:
            plane = "management"
        body = self._body()
        STATE.requests.append({"method": method, "path": path, "query": query,
                               "headers": headers, "body": body, "plane": plane})
        op = _op_for(method, path, plane)
        if op is None:
            if STATE.generic_body is not None:
                return self._send(200, STATE.generic_body)
            return self._send(404, {"error": {"code": "NotFound", "message": "no route for %s" % path}})
        if op in STATE.overrides:
            status, payload = STATE.overrides[op]
            return self._send(status, payload)
        return self._send(200, load_mock(op))

    def do_GET(self):
        self._route("GET")

    def do_PUT(self):
        self._route("PUT")

    def do_PATCH(self):
        self._route("PATCH")

    def do_DELETE(self):
        self._route("DELETE")


@pytest.fixture(scope="session")
def fake_azure():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    STATE.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield STATE
    server.shutdown()


@pytest.fixture
def azure(fake_azure, monkeypatch):
    """Points the connector at the fake server and resets its state and the token cache."""
    fake_azure.reset()
    base = "http://127.0.0.1:%d" % fake_azure.port
    monkeypatch.setattr(connections, "AUTHORITY_HOST", base)
    monkeypatch.setattr(connections, "ARM_BASE", base)
    connections._token_cache.clear()

    def fake_base(self, plane, vault_name=None):
        if plane == "management":
            return base, connections.ARM_SCOPE, connections.ARM_API_VERSION
        vault = connections.check_vault_name(vault_name or self.vault_name or "")
        return base + "/vault/" + vault, connections.VAULT_SCOPE, connections.VAULT_API_VERSION

    monkeypatch.setattr(connections.KeyVaultClient, "_base", fake_base)
    return fake_azure


@pytest.fixture
def config():
    return {"tenant_id": TENANT, "client_id": "00000000-0000-0000-0000-0000000000aa",
            "client_secret": "fake-secret", "subscription_id": SUBSCRIPTION, "vault_name": VAULT,
            "verify_ssl": False}
