#!/usr/bin/env python3
"""Capture live Azure Key Vault responses from a FortiSOAR box into the fixtures.

Runs every operation through the box's connector configuration against a real key vault, keeps the raw
results in a local capture directory (never tracked), and writes sanitized copies into fixtures/.

Usage (credentials are read from the environment, never printed; load them with envrun):
  envrun <env-file> -- python tools/capture_kv.py capture --suffix <run-suffix>
  python tools/capture_kv.py write-fixtures        # rebuild fixtures/ from the raw captures
  python tools/capture_kv.py sanitize-check        # refuses real strings in fixtures/

Phases of ``capture``:
  A  success sweep on the live vault: every read, the temporary objects (a secret, a key and a certificate
     created through execute_api_request), and one access-policy call that the RBAC vault refuses (400)
  B  lifecycle on the temporary objects: enable/disable a version, the 403 and 404 reads, the deletes
  C  every operation under a configuration whose client secret is wrong (live 401 for each operation)
  D  only with --delete-scratch-vault: delete_key_vault on a scratch vault the app cannot read data from

Environment:
  AKV_TENANT_ID, AKV_CLIENT_ID, AKV_CLIENT_SECRET   the app registration (Secrets/Crypto/Certificates Officer
                                                    on the vault, Key Vault Contributor on the resource group)
  AKV_SUBSCRIPTION_ID   subscription that holds the vault (resolved from the az CLI when unset)
  AKV_VAULT             the vault under test (required)
  AKV_SCRATCH_VAULT     scratch vault for phase D and the 403 read (no data-plane role for the app)
  AKV_RESOURCE_GROUP    resource group of both vaults (required)
  AKV_CAPTURE_REAL_STRINGS  optional comma list of extra strings to scrub from fixtures
  PYFSR_INSTANCE        box alias (default 159)
  AKV_CAPTURES          local directory for raw captures (default ./kv-captures, gitignored)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
CONNECTOR = "azure-key-vault-v2"
VERSION = "3.0.0"
CONFIG = "Azure Key Vault v2 Lab"
BAD_CONFIG = "Azure Key Vault v2 Bad Secret"
PLACEHOLDER_VAULT = "contoso-kv"
PLACEHOLDER_SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
PLACEHOLDER_TENANT = "00000000-0000-0000-0000-000000000000"
PLACEHOLDER_GROUP = "rg-contoso-lab"
ZERO_VERSION_SEED = 1

#: every operation with the parameters the sweep sends (the vault and resource group are filled in at run time)
READ_OPS = ["list_key_vault", "get_key_vault", "list_keys", "get_key", "list_secret", "get_secret",
            "list_certificate", "get_certificate", "get_certificate_policy", "get_versions",
            "get_credentials", "get_credentials_details", "get_credential", "execute_api_request"]


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if not value:
        sys.exit("missing environment variable %s (load the app credentials with envrun)" % name)
    return value


def _subscription() -> str:
    if os.environ.get("AKV_SUBSCRIPTION_ID"):
        return os.environ["AKV_SUBSCRIPTION_ID"]
    return subprocess.run(["az", "account", "show", "--query", "id", "-o", "tsv"], capture_output=True,
                          text=True, check=True).stdout.strip()


def config_body(secret: str | None = None) -> dict:
    return {"tenant_id": _env("AKV_TENANT_ID"), "subscription_id": _subscription(),
            "client_id": _env("AKV_CLIENT_ID"),
            "client_secret": secret if secret is not None else _env("AKV_CLIENT_SECRET"),
            "vault_name": _env("AKV_VAULT"), "verify_ssl": True}


# --- sanitizing -------------------------------------------------------------------------------------------

_GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HEX32 = re.compile(r"\b[0-9a-f]{32}\b")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ISO_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z\b")
_EPOCH = re.compile(r"\b1[78]\d{8}\b")
_VAULT_HOST = re.compile(r"\b([a-z][a-z0-9-]{1,22}[a-z0-9])\.vault\.azure\.net")


class Sanitizer:
    """Maps real identifiers to placeholders. The mapping is per run, so the same input gives the same output."""

    def __init__(self, real_vaults: list[str], extra: list[str]):
        self.guids: dict[str, str] = {}
        self.hexes: dict[str, str] = {}
        self.real_vaults = [v for v in real_vaults if v]
        self.extra = [s for s in extra if s]
        self.fixed = {}
        for key, value in (("AKV_TENANT_ID", PLACEHOLDER_TENANT), ("AKV_SUBSCRIPTION_ID", PLACEHOLDER_SUBSCRIPTION)):
            if os.environ.get(key):
                self.fixed[os.environ[key]] = value
        if os.environ.get("AKV_SUBSCRIPTION_ID") is None:
            try:
                self.fixed[_subscription()] = PLACEHOLDER_SUBSCRIPTION
            except (OSError, subprocess.CalledProcessError):
                pass

    def _guid(self, match: re.Match) -> str:
        real = match.group(0)
        if real in self.fixed:
            return self.fixed[real]
        if real not in self.guids:
            self.guids[real] = "00000000-0000-0000-0000-%012d" % (len(self.guids) + 2)
        return self.guids[real]

    def _hex(self, match: re.Match) -> str:
        real = match.group(0)
        if real not in self.hexes:
            self.hexes[real] = "%032x" % (len(self.hexes) + 1 + ZERO_VERSION_SEED)
        return self.hexes[real]

    def text(self, value: str) -> str:
        for vault in self.real_vaults:
            value = value.replace(vault, PLACEHOLDER_VAULT)
        group = os.environ.get("AKV_RESOURCE_GROUP", "")
        if group:
            value = value.replace(group, PLACEHOLDER_GROUP)
        for real in self.extra:
            value = value.replace(real, "redacted")
        value = _GUID.sub(self._guid, value)
        value = _HEX32.sub(self._hex, value)
        value = _EMAIL.sub("user@contoso.example", value)
        value = _ISO_TS.sub("2000-01-01T00:00:00.000Z", value)
        value = _EPOCH.sub("1700000000", value)
        value = _VAULT_HOST.sub(lambda m: "%s.vault.azure.net" % PLACEHOLDER_VAULT
                                if m.group(1) != "contoso-kv" else m.group(0), value)
        return value

    def obj(self, value):
        if isinstance(value, dict):
            return {key: self.obj(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.obj(item) for item in value]
        if isinstance(value, str):
            return self.text(value)
        return value


def _sanitizer() -> Sanitizer:
    vaults = [os.environ.get("AKV_VAULT", ""), os.environ.get("AKV_SCRATCH_VAULT", "")]
    extra = []
    extra += [s for s in os.environ.get("AKV_CAPTURE_REAL_STRINGS", "").split(",") if s.strip()]
    return Sanitizer(vaults, extra)


# --- capture -----------------------------------------------------------------------------------------------

def _captures_dir() -> Path:
    path = Path(os.environ.get("AKV_CAPTURES", ROOT / "kv-captures"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _client():
    from pyfsr.instances import InstanceRegistry
    return InstanceRegistry.load().client(os.environ.get("PYFSR_INSTANCE", "159"))


def _run(c, config_uuid: str, entries: list, out: Path) -> list:
    rows = []
    for op, params in entries:
        try:
            result = c.connectors.execute(CONNECTOR, op, version=VERSION, config=config_uuid, params=params)
            rows.append({"op": op, "params": params, "status": "ok", "data": getattr(result, "data", result)})
        except Exception as error:  # the connector error text is the capture
            rows.append({"op": op, "params": params, "status": "error", "error": str(error)[:600]})
    out.write_text(json.dumps(rows, indent=2, default=str))
    return rows


def cmd_capture(args: dict) -> None:
    c = _client()
    suffix = args["suffix"]
    vault = _env("AKV_VAULT")
    rg = _env("AKV_RESOURCE_GROUP")
    scratch = os.environ.get("AKV_SCRATCH_VAULT", "")
    good = c.connectors.resolve_config(CONNECTOR, CONFIG)
    bad = c.connectors.resolve_config(CONNECTOR, BAD_CONFIG)
    if not good or not bad:
        sys.exit("create the %r and %r configurations first (see README)" % (CONFIG, BAD_CONFIG))
    d = _captures_dir()
    temp_secret, temp_key, temp_cert = "example-temp-" + suffix, "example-temp-key-" + suffix, "example-temp-cert-" + suffix
    phase_a = [
        ["list_key_vault", {"size": 5}],
        ["get_key_vault", {"vault_name": vault, "resource_group_name": rg}],
        ["update_vault_access_policy", {"vault_name": vault, "resource_group_name": rg, "operation_kind": "add",
                                        "access_policies": [{"tenantId": PLACEHOLDER_TENANT,
                                                             "objectId": PLACEHOLDER_TENANT,
                                                             "permissions": {"secrets": ["get"]}}]}],
        ["list_keys", {}], ["get_key", {"key_name": "example-rsa-key"}],
        ["list_secret", {}], ["get_secret", {"secret_name": "example-db-password"}],
        ["set_secret", {"secret_name": temp_secret, "secret_value": "REPLACE-ME-temp-value",
                        "content_type": "text/plain", "tags": {"purpose": "capture"}}],
        ["execute_api_request", {"plane": "vault", "endpoint": "/keys/%s/create" % temp_key, "method": "POST",
                                 "request_body": {"kty": "RSA", "key_size": 2048}}],
        ["execute_api_request", {"plane": "vault", "endpoint": "/certificates/%s/create" % temp_cert,
                                 "method": "POST", "request_body": {"policy": {
                                     "issuer": {"name": "Self"},
                                     "key_props": {"exportable": True, "kty": "RSA", "key_size": 2048, "reuse_key": False},
                                     "x509_props": {"subject": "CN=temp.example.com", "validity_months": 12},
                                     "secret_props": {"contentType": "application/x-pkcs12"}}}}],
        ["list_certificate", {"include_pending": False}],
        ["get_certificate", {"certificate_name": "example-tls-cert"}],
        ["get_certificate_policy", {"certificate_name": "example-tls-cert"}],
        ["get_versions", {"object_type": "secrets", "name": "example-db-password"}],
        ["get_credentials", {}], ["get_credentials_details", {"secret_id": "example-db-password"}],
        ["get_credential", {"secret_id": "example-db-password"}],
        ["execute_api_request", {"plane": "vault", "endpoint": "/secrets", "method": "GET",
                                 "query_params": {"maxresults": "1"}}],
    ]
    rows = _run(c, good, phase_a, d / "phase_a.json")
    set_row = next(r for r in rows if r["op"] == "set_secret" and r["status"] == "ok")
    version = set_row["data"]["id"].rstrip("/").split("/")[-1]
    phase_b = [
        ["update_secret_version", {"secret_name": temp_secret, "secret_version": version, "enabled": False}],
        ["get_secret", {"secret_name": temp_secret, "secret_version": version}],
        ["update_secret_version", {"secret_name": temp_secret, "secret_version": version, "enabled": True}],
        ["get_versions", {"object_type": "secrets", "name": temp_secret, "size": 5}],
        ["get_secret", {"secret_name": "example-no-such-secret"}],
        ["delete_secret", {"secret_name": temp_secret}],
        ["delete_key", {"key_name": temp_key}],
        ["delete_certificate", {"certificate_name": temp_cert}],
    ]
    if scratch:
        phase_b.insert(0, ["get_secret", {"vault_name": scratch, "secret_name": "example-probe"}])
    _run(c, good, phase_b, d / "phase_b.json")
    zero_version = "0" * 31 + "1"
    phase_c = [
        ["list_key_vault", {"size": 5}],
        ["get_key_vault", {"vault_name": vault, "resource_group_name": rg}],
        ["delete_key_vault", {"vault_name": vault, "resource_group_name": rg}],
        ["update_vault_access_policy", {"vault_name": vault, "resource_group_name": rg,
                                        "operation_kind": "add", "access_policies": [
                                            {"tenantId": PLACEHOLDER_TENANT, "objectId": PLACEHOLDER_TENANT,
                                             "permissions": {"secrets": ["get"]}}]}],
        ["list_keys", {}], ["get_key", {"key_name": "example-rsa-key"}],
        ["delete_key", {"key_name": "example-temp-probe"}],
        ["list_secret", {}], ["get_secret", {"secret_name": "example-db-password"}],
        ["set_secret", {"secret_name": "example-temp-probe", "secret_value": "REPLACE-ME-probe"}],
        ["update_secret_version", {"secret_name": "example-temp-probe", "secret_version": zero_version,
                                   "enabled": True}],
        ["delete_secret", {"secret_name": "example-temp-probe"}],
        ["list_certificate", {}], ["get_certificate", {"certificate_name": "example-tls-cert"}],
        ["delete_certificate", {"certificate_name": "example-tls-cert"}],
        ["get_certificate_policy", {"certificate_name": "example-tls-cert"}],
        ["get_versions", {"object_type": "secrets", "name": "example-db-password"}],
        ["get_credentials", {}], ["get_credentials_details", {"secret_id": "example-db-password"}],
        ["get_credential", {"secret_id": "example-db-password"}],
        ["execute_api_request", {"plane": "vault", "endpoint": "/secrets", "method": "GET"}],
    ]
    _run(c, bad, phase_c, d / "phase_c.json")
    if args.get("delete_scratch") and scratch:
        _run(c, good, [["delete_key_vault", {"vault_name": scratch, "resource_group_name": rg}]], d / "phase_d.json")
    print("captures written to %s" % d)


# --- fixtures ------------------------------------------------------------------------------------------------

def _ok(rows: list, op: str) -> dict:
    return next(r for r in rows if r["op"] == op and r["status"] == "ok")["data"]


def _err(rows: list, op: str, contains: str = "") -> str:
    for r in rows:
        if r["op"] == op and r["status"] == "error" and contains in r.get("error", ""):
            return r["error"]
    raise KeyError("no error for %s containing %r" % (op, contains))


def cmd_write_fixtures(args: dict) -> None:
    d = _captures_dir()
    a = json.loads((d / "phase_a.json").read_text())
    b = json.loads((d / "phase_b.json").read_text())
    c_rows = json.loads((d / "phase_c.json").read_text())
    san = _sanitizer()
    live = FIXTURES / "live"
    (live / "errors").mkdir(parents=True, exist_ok=True)
    (live / "status").mkdir(parents=True, exist_ok=True)
    success = {
        "list_key_vault": a, "get_key_vault": a, "list_keys": a, "get_key": a, "list_secret": a,
        "get_secret": a, "set_secret": a, "list_certificate": a, "get_certificate": a,
        "get_certificate_policy": a, "get_versions": a, "get_credentials": a,
        "get_credentials_details": a, "get_credential": a, "execute_api_request": a,
        "update_secret_version": b, "delete_secret": b, "delete_key": b, "delete_certificate": b,
    }
    if (d / "phase_d.json").exists():
        success["delete_key_vault"] = json.loads((d / "phase_d.json").read_text())
    for op, rows in success.items():
        pick = [r for r in rows if r["op"] == op and r["status"] == "ok"]
        if op == "execute_api_request":
            pick = [r for r in rows if r["op"] == op and r["status"] == "ok" and r["params"].get("endpoint") == "/secrets"]
        if op == "get_secret":
            pick = [r for r in rows if r["op"] == op and r["status"] == "ok"
                    and "secret_version" not in r["params"]]
        if op == "get_versions":
            pick = [r for r in rows if r["op"] == op and r["status"] == "ok"]
        if op == "delete_key_vault":
            pick = [r for r in rows if r["op"] == op and r["status"] == "ok"]
        if op == "update_secret_version":
            pick = [r for r in rows if r["op"] == op and r["status"] == "ok" and r["params"]["enabled"] is True]
        (live / (op + ".json")).write_text(json.dumps(san.obj(pick[0]["data"]), indent=2) + "\n")
    # the 401 is per operation: every operation under the wrong client secret
    for row in c_rows:
        if row["status"] != "error":
            continue
        record = {"op": row["op"], "source": "live", "error": san.text(row["error"])}
        (live / "errors" / (row["op"] + ".json")).write_text(json.dumps(record, indent=2) + "\n")
    status = {
        "400": {"status": "400", "op": "update_vault_access_policy", "source": "live",
                "error": san.text(_err(a, "update_vault_access_policy", "HTTP 400"))},
        "401": {"status": "401", "op": "list_secret", "source": "live",
                "error": san.text(_err(c_rows, "list_secret", "HTTP 401"))},
        "403": {"status": "403", "op": "get_secret", "source": "live",
                "error": san.text(_err(b, "get_secret", "HTTP 403"))},
        "404": {"status": "404", "op": "get_secret", "source": "live",
                "error": san.text(_err(b, "get_secret", "HTTP 404"))},
    }
    for code, record in status.items():
        (live / "status" / (code + ".json")).write_text(json.dumps(record, indent=2) + "\n")
    print("fixtures written")


# --- sanitize check ------------------------------------------------------------------------------------------

_LEAK_PATTERNS = [r"[a-z0-9-]+\.onmicrosoft\.com", r"(?<![A-Za-z0-9-])(?!contoso-kv\.vault)[a-z0-9-]+\.vault\.azure\.net", r"\b10\.\d+\.\d+\.\d+\b",
                  r"[A-Za-z0-9._%+-]+@(?!contoso\.example)[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                  r"\b(?!00000000-0000-0000-0000-)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                  r"\b20\d\d-\d\d-\d\dT(?!00:00:00\.000Z)"]


def cmd_sanitize_check(args: dict) -> None:
    real = [s for s in os.environ.get("AKV_CAPTURE_REAL_STRINGS", "").split(",") if s.strip()]
    real += [os.environ.get(k, "") for k in ("AKV_VAULT", "AKV_SCRATCH_VAULT", "AKV_TENANT_ID", "AKV_CLIENT_ID",
                                             "AKV_SUBSCRIPTION_ID")]
    problems = []
    for path in sorted(FIXTURES.rglob("*.json")):
        text = path.read_text()
        for pattern in _LEAK_PATTERNS:
            for match in re.finditer(pattern, text):
                if match.group(0).startswith("1700000000"):
                    continue
                problems.append("%s: %s" % (path.relative_to(ROOT), match.group(0)))
        for value in real:
            if value and value in text:
                problems.append("%s: real value present" % path.relative_to(ROOT))
    if problems:
        print("\n".join(problems[:50]))
        sys.exit("sanitize-check FAILED (%d)" % len(problems))
    print("sanitize-check clean")


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    command = sys.argv[1]
    args = {"suffix": "run"}
    if "--suffix" in sys.argv:
        args["suffix"] = sys.argv[sys.argv.index("--suffix") + 1]
    args["delete_scratch"] = "--delete-scratch-vault" in sys.argv
    if command == "capture":
        cmd_capture(args)
    elif command == "write-fixtures":
        cmd_write_fixtures(args)
    elif command == "sanitize-check":
        cmd_sanitize_check(args)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
