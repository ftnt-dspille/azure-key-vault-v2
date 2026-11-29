"""Which Azure Key Vault v2 mocks were not captured live, and why.

Every other success payload is a live capture from the test vault (tools/capture_kv.py). A synthetic mock is
built from a live capture of the same resource and changed only where the live vault cannot produce the case.
"""
from __future__ import annotations

#: operation -> why its success mock is synthetic
SYNTHETIC_OPS: dict[str, str] = {
    "update_vault_access_policy": (
        "The test vault uses Azure RBAC for data access, and Azure refuses access-policy writes on RBAC vaults "
        "(live: HTTP 400). The success shape is the vault resource with the access policy entries, built from "
        "the live get_key_vault capture."),
}

#: operation -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_ERRORS: dict[str, str] = {
    "get_credentials_details": (
        "The operation returns a fixed masked value without a remote call, so no failure can be produced live."),
}

#: HTTP status -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_STATUS: dict[str, str] = {
    "429": "Key Vault throttling cannot be provoked on demand on a test vault",
}
