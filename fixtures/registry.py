"""Which Azure Key Vault v2 mocks were not captured live, and why.

Every other success payload is a live capture from the test vault (tools/capture_kv.py). A synthetic mock is
built from a live capture of the same resource and changed only where the live vault cannot produce the case.
"""
from __future__ import annotations

#: operation -> why its success mock is synthetic
SYNTHETIC_OPS: dict[str, str] = {
    "purge_deleted_key_vault": (
        "The purge returns no body; the connector reports the HTTP status and a result text, which the success mock "
        "stands for. The live run purges the scratch vault the run deleted."),
    "create_key_vault": (
        "Creating a vault is a write on the lab resource group; the success mock is the vault resource the "
        "live get_key_vault capture describes, with the RBAC flag the connector sends. The live run creates the "
        "scratch vault and reads it back."),
    "create_key": (
        "Creating a key adds an object to the lab vault, so the success mock is the key bundle shape of the live "
        "get_key capture. The live run creates a per-run key and deletes it."),
    "create_certificate": (
        "Certificate creation is asynchronous in Key Vault; the success mock is the completed pending operation "
        "shape. The poll loop is exercised by the live run, which waits for the real operation."),
    "update_vault_access_policy": (
        "The test vault uses Azure RBAC for data access, and Azure refuses access-policy writes on RBAC vaults "
        "(live: HTTP 400). The success shape is the vault resource with the access policy entries, built from "
        "the live get_key_vault capture."),
}

#: operation -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_ERRORS: dict[str, str] = {
    "purge_deleted_key_vault": (
        "A purge is refused without the purge permission on the vault location; the lab principal is granted it or "
        "the live run records the refusal. This error mock is documented from the ARM permission model."),
    "create_key_vault": (
        "The name-taken refusal (409) of a soft-deleted vault is not reproduced on purpose: the live run uses a "
        "fresh per-run name, so the conflict cannot be provoked without leaving a vault behind."),
    "create_key": (
        "A 403 needs a vault whose access the caller does not hold; the lab vault grants the connector's principal "
        "key create, so the refusal is documented from the Key Vault permission model, not provoked live."),
    "create_certificate": (
        "A 403 needs a vault whose access the caller does not hold; the lab vault grants the connector's principal "
        "certificate create, so the refusal is documented from the Key Vault permission model, not provoked live."),
    "get_credentials_details": (
        "The operation returns a fixed masked value without a remote call, so no failure can be produced live."),
}

#: HTTP status -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_STATUS: dict[str, str] = {
    "429": "Key Vault throttling cannot be provoked on demand on a test vault",
}
