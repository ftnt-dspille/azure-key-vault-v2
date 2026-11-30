"""Pydantic models for every Azure Key Vault v2 operation: the input a playbook sends and the output it gets.

``OPERATION_MODELS`` maps each operation to ``(InputModel, OutputModel)``. Input models declare exactly the
parameters in info.json (the coverage test enforces it). Output models allow extra keys, so an Azure field added
later does not break a playbook, and they validate the captured mocks in fixtures/.
"""
from __future__ import annotations

from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, RootModel

VaultName = Field(None, min_length=3, max_length=24, pattern=r"^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$",
                  description="Key vault name. Empty uses the Vault Name of the connector configuration.")
ObjectName = r"^[0-9A-Za-z-]{1,127}$"
VersionId = r"^[0-9a-f]{32}$"
JsonIn = Optional[Union[dict[str, Any], list[Any], str]]


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow")


# --- inputs ----------------------------------------------------------------------------------------

class NoInput(_Model):
    """Operations that take no parameters."""


class ListVaultsInput(_Model):
    size: Optional[int] = Field(None, ge=1, description="Maximum vaults per page ($top).")


class VaultResourceInput(_Model):
    vault_name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$")
    resource_group_name: str = Field(pattern=r"^[-\w._()]{1,90}$")


class UpdateAccessPolicyInput(VaultResourceInput):
    operation_kind: Literal["add", "replace", "remove"]
    access_policies: JsonIn = Field(description="Access policy entries (JSON array).")


class ListKeysInput(_Model):
    vault_name: Optional[str] = VaultName
    size: Optional[int] = Field(None, ge=1, le=25)


class GetKeyInput(_Model):
    vault_name: Optional[str] = VaultName
    key_name: str = Field(pattern=ObjectName)
    key_version: Optional[str] = Field(None, pattern=VersionId)


class DeleteKeyInput(_Model):
    vault_name: Optional[str] = VaultName
    key_name: str = Field(pattern=ObjectName)


class CreateVaultInput(VaultResourceInput):
    location: str = Field(min_length=1)
    sku: Literal["standard", "premium"] = "standard"
    access_policies: JsonIn = None
    enable_rbac_authorization: Optional[bool] = None


class PurgeVaultInput(_Model):
    vault_name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$")
    location: str = Field(min_length=1)


class CreateKeyInput(_Model):
    vault_name: Optional[str] = VaultName
    key_name: str = Field(pattern=ObjectName)
    key_type: Literal["RSA", "EC"] = "RSA"
    key_size: Optional[int] = Field(None, description="2048, 3072 or 4096 (RSA).")
    curve: Optional[Literal["P-256", "P-384", "P-521"]] = None


class CreateCertificateInput(_Model):
    vault_name: Optional[str] = VaultName
    certificate_name: str = Field(pattern=ObjectName)
    subject: str = Field(pattern=r"^CN=.+")
    validity_months: Optional[int] = Field(None, ge=1, le=120)
    key_size: Optional[int] = None


class ListSecretsInput(_Model):
    vault_name: Optional[str] = VaultName
    size: Optional[int] = Field(None, ge=1, le=25)


class GetSecretInput(_Model):
    vault_name: Optional[str] = VaultName
    secret_name: str = Field(pattern=ObjectName)
    secret_version: Optional[str] = Field(None, pattern=VersionId)


class SetSecretInput(_Model):
    vault_name: Optional[str] = VaultName
    secret_name: str = Field(pattern=ObjectName)
    secret_value: str = Field(min_length=1)
    content_type: Optional[str] = None
    tags: JsonIn = None


class UpdateSecretVersionInput(_Model):
    vault_name: Optional[str] = VaultName
    secret_name: str = Field(pattern=ObjectName)
    secret_version: str = Field(pattern=VersionId)
    enabled: bool = False


class DeleteSecretInput(_Model):
    vault_name: Optional[str] = VaultName
    secret_name: str = Field(pattern=ObjectName)


class ListCertificatesInput(_Model):
    vault_name: Optional[str] = VaultName
    include_pending: Optional[bool] = None
    size: Optional[int] = Field(None, ge=1, le=25)


class GetCertificateInput(_Model):
    vault_name: Optional[str] = VaultName
    certificate_name: str = Field(pattern=ObjectName)
    certificate_version: Optional[str] = Field(None, pattern=VersionId)


class DeleteCertificateInput(_Model):
    vault_name: Optional[str] = VaultName
    certificate_name: str = Field(pattern=ObjectName)


class GetCertificatePolicyInput(_Model):
    vault_name: Optional[str] = VaultName
    certificate_name: str = Field(pattern=ObjectName)


class GetVersionsInput(_Model):
    vault_name: Optional[str] = VaultName
    object_type: Literal["secrets", "keys", "certificates"]
    name: str = Field(pattern=ObjectName)
    size: Optional[int] = Field(None, ge=1, le=25)


class GetCredentialsDetailsInput(_Model):
    secret_id: Optional[str] = None


class GetCredentialInput(_Model):
    vault_name: Optional[str] = VaultName
    secret_id: str = Field(pattern=ObjectName)


class ApiRequestInput(_Model):
    plane: Literal["vault", "management"]
    vault_name: Optional[str] = VaultName
    endpoint: str = Field(min_length=1, description="Path only, for example /secrets.")
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    query_params: JsonIn = None
    request_body: JsonIn = None
    api_version: Optional[str] = None
    extra_headers: JsonIn = None


# --- outputs ---------------------------------------------------------------------------------------

class VaultResource(_Model):
    id: Optional[str] = None
    name: Optional[str] = None
    type: Optional[str] = None
    location: Optional[str] = None
    tags: dict[str, Any] = {}
    properties: dict[str, Any] = {}


class ListVaultsOutput(_Model):
    value: list[VaultResource] = []
    nextLink: Optional[str] = None


class DeleteVaultOutput(_Model):
    status: int
    result: str


class KeyItem(_Model):
    kid: Optional[str] = None
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    managed: Optional[bool] = None


class ListKeysOutput(_Model):
    value: list[KeyItem] = []
    nextLink: Optional[str] = None


class KeyBundle(_Model):
    key: dict[str, Any] = {}
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    managed: Optional[bool] = None


class CertificateOperation(_Model):
    """The pending certificate operation Key Vault returns; status completed once the certificate exists."""
    id: Optional[str] = None
    issuer: dict[str, Any] = {}
    status: Optional[str] = None
    status_details: Optional[str] = None
    target: Optional[str] = None
    request_id: Optional[str] = None
    cancellation_requested: Optional[bool] = None


class DeletedObjectOutput(_Model):
    """Soft-deleted secret, key or certificate: the recovery id and the purge schedule."""
    id: Optional[str] = None
    recoveryId: Optional[str] = None
    deletedDate: Optional[int] = None
    scheduledPurgeDate: Optional[int] = None


class SecretItem(_Model):
    id: Optional[str] = None
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    contentType: Optional[str] = None


class ListSecretsOutput(_Model):
    value: list[SecretItem] = []
    nextLink: Optional[str] = None


class SecretBundle(_Model):
    id: Optional[str] = None
    value: Optional[str] = None
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    contentType: Optional[str] = None
    kid: Optional[str] = None


class CredentialPasswordOutput(_Model):
    password: Optional[str] = None


class CertificateItem(_Model):
    id: Optional[str] = None
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    x5t: Optional[str] = None


class ListCertificatesOutput(_Model):
    value: list[CertificateItem] = []
    nextLink: Optional[str] = None


class CertificateBundle(_Model):
    id: Optional[str] = None
    kid: Optional[str] = None
    sid: Optional[str] = None
    x5t: Optional[str] = None
    cer: Optional[str] = None
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}


class CertificatePolicyOutput(_Model):
    id: Optional[str] = None
    issuer: dict[str, Any] = {}
    keyProps: dict[str, Any] = {}
    secretProps: dict[str, Any] = {}
    x509Props: dict[str, Any] = {}
    lifetimeActions: list[Any] = []
    attributes: dict[str, Any] = {}


class VersionItem(_Model):
    id: Optional[str] = None
    attributes: dict[str, Any] = {}
    tags: dict[str, Any] = {}


class ListVersionsOutput(_Model):
    value: list[VersionItem] = []
    nextLink: Optional[str] = None


class CredentialEntry(_Model):
    key: str
    display_name: str


class CredentialsOutput(RootModel[list[CredentialEntry]]):
    """The picker list: one entry per secret name."""


class CredentialDetail(_Model):
    field_name: str
    value: str


class CredentialDetailsOutput(RootModel[list[CredentialDetail]]):
    """The picker details: the value is always masked."""


class ApiResponseOutput(RootModel[Any]):
    """Whatever the endpoint returned (JSON object or array)."""


# --- the contract ----------------------------------------------------------------------------------

OPERATION_MODELS: dict[str, tuple[type, type]] = {
    "purge_deleted_key_vault": (PurgeVaultInput, DeleteVaultOutput),
    "create_key_vault": (CreateVaultInput, VaultResource),
    "create_key": (CreateKeyInput, KeyBundle),
    "create_certificate": (CreateCertificateInput, CertificateOperation),
    "list_key_vault": (ListVaultsInput, ListVaultsOutput),
    "get_key_vault": (VaultResourceInput, VaultResource),
    "delete_key_vault": (VaultResourceInput, DeleteVaultOutput),
    "update_vault_access_policy": (UpdateAccessPolicyInput, VaultResource),
    "list_keys": (ListKeysInput, ListKeysOutput),
    "get_key": (GetKeyInput, KeyBundle),
    "delete_key": (DeleteKeyInput, DeletedObjectOutput),
    "list_secret": (ListSecretsInput, ListSecretsOutput),
    "get_secret": (GetSecretInput, SecretBundle),
    "set_secret": (SetSecretInput, SecretBundle),
    "update_secret_version": (UpdateSecretVersionInput, SecretBundle),
    "delete_secret": (DeleteSecretInput, DeletedObjectOutput),
    "list_certificate": (ListCertificatesInput, ListCertificatesOutput),
    "get_certificate": (GetCertificateInput, CertificateBundle),
    "delete_certificate": (DeleteCertificateInput, DeletedObjectOutput),
    "get_certificate_policy": (GetCertificatePolicyInput, CertificatePolicyOutput),
    "get_versions": (GetVersionsInput, ListVersionsOutput),
    "get_credentials": (NoInput, CredentialsOutput),
    "get_credentials_details": (GetCredentialsDetailsInput, CredentialDetailsOutput),
    "get_credential": (GetCredentialInput, CredentialPasswordOutput),
    "execute_api_request": (ApiRequestInput, ApiResponseOutput),
}
