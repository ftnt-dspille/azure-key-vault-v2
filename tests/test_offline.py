"""Offline tests for the Azure Key Vault v2 connector: every operation through the fake Azure server.

The live captures in fixtures/live/ answer the calls, so each success payload is checked against its output
model. Error paths use the live 400, 401, 403 and 404 captures and the synthetic 429.
"""
from __future__ import annotations

import json

import pytest

from akv import connections
from akv.connector import AzureKeyVaultV2
from akv.typed import OPERATION_MODELS
from conftest import CONNECTOR_DIR, LIVE, SUBSCRIPTION, RG, VAULT, STATE

from connectors.core.connector import ConnectorError  # the stub from conftest

HEX = "0" * 31 + "1"
CONNECTOR = AzureKeyVaultV2()


def _run(config, op, params=None):
    return CONNECTOR.execute(config, op, dict(params or {}))


def _status_mock(code):
    return json.loads((LIVE / "status" / (code + ".json")).read_text())


# --- every operation: a success call answered by its capture, validated against the output model -----

SUCCESS_CASES = [
    ("list_key_vault", {"size": 5}, "management", "GET", "/subscriptions/%s/providers/Microsoft.KeyVault/vaults" % SUBSCRIPTION),
    ("get_key_vault", {"vault_name": VAULT, "resource_group_name": RG}, "management", "GET",
     "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.KeyVault/vaults/%s" % (SUBSCRIPTION, RG, VAULT)),
    ("delete_key_vault", {"vault_name": VAULT, "resource_group_name": RG}, "management", "DELETE",
     "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.KeyVault/vaults/%s" % (SUBSCRIPTION, RG, VAULT)),
    ("update_vault_access_policy", {"vault_name": VAULT, "resource_group_name": RG, "operation_kind": "add",
                                    "access_policies": [{"tenantId": "t", "objectId": "o"}]}, "management", "PUT",
     "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.KeyVault/vaults/%s/accessPolicies/add" % (SUBSCRIPTION, RG, VAULT)),
    ("list_keys", {}, "vault", "GET", "/keys"),
    ("get_key", {"key_name": "example-rsa-key"}, "vault", "GET", "/keys/example-rsa-key"),
    ("delete_key", {"key_name": "example-temp-key"}, "vault", "DELETE", "/keys/example-temp-key"),
    ("list_secret", {}, "vault", "GET", "/secrets"),
    ("get_secret", {"secret_name": "example-db-password"}, "vault", "GET", "/secrets/example-db-password"),
    ("set_secret", {"secret_name": "example-rotate-target", "secret_value": "REPLACE-ME", "content_type": "text/plain",
                    "tags": {"purpose": "test"}}, "vault", "PUT", "/secrets/example-rotate-target"),
    ("update_secret_version", {"secret_name": "example-temp-secret", "secret_version": HEX, "enabled": False},
     "vault", "PATCH", "/secrets/example-temp-secret/" + HEX),
    ("delete_secret", {"secret_name": "example-temp-secret"}, "vault", "DELETE", "/secrets/example-temp-secret"),
    ("list_certificate", {"include_pending": False, "size": 5}, "vault", "GET", "/certificates"),
    ("get_certificate", {"certificate_name": "example-tls-cert"}, "vault", "GET", "/certificates/example-tls-cert"),
    ("delete_certificate", {"certificate_name": "example-temp-cert"}, "vault", "DELETE", "/certificates/example-temp-cert"),
    ("get_certificate_policy", {"certificate_name": "example-tls-cert"}, "vault", "GET", "/certificates/example-tls-cert/policy"),
    ("get_versions", {"object_type": "secrets", "name": "example-db-password", "size": 3}, "vault", "GET",
     "/secrets/example-db-password/versions"),
    ("get_credentials", {}, "vault", "GET", "/secrets"),
    ("get_credentials_details", {"secret_id": "example-db-password"}, None, None, None),
    ("get_credential", {"secret_id": "example-db-password"}, "vault", "GET", "/secrets/example-db-password"),
    ("execute_api_request", {"plane": "vault", "endpoint": "/secrets", "method": "GET",
                             "query_params": {"maxresults": "1"}}, "vault", "GET", "/secrets"),
    ("create_key_vault", {"vault_name": "soc-scratch-0000aaaa", "resource_group_name": RG, "location": "eastus",
                          "enable_rbac_authorization": True}, "management", "PUT",
     "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.KeyVault/vaults/soc-scratch-0000aaaa" % (SUBSCRIPTION, RG)),
    ("create_key", {"vault_name": VAULT, "key_name": "example-scratch-key"}, "vault", "POST",
     "/keys/example-scratch-key/create"),
    ("create_certificate", {"vault_name": VAULT, "certificate_name": "example-scratch-cert",
                            "subject": "CN=app.example.com"}, "vault", "POST",
     "/certificates/example-scratch-cert/create"),
    ("purge_deleted_key_vault", {"vault_name": "soc-scratch-0000aaaa", "location": "eastus"}, "management", "POST",
     "/subscriptions/%s/providers/Microsoft.KeyVault/locations/eastus/deletedVaults/soc-scratch-0000aaaa/purge"
     % SUBSCRIPTION),
]


@pytest.mark.parametrize("op,params,plane,method,path", SUCCESS_CASES, ids=[c[0] for c in SUCCESS_CASES])
def test_operation_returns_a_payload_that_validates(azure, config, op, params, plane, method, path):
    result = _run(config, op, params)
    _, output_model = OPERATION_MODELS[op]
    output_model.model_validate(result)
    if plane is None:  # the picker details never call the vault
        assert not azure.requests
        return
    request = azure.requests[-1]
    assert request["method"] == method
    assert request["path"] == path
    assert request["plane"] == plane
    assert request["headers"]["authorization"].startswith("Bearer fake-token-")


def test_get_credential_returns_the_password_field(azure, config):
    assert _run(config, "get_credential", {"secret_id": "example-db-password"}) == {"password": "REPLACE-ME-placeholder"}


def test_get_credentials_lists_secret_names(azure, config):
    names = [entry["key"] for entry in _run(config, "get_credentials", {})]
    assert "example-db-password" in names


def test_get_credentials_details_masks_the_value(config):
    assert _run(config, "get_credentials_details", {}) == [{"field_name": "Secret Value", "value": "*****"}]


def test_delete_key_vault_reports_the_status(azure, config):
    assert _run(config, "delete_key_vault", {"vault_name": VAULT, "resource_group_name": RG}) == {
        "status": 200, "result": "Successfully deleted the vault"}


def test_update_secret_version_sends_the_enabled_flag(azure, config):
    _run(config, "update_secret_version", {"secret_name": "example-temp-secret", "secret_version": HEX, "enabled": False})
    assert azure.requests[-1]["body"] == {"attributes": {"enabled": False}}


def test_set_secret_sends_value_content_type_and_tags(azure, config):
    _run(config, "set_secret", {"secret_name": "example-rotate-target", "secret_value": "v2", "content_type": "text/plain",
                                "tags": '{"purpose": "rotation"}'})
    assert azure.requests[-1]["body"] == {"value": "v2", "contentType": "text/plain", "tags": {"purpose": "rotation"}}


def test_list_certificate_passes_pending_and_page_size(azure, config):
    _run(config, "list_certificate", {"include_pending": True, "size": 7})
    assert azure.requests[-1]["query"]["includePending"] == "true"
    assert azure.requests[-1]["query"]["maxresults"] == "7"


def test_access_policy_refuses_a_non_list_payload(azure, config):
    with pytest.raises(ConnectorError, match="JSON array"):
        _run(config, "update_vault_access_policy", {"vault_name": VAULT, "resource_group_name": RG,
                                                    "operation_kind": "add", "access_policies": {"a": 1}})


# --- error paths: live captures and the synthetic 429 -----------------------------------------------------

def test_401_wrong_client_secret_is_reported_from_entra_id(azure, config):
    azure.token_status = 401
    with pytest.raises(ConnectorError, match="HTTP 401"):
        _run(config, "list_secret", {})


def test_403_disabled_secret_version(azure, config):
    azure.overrides["get_secret"] = (403, {"error": {"code": "Forbidden", "message": "Operation get is not allowed on a disabled secret."}})
    with pytest.raises(ConnectorError, match="403 Forbidden: Operation get is not allowed"):
        _run(config, "get_secret", {"secret_name": "example-temp-secret", "secret_version": HEX})


def test_404_secret_not_found(azure, config):
    azure.overrides["get_secret"] = (404, {"error": {"code": "SecretNotFound", "message": "not found"}})
    with pytest.raises(ConnectorError, match="404 SecretNotFound"):
        _run(config, "get_secret", {"secret_name": "example-no-such-secret"})


def test_400_access_policy_refused_on_rbac_vault(azure, config):
    azure.overrides["update_vault_access_policy"] = (400, {"error": {"code": "BadRequest", "message": "rbac"}})
    with pytest.raises(ConnectorError, match="HTTP 400 BadRequest"):
        _run(config, "update_vault_access_policy", {"vault_name": VAULT, "resource_group_name": RG,
                                                    "operation_kind": "add", "access_policies": []})
    assert _status_mock("400")["status"] == "400"


def test_429_throttling_is_reported_with_the_code(azure, config):
    azure.overrides["list_secret"] = (429, {"error": {"code": "TooManyRequests", "message": "Request was throttled"}})
    with pytest.raises(ConnectorError, match="429 TooManyRequests"):
        _run(config, "list_secret", {})


def test_status_mocks_are_live_except_429():
    for code in ("400", "401", "403", "404"):
        assert json.loads((LIVE / "status" / (code + ".json")).read_text())["source"] == "live"


# --- token handling ---------------------------------------------------------------------------------------------

def test_one_token_serves_several_operations(azure, config):
    _run(config, "list_secret", {})
    _run(config, "get_key", {"key_name": "example-rsa-key"})
    assert azure.token_hits == 1


def test_token_is_not_shared_between_client_secrets(azure, config):
    _run(config, "list_secret", {})
    other = dict(config, client_secret="a-different-secret")
    azure.token_status = 401  # the fake refuses any secret it has not been asked to accept
    with pytest.raises(ConnectorError, match="HTTP 401"):
        _run(other, "list_secret", {})


def test_health_check_reads_the_resources_and_the_default_vault(azure, config):
    assert CONNECTOR.check_health(config) is True
    assert azure.requests[-2]["path"] == "/subscriptions/%s/providers/Microsoft.KeyVault/vaults" % SUBSCRIPTION
    assert azure.requests[-1]["path"] == "/secrets"


# --- the generic operation and its guards --------------------------------------------------------------------

def test_api_request_reaches_an_endpoint_without_a_dedicated_operation(azure, config):
    azure.generic_body = {"accepted": True}
    result = _run(config, "execute_api_request", {"plane": "vault", "endpoint": "/keys/x/rotate", "method": "POST",
                                                  "request_body": {"kty": "RSA"}})
    assert result == {"accepted": True}
    assert azure.requests[-1]["body"] == {"kty": "RSA"}


@pytest.mark.parametrize("endpoint", ["https://evil.example.com/secrets", "//evil.example.com/x",
                                      "/secrets/../keys", "/secrets/%2e%2e/keys"])
def test_api_request_refuses_urls_and_parent_segments(config, endpoint):
    with pytest.raises(ConnectorError):
        _run(config, "execute_api_request", {"plane": "vault", "endpoint": endpoint})


def test_api_request_refuses_overriding_the_authorization_header(azure, config):
    with pytest.raises(ConnectorError, match="cannot be overridden"):
        _run(config, "execute_api_request", {"plane": "vault", "endpoint": "/secrets",
                                             "extra_headers": {"Authorization": "Bearer x"}})


def test_management_plane_needs_a_subscription(config):
    no_subscription = dict(config, subscription_id="")
    with pytest.raises(ConnectorError, match="Subscription ID"):
        _run(no_subscription, "list_key_vault", {})


# --- input validation at the connector boundary ------------------------------------------------------------

@pytest.mark.parametrize("op,params", [
    ("get_secret", {"secret_name": "bad name!"}),
    ("get_secret", {"secret_name": "example-db-password", "secret_version": "not-hex"}),
    ("list_keys", {"vault_name": "x", "size": 3}),
    ("update_secret_version", {"secret_name": "example-temp-secret", "secret_version": HEX, "enabled": "maybe"}),
    ("get_versions", {"object_type": "passwords", "name": "example-db-password"}),
    ("update_vault_access_policy", {"vault_name": VAULT, "resource_group_name": RG, "operation_kind": "grant",
                                    "access_policies": []}),
])
def test_invalid_input_is_refused_before_any_call(azure, config, op, params):
    with pytest.raises(ConnectorError, match="Invalid input"):
        _run(config, op, params)
    assert not azure.requests


def test_empty_optional_fields_mean_not_set(azure, config):
    _run(config, "list_secret", {"size": "", "vault_name": ""})
    assert azure.requests[-1]["query"] == {"api-version": connections.VAULT_API_VERSION}


def test_unknown_operation_is_refused(config):
    with pytest.raises(ConnectorError, match="Unsupported operation"):
        _run(config, "no_such_operation", {})


def test_every_mock_file_exists_for_its_op():
    for op, _ in OPERATION_MODELS.items():
        assert (LIVE / "errors" / (op + ".json")).exists(), op


def test_create_key_vault_needs_a_location(azure, config):
    with pytest.raises(ConnectorError, match="Invalid input for create_key_vault"):
        _run(config, "create_key_vault", {"vault_name": "soc-scratch-0000aaaa", "resource_group_name": RG})


def test_create_key_vault_refuses_an_unknown_sku(azure, config):
    with pytest.raises(ConnectorError, match="Invalid input for create_key_vault"):
        _run(config, "create_key_vault", {"vault_name": "soc-scratch-0000aaaa", "resource_group_name": RG,
                                          "location": "eastus", "sku": "gold"})


def test_create_key_refuses_an_unknown_rsa_size_and_key_type(azure, config):
    with pytest.raises(ConnectorError, match="RSA key size"):
        _run(config, "create_key", {"vault_name": VAULT, "key_name": "example-scratch-key", "key_size": 1024})
    with pytest.raises(ConnectorError, match="Invalid input for create_key"):
        _run(config, "create_key", {"vault_name": VAULT, "key_name": "example-scratch-key", "key_type": "DSA"})


def test_create_certificate_needs_a_cn_subject(azure, config):
    with pytest.raises(ConnectorError, match="Invalid input for create_certificate"):
        _run(config, "create_certificate", {"vault_name": VAULT, "certificate_name": "example-scratch-cert",
                                            "subject": "app.example.com"})


def test_purge_needs_a_location(azure, config):
    with pytest.raises(ConnectorError, match="Invalid input for purge_deleted_key_vault"):
        _run(config, "purge_deleted_key_vault", {"vault_name": "soc-scratch-0000aaaa"})
