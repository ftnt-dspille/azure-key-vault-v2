## 3.0.2

- New operation `purge_deleted_key_vault` (irreversible): purges a soft-deleted vault so its name is free again. The live
  test purges only the scratch vault it created and deleted in the same run.

## 3.0.1

- New operations, each for a scratch object the live test creates and deletes: `create_key_vault` (RBAC or access-policy
  vault, soft delete on), `create_key` (RSA or EC) and `create_certificate` (self-signed, waited until Key Vault reports
  it complete). Models, mocks and offline tests are added for each.
- Vaults created by the live test are soft-deleted, not purged; the name stays reserved for the retention period.
  Each run uses a new name (`soc-scratch-<hex>`), so the reserved names are lab leftovers only.

## 3.0.0

Azure Key Vault v2 (named `azure-key-vault-v2`, so it installs next to the stock connector).

- Operations: 21. The 18 stock operations keep their names; `set_secret`, `update_secret_version` and
  `execute_api_request` are new. `get_versions` takes `object_type` and `name`.
- Every operation has pydantic input and output models, a live-captured success mock, a live 401 error mock and an
  offline test. Input is validated before any call.
- Authentication: client credentials. The token cache is keyed on the client secret as well as the tenant, client
  and scope, so two configurations of the same app never share a token.
- Removed from the stock connector: the `Use As Vault` checkbox (the Vault Name is always used by the
  password-vault picker), and the `skip_token` paging input (the `nextLink` of each list is returned instead).
- Access policies: refused on RBAC vaults by Azure; the connector reports the Azure error.
- Use-case playbooks: KV Rotate Leaked Secret, KV Certificate Inventory, KV Vault Presence.
