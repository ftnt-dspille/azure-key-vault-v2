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
