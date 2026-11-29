# Azure Key Vault v2 (FortiSOAR connector)

Azure Key Vault connector for FortiSOAR, version 3.0.0. It reads, writes, rotates and deletes secrets, keys and
certificates through the Key Vault data plane, manages vault resources and access policies through Azure Resource
Manager, serves as the FortiSOAR password vault, and offers a generic `execute_api_request` operation that calls
any Key Vault or Resource Manager endpoint with the connector's own credentials.

Authentication is an Entra ID app registration with the client credentials flow. Tokens are cached per
(tenant, client, client secret digest, scope) in process, so two configurations of the same app never share one.

## Operations

| Operation | Plane | Live-tested on 8.0.1 |
|---|---|---|
| List Key Vaults | management | yes |
| Get Key Vault | management | yes |
| Delete Key Vault | management | yes (scratch vault only) |
| Update Vault Access Policies | management | error path only (RBAC vault, HTTP 400); success path synthetic, see below |
| Get All Keys / Get Key Details / Delete Key | vault | yes |
| Get All Secrets / Get Secret Details | vault | yes (403 and 404 paths too) |
| Set Secret (New Version) | vault | yes |
| Enable or Disable Secret Version | vault | yes |
| Delete Secret | vault | yes |
| Get All Certificates / Get Certificate Details / Delete Certificate | vault | yes |
| Get Certificate Policy | vault | yes |
| Get Versions | vault | yes |
| Get Credentials / Get Credentials Details / Get Credential | vault | yes |
| Execute API Request | either | yes |

Every operation has pydantic input and output models (`typed/models.py`), a live-captured success mock, a live
401 error mock, and an offline test. Input parameters are validated before any call.

## Setting up a test environment

Placeholders in angle brackets. Do not commit real IDs, names or secrets. The commands use the az CLI.

```bash
az login
az account set --subscription <subscription-id>

# Resource group and provider registration (once per subscription)
az group create -n <resource-group> -l eastus
az provider register -n Microsoft.KeyVault

# Key vault in RBAC mode (access policies are not used)
az keyvault create -g <resource-group> -n <vault-name> -l eastus --enable-rbac-authorization true

# The signed-in user seeds the vault and needs Key Vault Administrator on it
ME=$(az ad signed-in-user show --query id -o tsv)
az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
  --role "Key Vault Administrator" --scope "$(az keyvault show -n <vault-name> -g <resource-group> --query id -o tsv)"

# Seed placeholder secrets, a key and a certificate
python tools/seed_kv.py <vault-name>
```

**App registration.** Register an app in Entra ID (single tenant), add a client secret, and note the
application (client) ID, the tenant ID and the secret value. Grant the app the roles it needs:

```bash
VAULT_ID=$(az keyvault show -n <vault-name> -g <resource-group> --query id -o tsv)
RG_ID=$(az group show -n <resource-group> --query id -o tsv)
SP=$(az ad sp show --id <client-id> --query id -o tsv)

# Data plane: secrets, keys and certificates
for ROLE in "Key Vault Secrets Officer" "Key Vault Crypto Officer" "Key Vault Certificates Officer"; do
  az role assignment create --assignee-object-id "$SP" --assignee-principal-type ServicePrincipal \
    --role "$ROLE" --scope "$VAULT_ID"
done

# Management plane: vault resources and access policies (delete needs Key Vault Contributor)
az role assignment create --assignee-object-id "$SP" --assignee-principal-type ServicePrincipal \
  --role "Key Vault Contributor" --scope "$RG_ID"
```

Role assignments can take a minute or two to apply after creation.

**Scratch vault (optional, for the 403 path and Delete Key Vault).** Create a second vault in the same resource
group and do not grant the app any data-plane role on it. A read there returns HTTP 403. Delete Key Vault is
exercised against this vault only:

```bash
az keyvault create -g <resource-group> -n <scratch-vault-name> -l eastus --enable-rbac-authorization true
```

**Connector configuration** (FortiSOAR > Connectors > Azure Key Vault v2):

| Field | Value |
|---|---|
| Directory (tenant) ID | `<tenant-id>` |
| Subscription ID | `<subscription-id>` |
| Application (client) ID | `<client-id>` |
| Application (client) Secret | the app's secret value |
| Vault Name | `<vault-name>` (default vault for operations without one) |
| Verify SSL | on |

**Cost.** Key vaults and the RBAC roles cost next to nothing. Soft-deleted vaults and secrets stay recoverable for
the retention period (7 days on the test vaults).

### Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No Azure call.
- `make seed INSTANCE=<alias>`: reads the one lab vault and its resource group through the box's configuration
  and writes them to `scratch/seed.json` (gitignored). `tools/seed_kv.py` still seeds placeholder objects, with `az`.
- `make live INSTANCE=<alias>`: runs every operation in `live.yaml` on the box and writes `docs/live-record.json`.
  Mutations and the wrong-secret 401 run through `tools/capture_kv.py`; `live.yaml` lists them under not live-testable.

## Capturing fixtures

`tools/capture_kv.py` runs the success sweep, the lifecycle of temporary objects, and every operation under a
configuration with a wrong client secret, then writes sanitized fixtures. It needs two configurations on the
FortiSOAR box: the lab configuration and a copy with a wrong secret, named as the tool expects. Raw captures go to
`AKV_CAPTURES` (gitignored).

```bash
export AKV_TENANT_ID=<tenant-id> AKV_CLIENT_ID=<client-id> AKV_CLIENT_SECRET=<secret>
export AKV_VAULT=<vault-name> AKV_RESOURCE_GROUP=<resource-group> AKV_SCRATCH_VAULT=<scratch-vault-name>
python tools/capture_kv.py capture --suffix <unique-run-suffix> --delete-scratch-vault
python tools/capture_kv.py write-fixtures
python tools/capture_kv.py sanitize-check
```

Use a new `--suffix` for every run: a deleted secret, key or certificate keeps its name for the retention period.

## Tests

```bash
pip install -r requirements.txt pytest
pytest                      # offline: loopback fake of the token endpoint, Resource Manager and the vault
```

`tests/test_operation_coverage.py` fails if an operation lacks a model, a mock, an error mock or an offline test,
if a mock does not validate against its output model, or if a mock carries a real tenant, vault or e-mail value.

## Playbooks

`playbooks/playbooks.yaml` holds three use-case playbooks, each run live on the test box in every branch it can
reach:

| Playbook | Branches run live |
|---|---|
| KV Rotate Leaked Secret | secret exists, rotated (new version stored, read back, previous version disabled); secret absent, created |
| KV Certificate Inventory | certificate present; certificate absent |
| KV Vault Presence | vault present; vault absent |

Not live-tested: the Verify Failed branch of KV Rotate Leaked Secret. Key Vault returns the value it stored, so the
read-back cannot differ from the new value on a healthy vault, and the branch cannot be produced on demand.

Rotation reads the current version with `get_secret` under `ignore_errors`. A secret that does not exist therefore
shows as "finished with error" on that one step while the playbook completes through the created branch.

## Not live-tested, with reasons

- **Update Vault Access Policies, success path.** The test vault uses Azure RBAC for data access, and Azure refuses
  access-policy writes on RBAC vaults (HTTP 400, captured live). The success mock is synthetic
  (`fixtures/synthetic/`), built from the live vault record.
- **Get Credentials Details, error path.** The operation returns a fixed masked value without a remote call, so no
  failure can be produced. Its error mock is synthetic.
- **HTTP 429.** Key Vault throttling cannot be provoked on demand on a test vault. The 429 mock is synthetic.
- **Rotate Leaked Secret, Verify Failed branch.** See above.

## Layout

| Path | Contents |
|---|---|
| `connector.py` | Entry point: validates input against the models, dispatches to the operation |
| `operations.py` | The operation handlers |
| `connections.py` | Token acquisition and cache, the HTTP client, name and path validation |
| `typed/models.py` | Input and output models for every operation |
| `fixtures/live/` | Sanitized live captures (success, `errors/`, `status/`) |
| `fixtures/synthetic/` | The mocks that cannot be captured, with reasons in `fixtures/registry.py` |
| `tools/` | `capture_kv.py` (captures, fixtures, sanitize-check) and `seed_kv.py` |
| `tests/` | Offline tests and the coverage gate |
| `playbooks/` | Use-case playbooks (YAML is the source, JSON is build output) |
