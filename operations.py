"""Operation handlers for the Azure Key Vault v2 connector.

Every handler takes the connector configuration and the validated parameters (see typed/models.py) and returns
the Azure response as a plain structure. Vault-plane operations use the vault named in the parameters, or the
Vault Name configured on the connector.
"""

from __future__ import annotations

import time

from connectors.core.connector import ConnectorError, get_logger

from urllib.parse import quote

from .connections import (ARM_API_VERSION, KeyVaultClient, check_object_name, check_resource_group,
                          check_vault_name, check_version, json_object, json_value)

logger = get_logger('azure-key-vault-v2')

ACCESS_POLICY_KINDS = ('add', 'replace', 'remove')


def _bool(value, default=True):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('true', '1', 'yes', 'on')


def _client(config) -> KeyVaultClient:
    return KeyVaultClient(
        tenant_id=config.get('tenant_id'),
        client_id=config.get('client_id'),
        client_secret=config.get('client_secret'),
        subscription_id=config.get('subscription_id'),
        vault_name=config.get('vault_name') or None,
        verify_ssl=_bool(config.get('verify_ssl')),
        auth_base_url=config.get('auth_base_url'),
        api_base_url=config.get('api_base_url'),
        vault_base_url=config.get('vault_base_url'),
    )


def _vault(config, params) -> str:
    vault = params.get('vault_name') or config.get('vault_name')
    if not vault:
        raise ConnectorError('Vault name is required: set it on the operation or on the connector configuration')
    return check_vault_name(vault)


def _page(params) -> dict:
    size = params.get('size')
    return {'maxresults': int(size)} if size else {}


def _vault_plane(config, source, method, path, **kwargs):
    """A data-plane call on the vault named in source (or the connector default)."""
    return _client(config).request('vault', method, path, vault_name=_vault(config, source), **kwargs)


# --- Azure Resource Manager: vault resources ----------------------------------

def list_key_vault(config, params):
    client = _client(config)
    if not client.subscription_id:
        raise ConnectorError('Subscription ID is required to list key vaults')
    query = {'$top': int(params['size'])} if params.get('size') else {}
    return client.request('management', 'GET',
                          '/subscriptions/%s/providers/Microsoft.KeyVault/vaults' % client.subscription_id,
                          params=query)


def get_key_vault(config, params):
    client = _client(config)
    path = client.vault_path(params['resource_group_name'], params['vault_name'])
    return client.request('management', 'GET', path)


def delete_key_vault(config, params):
    client = _client(config)
    path = client.vault_path(params['resource_group_name'], params['vault_name'])
    status, _ = client.send('DELETE', 'management', path)
    return {'status': status, 'result': 'Successfully deleted the vault'}


def create_key_vault(config, params):
    client = _client(config)
    location = (params.get('location') or '').strip()
    if not location:
        raise ConnectorError('Location is required to create a key vault')
    sku = (params.get('sku') or 'standard').strip().lower()
    if sku not in ('standard', 'premium'):
        raise ConnectorError('SKU must be standard or premium')
    policies = json_value(params.get('access_policies'), 'Access Policies') or []
    if not isinstance(policies, list):
        raise ConnectorError('Access Policies must be a JSON array of access policy entries')
    body = {'location': location, 'properties': {
        'tenantId': client.tenant_id,
        'sku': {'family': 'A', 'name': sku},
        'enableSoftDelete': True,
        'enableRbacAuthorization': _bool(params.get('enable_rbac_authorization'), default=False),
        'accessPolicies': policies,
    }}
    path = client.vault_path(params['resource_group_name'], params['vault_name'])
    return client.request('management', 'PUT', path, body=body)


def purge_deleted_key_vault(config, params):
    """Purges a soft-deleted vault, so its name is free again. Only for a vault this connector deleted."""
    client = _client(config)
    location = (params.get('location') or '').strip()
    if not location:
        raise ConnectorError('Location is required to purge a deleted key vault')
    if not client.subscription_id:
        raise ConnectorError('Subscription ID is required to purge a deleted key vault')
    path = '/subscriptions/%s/providers/Microsoft.KeyVault/locations/%s/deletedVaults/%s/purge' % (
        client.subscription_id, quote(location, safe=''), check_vault_name(params['vault_name']))
    status, _ = client.send('POST', 'management', path)
    return {'status': status, 'result': 'Purged the deleted vault'}


def update_vault_access_policy(config, params):
    client = _client(config)
    kind = params['operation_kind'].lower()
    if kind not in ACCESS_POLICY_KINDS:
        raise ConnectorError('Operation must be one of: add, replace, remove')
    policies = json_value(params.get('access_policies'), 'Access Policies')
    if not isinstance(policies, list):
        raise ConnectorError('Access Policies must be a JSON array of access policy entries')
    path = client.vault_path(params['resource_group_name'], params['vault_name'],
                             '/accessPolicies/%s' % kind)
    return client.request('management', 'PUT', path, body={'properties': {'accessPolicies': policies}})


# --- Key Vault data plane: keys ------------------------------------------------

def list_keys(config, params):
    return _vault_plane(config, params, 'GET', '/keys', params=_page(params))


def get_key(config, params):
    client = _client(config)
    path = client.object_path('keys', params['key_name'], params.get('key_version') or '')
    return _vault_plane(config, params, 'GET', path)


def delete_key(config, params):
    client = _client(config)
    return _vault_plane(config, params, 'DELETE', client.object_path('keys', params['key_name']))


def create_key(config, params):
    client = _client(config)
    kty = (params.get('key_type') or 'RSA').strip().upper()
    if kty == 'RSA':
        size = int(params.get('key_size') or 2048)
        if size not in (2048, 3072, 4096):
            raise ConnectorError('RSA key size must be 2048, 3072 or 4096')
        body = {'kty': 'RSA', 'key_size': size}
    elif kty == 'EC':
        curve = (params.get('curve') or 'P-256').strip()
        if curve not in ('P-256', 'P-384', 'P-521'):
            raise ConnectorError('EC curve must be P-256, P-384 or P-521')
        body = {'kty': 'EC', 'crv': curve}
    else:
        raise ConnectorError('Key Type must be RSA or EC')
    path = client.object_path('keys', params['key_name'], suffix='/create')
    return _vault_plane(config, params, 'POST', path, body=body)


# --- Key Vault data plane: secrets ---------------------------------------------

def list_secret(config, params):
    return _vault_plane(config, params, 'GET', '/secrets', params=_page(params))


def get_secret(config, params):
    client = _client(config)
    path = client.object_path('secrets', params['secret_name'], params.get('secret_version') or '')
    return _vault_plane(config, params, 'GET', path)


def set_secret(config, params):
    """Stores a new version of the secret: the current version after this call."""
    client = _client(config)
    body = {'value': params['secret_value']}
    if params.get('content_type'):
        body['contentType'] = params['content_type']
    tags = json_object(params.get('tags'), 'Tags')
    if tags:
        body['tags'] = tags
    return _vault_plane(config, params, 'PUT', client.object_path('secrets', params['secret_name']), body=body)


def update_secret_version(config, params):
    client = _client(config)
    path = client.object_path('secrets', params['secret_name'], check_version(params['secret_version'],
                                                                              'Secret version'))
    body = {'attributes': {'enabled': _bool(params.get('enabled'), default=False)}}
    return _vault_plane(config, params, 'PATCH', path, body=body)


def delete_secret(config, params):
    client = _client(config)
    return _vault_plane(config, params, 'DELETE', client.object_path('secrets', params['secret_name']))


def get_credential(config, params):
    """FortiSOAR password vault: the value of one secret, returned as password."""
    client = _client(config)
    path = client.object_path('secrets', params['secret_id'])
    response = _vault_plane(config, params, 'GET', path)
    return {'password': response.get('value')}


def get_credentials(config, params=None):
    """FortiSOAR password vault picker: the secret names of the configured vault."""
    response = _vault_plane(config, {}, 'GET', '/secrets')
    entries = []
    for secret in response.get('value', []):
        name = (secret.get('id') or '').rstrip('/').split('/')[-1]
        if name:
            entries.append({'key': name, 'display_name': name})
    return entries


def get_credentials_details(config, params=None):
    return [{'field_name': 'Secret Value', 'value': '*****'}]


# --- Key Vault data plane: certificates ----------------------------------------

def list_certificate(config, params):
    query = _page(params)
    if params.get('include_pending') is not None:
        query['includePending'] = 'true' if _bool(params.get('include_pending'), default=False) else 'false'
    return _vault_plane(config, params, 'GET', '/certificates', params=query)


def get_certificate(config, params):
    client = _client(config)
    path = client.object_path('certificates', params['certificate_name'],
                              params.get('certificate_version') or '')
    return _vault_plane(config, params, 'GET', path)


def delete_certificate(config, params):
    client = _client(config)
    return _vault_plane(config, params, 'DELETE', client.object_path('certificates', params['certificate_name']))


CERTIFICATE_WAIT_SECONDS = 60  # Key Vault creates a certificate asynchronously; poll its pending operation
CERTIFICATE_POLL_SECONDS = 3


def create_certificate(config, params):
    """A self-signed certificate (issuer Self) in the vault, waited for until Key Vault reports it complete."""
    client = _client(config)
    subject = (params.get('subject') or '').strip()
    if not subject.upper().startswith('CN='):
        raise ConnectorError('Subject must start with CN=, for example CN=app.example.com')
    months = int(params.get('validity_months') or 12)
    if not 1 <= months <= 120:
        raise ConnectorError('Validity must be between 1 and 120 months')
    size = int(params.get('key_size') or 2048)
    if size not in (2048, 3072, 4096):
        raise ConnectorError('RSA key size must be 2048, 3072 or 4096')
    policy = {
        'issuer': {'name': 'Self'},
        'key_props': {'exportable': False, 'kty': 'RSA', 'key_size': size, 'reuse_key': False},
        'secret_props': {'contentType': 'application/x-pkcs12'},
        'x509_props': {'subject': subject, 'validity_months': months},
    }
    name = params['certificate_name']
    created = _vault_plane(config, params, 'POST', client.object_path('certificates', name, suffix='/create'),
                           body={'policy': policy})
    deadline = time.time() + CERTIFICATE_WAIT_SECONDS
    while isinstance(created, dict) and created.get('status') == 'inProgress' and time.time() < deadline:
        time.sleep(CERTIFICATE_POLL_SECONDS)
        created = _vault_plane(config, params, 'GET', client.object_path('certificates', name, suffix='/pending'))
    if isinstance(created, dict) and created.get('status') == 'failed':
        message = (created.get('error') or {}).get('message') or 'no message'
        raise ConnectorError('Certificate creation failed: ' + str(message)[:200])
    return created


def get_certificate_policy(config, params):
    client = _client(config)
    path = client.object_path('certificates', params['certificate_name'], suffix='/policy')
    return _vault_plane(config, params, 'GET', path)


def get_versions(config, params):
    client = _client(config)
    collection = params['object_type'].lower()
    if collection not in ('secrets', 'keys', 'certificates'):
        raise ConnectorError('Object Type must be one of: secrets, keys, certificates')
    path = client.object_path(collection, params['name'], suffix='/versions')
    return _vault_plane(config, params, 'GET', path, params=_page(params))


# --- generic --------------------------------------------------------------------

def execute_api_request(config, params):
    """Any Key Vault data-plane or Resource Manager endpoint, with the connector's own credentials."""
    client = _client(config)
    plane = (params.get('plane') or 'vault').lower()
    if plane not in ('vault', 'management'):
        raise ConnectorError('API Plane must be vault or management')
    vault = _vault(config, params) if plane == 'vault' else None
    query = json_object(params.get('query_params'), 'Query Parameters')
    status, body = client.send(
        (params.get('method') or 'GET').upper(), plane, params['endpoint'], params=query,
        body=json_value(params.get('request_body'), 'Request Body'), vault_name=vault,
        api_version=params.get('api_version') or None,
        extra_headers=json_object(params.get('extra_headers'), 'Extra Headers'))
    return body


# --- health ----------------------------------------------------------------------

def check_health(config):
    client = _client(config)
    if client.subscription_id:
        client.request('management', 'GET',
                       '/subscriptions/%s/providers/Microsoft.KeyVault/vaults' % client.subscription_id,
                       params={'$top': 1}, api_version=ARM_API_VERSION)
    if client.vault_name:
        client.request('vault', 'GET', '/secrets', params={'maxresults': 1})
    return True


operations = {
    'list_key_vault': list_key_vault,
    'get_key_vault': get_key_vault,
    'delete_key_vault': delete_key_vault,
    'create_key_vault': create_key_vault,
    'purge_deleted_key_vault': purge_deleted_key_vault,
    'create_key': create_key,
    'create_certificate': create_certificate,
    'update_vault_access_policy': update_vault_access_policy,
    'list_keys': list_keys,
    'get_key': get_key,
    'delete_key': delete_key,
    'list_secret': list_secret,
    'get_secret': get_secret,
    'set_secret': set_secret,
    'update_secret_version': update_secret_version,
    'delete_secret': delete_secret,
    'list_certificate': list_certificate,
    'get_certificate': get_certificate,
    'delete_certificate': delete_certificate,
    'get_certificate_policy': get_certificate_policy,
    'get_versions': get_versions,
    'get_credentials': get_credentials,
    'get_credentials_details': get_credentials_details,
    'get_credential': get_credential,
    'execute_api_request': execute_api_request,
}
