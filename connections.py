"""Azure Key Vault and Azure Resource Manager client used by the connector operations.

Two planes, two token scopes:

- vault: the Key Vault data plane, https://<vault>.vault.azure.net, scope https://vault.azure.net/.default,
  api-version 7.4 (secrets, keys, certificates).
- management: Azure Resource Manager, https://management.azure.com, scope https://management.azure.com/.default,
  api-version 2023-07-01 (vault resources and access policies).

Auth: OAuth2 client credentials against Microsoft Entra ID, one token per (tenant, client, scope), cached in
process until shortly before expiry. The token is only ever sent to the plane's own host: the endpoint is
validated as a path, and the host is built from the vault name or the fixed Resource Manager host.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from urllib.parse import quote, urlsplit

import requests

from connectors.core.connector import ConnectorError, get_logger

logger = get_logger('azure-key-vault-v2')

AUTHORITY_HOST = 'https://login.microsoftonline.com'
ARM_BASE = 'https://management.azure.com'
VAULT_DOMAIN = 'vault.azure.net'
ARM_SCOPE = 'https://management.azure.com/.default'
VAULT_SCOPE = 'https://vault.azure.net/.default'
ARM_API_VERSION = '2023-07-01'
VAULT_API_VERSION = '7.4'
DEFAULT_TIMEOUT = 30
_TOKEN_REFRESH_MARGIN = 60

_VAULT_NAME = re.compile(r'^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$')
_OBJECT_NAME = re.compile(r'^[0-9A-Za-z-]{1,127}$')
_VERSION = re.compile(r'^[0-9a-f]{32}$')
_RESOURCE_GROUP = re.compile(r'^[-\w._()]{1,90}$')
_SUBSCRIPTION = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

_token_cache: dict = {}
_token_lock = threading.Lock()


def override_base(value, default: str, label: str) -> str:
    """The base URL of an optional override field. Empty means the real service (``default``); anything else
    must be an http(s) URL with no credentials, query or fragment, so a mock server or proxy can stand in."""
    value = str(value or '').strip()
    if not value:
        return default
    try:
        parts = urlsplit(value)
        valid = (parts.scheme in ('http', 'https') and bool(parts.hostname) and not parts.username
                 and not parts.password and not parts.query and not parts.fragment)
    except ValueError:
        valid = False
    if not valid:
        raise ConnectorError('%s must be an http or https URL without credentials, query or fragment: %r'
                             % (label, value))
    return value.rstrip('/')


def check_vault_name(name: str) -> str:
    if not name or not _VAULT_NAME.match(name):
        raise ConnectorError('Vault name must be 3 to 24 letters, digits or dashes, starting with a letter: %r' % name)
    return name


def check_object_name(name: str, label: str) -> str:
    if not name or not _OBJECT_NAME.match(name):
        raise ConnectorError('%s must be 1 to 127 letters, digits or dashes: %r' % (label, name))
    return name


def check_version(version: str, label: str) -> str:
    if version and not _VERSION.match(version):
        raise ConnectorError('%s must be 32 lowercase hexadecimal characters: %r' % (label, version))
    return version or ''


def check_resource_group(name: str) -> str:
    if not name or not _RESOURCE_GROUP.match(name):
        raise ConnectorError('Resource group name is not valid: %r' % name)
    return name


def check_subscription(subscription_id: str) -> str:
    if not subscription_id or not _SUBSCRIPTION.match(subscription_id):
        raise ConnectorError('Subscription ID must be a GUID')
    return subscription_id


def safe_endpoint(endpoint: str) -> str:
    """A path (never a URL) with no parent segments and no backslashes, so the token stays on its host."""
    endpoint = str(endpoint or '').strip()
    if not endpoint:
        raise ConnectorError('Endpoint is required')
    if '://' in endpoint or endpoint.startswith('//'):
        raise ConnectorError('Endpoint must be a path, for example /secrets, not a full URL')
    path = endpoint.split('?')[0]
    if '..' in path.split('/') or '\\' in path or '%2e' in path.lower() or '%2f' in path.lower():
        raise ConnectorError('Endpoint must be a plain path without parent segments or encoded separators')
    return endpoint if endpoint.startswith('/') else '/' + endpoint


def json_value(value, name: str):
    """A JSON object or array: passed through when already decoded, parsed when it arrives as text."""
    if value is None or value == '':
        return None
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            raise ConnectorError('%s must be valid JSON' % name)
    raise ConnectorError('%s must be a JSON object or array' % name)


def json_object(value, name: str) -> dict:
    parsed = json_value(value, name)
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ConnectorError('%s must be a JSON object' % name)
    return parsed


def _error_text(method: str, path: str, response) -> str:
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and isinstance(body.get('error'), dict):
        code = body['error'].get('code') or 'Error'
        message = body['error'].get('message') or ''
        text = '%s %s returned HTTP %s %s: %s' % (method, path, response.status_code, code, message)
    else:
        text = '%s %s returned HTTP %s: %s' % (method, path, response.status_code, (response.text or '')[:300])
    if response.status_code == 429 and response.headers.get('Retry-After'):
        text += ' (retry after %s seconds)' % response.headers.get('Retry-After')
    return text


class KeyVaultClient:
    def __init__(self, tenant_id, client_id, client_secret, subscription_id=None, vault_name=None,
                 verify_ssl=True, timeout=DEFAULT_TIMEOUT, auth_base_url=None, api_base_url=None,
                 vault_base_url=None):
        if not tenant_id:
            raise ConnectorError('Tenant ID is required')
        if not client_id:
            raise ConnectorError('Client ID is required')
        if not client_secret:
            raise ConnectorError('Client Secret is required')
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.subscription_id = check_subscription(subscription_id) if subscription_id else None
        self.vault_name = check_vault_name(vault_name) if vault_name else None
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        # Optional overrides (empty = the real Azure hosts) so a mock server can stand in for demos and tests.
        self.authority = override_base(auth_base_url, AUTHORITY_HOST, 'Authority base URL (override)')
        self.arm_base = override_base(api_base_url, ARM_BASE, 'API base URL (override)')
        self.vault_base = override_base(vault_base_url, '', 'Vault base URL (override)')

    # --- auth ----------------------------------------------------------------
    def token(self, scope: str) -> str:
        # The secret is part of the key: two configurations of the same app must not share a token, and the
        # cache never holds the secret itself, only its digest.
        secret_digest = hashlib.sha256(self.client_secret.encode('utf-8')).hexdigest()
        key = (self.authority, self.tenant_id, self.client_id, secret_digest, scope)
        now = time.time()
        with _token_lock:
            cached = _token_cache.get(key)
            if cached and cached['expires_at'] - _TOKEN_REFRESH_MARGIN > now:
                return cached['access_token']
        url = '%s/%s/oauth2/v2.0/token' % (self.authority, self.tenant_id)
        data = {'grant_type': 'client_credentials', 'client_id': self.client_id,
                'client_secret': self.client_secret, 'scope': scope}
        try:
            response = requests.post(url, data=data, timeout=self.timeout, verify=self.verify_ssl)
        except requests.exceptions.SSLError:
            raise ConnectorError('An SSL error occurred while requesting an access token')
        except requests.exceptions.RequestException as error:
            raise ConnectorError('Could not reach the Microsoft Entra ID token endpoint: %s' % error)
        if response.status_code != 200:
            try:
                body = response.json()
                detail = (body.get('error_description') or body.get('error') or '').splitlines()[0]
            except (ValueError, AttributeError, IndexError):
                detail = (response.text or '')[:300]
            raise ConnectorError('Could not get an access token for Key Vault: HTTP %s: %s'
                                 % (response.status_code, detail))
        payload = response.json()
        access_token = payload.get('access_token')
        if not access_token:
            raise ConnectorError('Token response carried no access_token')
        with _token_lock:
            _token_cache[key] = {'access_token': access_token,
                                 'expires_at': now + int(payload.get('expires_in') or 3600)}
        return access_token

    # --- transport -----------------------------------------------------------
    def _base(self, plane: str, vault_name: str = None) -> tuple:
        if plane == 'management':
            return self.arm_base, ARM_SCOPE, ARM_API_VERSION
        vault = check_vault_name(vault_name or self.vault_name or '')
        # A vault override replaces the per-vault host; the vault name is still validated above.
        return self.vault_base or 'https://%s.%s' % (vault, VAULT_DOMAIN), VAULT_SCOPE, VAULT_API_VERSION

    def send(self, method: str, plane: str, endpoint: str, params: dict = None, body=None,
             vault_name: str = None, api_version: str = None, extra_headers: dict = None) -> tuple:
        """One HTTP call. Returns (status_code, parsed_body)."""
        path = safe_endpoint(endpoint)
        base, scope, default_version = self._base(plane, vault_name)
        query = dict(params or {})
        query['api-version'] = api_version or default_version
        headers = {'Authorization': 'Bearer ' + self.token(scope), 'Content-Type': 'application/json'}
        for key, value in (extra_headers or {}).items():
            if str(key).lower() in ('authorization', 'host'):
                raise ConnectorError('Header %r cannot be overridden' % key)
            headers[str(key)] = str(value)
        url = base + path
        try:
            response = requests.request(method, url, params=query, headers=headers,
                                        data=json.dumps(body) if body is not None else None,
                                        timeout=self.timeout, verify=self.verify_ssl)
        except requests.exceptions.SSLError:
            raise ConnectorError('An SSL error occurred')
        except requests.exceptions.Timeout:
            raise ConnectorError('The request timed out')
        except requests.exceptions.RequestException as error:
            raise ConnectorError('There was an error while handling the request: %s' % error)
        if not 200 <= response.status_code < 300:
            raise ConnectorError(_error_text(method, path, response))
        if not response.content:
            return response.status_code, {}
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, {'text': response.text}

    def request(self, plane: str, method: str, endpoint: str, **kwargs):
        return self.send(method, plane, endpoint, **kwargs)[1]

    # --- resource helpers ----------------------------------------------------
    def vault_path(self, resource_group: str, vault_name: str, suffix: str = '') -> str:
        subscription = self.subscription_id or ''
        if not subscription:
            raise ConnectorError('Subscription ID is required for Azure Resource Manager operations')
        return '/subscriptions/%s/resourceGroups/%s/providers/Microsoft.KeyVault/vaults/%s%s' % (
            subscription, check_resource_group(resource_group), check_vault_name(vault_name), suffix)

    def object_path(self, collection: str, name: str, version: str = '', suffix: str = '') -> str:
        path = '/%s/%s' % (collection, quote(check_object_name(name, collection[:-1].title() + ' name'), safe=''))
        if version:
            path += '/' + check_version(version, 'Version')
        return path + suffix
