"""The base-URL override fields: empty keeps the real Azure hosts, a URL sends every call to a stub server."""

import importlib.util
import json
import logging
import re
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

PACKAGE_DIR = Path(__file__).resolve().parent.parent
ALIAS = 'connector_under_test'


def _install_sdk_stub():
    if 'connectors.core.connector' in sys.modules:
        return

    class ConnectorError(Exception):
        pass

    class Connector:
        def __init__(self, *args, **kwargs):
            pass

    module = types.ModuleType('connectors.core.connector')
    module.Connector = Connector
    module.ConnectorError = ConnectorError
    module.get_logger = logging.getLogger
    for name in ('connectors', 'connectors.core'):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules['connectors.core.connector'] = module



@pytest.fixture(scope='session')
def package():
    """The connector package imported under a fixed name (its folder name has dashes)."""
    _install_sdk_stub()  # here, not at import: the other test modules install their own stand-in first
    spec = importlib.util.spec_from_file_location(
        ALIAS, PACKAGE_DIR / '__init__.py' if (PACKAGE_DIR / '__init__.py').exists() else PACKAGE_DIR / 'connector.py',
        submodule_search_locations=[str(PACKAGE_DIR)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[ALIAS] = module
    spec.loader.exec_module(module)
    return module


class StubServer:
    """Records every request; routes are (method, path regex) -> (status, json body)."""

    def __init__(self):
        self.requests = []
        self.routes = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length).decode() if length else ''
                outer.requests.append({'method': self.command, 'path': self.path.split('?')[0], 'query': self.path,
                                       'headers': dict(self.headers), 'body': body})
                for method, pattern, status, payload in outer.routes:
                    if method == self.command and re.fullmatch(pattern, self.path.split('?')[0]):
                        data = json.dumps(payload).encode()
                        self.send_response(status)
                        self.send_header('Content-Type', 'application/json')
                        self.send_header('Content-Length', str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = 'http://127.0.0.1:%d' % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def route(self, method, pattern, payload, status=200):
        self.routes.append((method, pattern, status, payload))

    def paths(self):
        return [(r['method'], r['path']) for r in self.requests]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def stub():
    server = StubServer()
    server.route('POST', r'.*/oauth2/v2\.0/token', {'access_token': 'stub-token', 'expires_in': 3600, 'token_type': 'Bearer'})
    yield server
    server.close()


DEFAULT_CONFIG = {'tenant_id': 'tenant-1', 'client_id': 'app', 'client_secret': 'secret-1',
                  'subscription_id': '11111111-2222-3333-4444-555555555555', 'vault_name': 'kv-example'}


@pytest.fixture
def conn(package):
    import importlib
    return importlib.import_module(package.__name__ + '.connections')


def _client(conn, **config):
    return conn.KeyVaultClient(**{**{k: DEFAULT_CONFIG[k] for k in ('tenant_id', 'client_id', 'client_secret')}, **config})


def test_defaults_unchanged_without_override_fields(conn):
    client = _client(conn, vault_name='kv-example')
    assert client.authority == 'https://login.microsoftonline.com'
    assert client._base('management') == ('https://management.azure.com', conn.ARM_SCOPE, conn.ARM_API_VERSION)
    assert client._base('vault')[0] == 'https://kv-example.vault.azure.net'
    # empty strings (a saved configuration with the new fields blank) behave the same
    blank = _client(conn, vault_name='kv-example', auth_base_url='', api_base_url='  ', vault_base_url=None)
    assert blank.authority == client.authority and blank._base('management') == client._base('management')
    assert blank._base('vault') == client._base('vault')


def test_operation_reaches_stub_server(package, stub):
    import importlib
    ops = importlib.import_module(package.__name__ + '.operations')
    stub.route('GET', r'/arm/subscriptions/[^/]+/providers/Microsoft\.KeyVault/vaults', {'value': [{'name': 'kv-example'}]})
    stub.route('GET', r'/vault/secrets/db-password', {'value': 's3cret', 'id': 'https://stub/secrets/db-password/1'})
    config = {**DEFAULT_CONFIG, 'verify_ssl': True, 'auth_base_url': stub.url + '/login', 'api_base_url': stub.url + '/arm/',
              'vault_base_url': stub.url + '/vault'}
    result = ops.operations['list_key_vault'](config, {})
    assert 'kv-example' in str(result)
    ops.operations['get_secret'](config, {'secret_name': 'db-password'})
    paths = stub.paths()
    assert ('POST', '/login/tenant-1/oauth2/v2.0/token') in paths
    assert any(p.startswith('/arm/subscriptions/') for _, p in paths)
    assert ('GET', '/vault/secrets/db-password') in paths
    # the bearer token the stub issued is what the API calls carry
    assert all(r['headers'].get('Authorization') == 'Bearer stub-token' for r in stub.requests if r['method'] == 'GET')


def test_error_from_stub_surfaces(package, stub):
    import importlib
    ops = importlib.import_module(package.__name__ + '.operations')
    stub.route('GET', r'/vault/secrets/missing', {'error': {'code': 'SecretNotFound', 'message': 'nope'}}, status=404)
    config = {**DEFAULT_CONFIG, 'auth_base_url': stub.url + '/login', 'vault_base_url': stub.url + '/vault'}
    with pytest.raises(Exception, match='SecretNotFound'):
        ops.operations['get_secret'](config, {'secret_name': 'missing'})


@pytest.mark.parametrize('bad', ['ftp://host', 'http://user' + ':pw@host', 'http://host/?a=b', 'not a url', 'http://host/#x'])
def test_malformed_override_rejected(conn, package, bad):
    from connectors.core.connector import ConnectorError
    with pytest.raises(ConnectorError):
        _client(conn, api_base_url=bad)
