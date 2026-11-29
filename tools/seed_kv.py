#!/usr/bin/env python3
"""Seed a key vault with placeholder secrets, a key and a certificate for the live tests.

Placeholder data only: example.com names and REPLACE-ME values. Needs the az CLI signed in as a principal with
Key Vault Administrator (or Secrets, Crypto and Certificates Officer) on the vault. Re-running is safe: each
set creates a new version.

Usage: python tools/seed_kv.py <vault-name>
"""
import subprocess
import sys

SECRETS = {
    "example-db-password": "REPLACE-ME-placeholder",
    "example-api-token": "REPLACE-ME-placeholder-token",
    "example-service-client-secret": "REPLACE-ME-placeholder-client-secret",
}
KEY = "example-rsa-key"
CERTIFICATE = "example-tls-cert"
CERT_POLICY = ('{"issuerParameters":{"name":"Self"},"x509CertificateProperties":{"subject":"CN=app.example.com",'
               '"validityInMonths":12,"subjectAlternativeNames":{"dnsNames":["app.example.com"]}},'
               '"keyProperties":{"exportable":true,"keyType":"RSA","keySize":2048,"reuseKey":false}}')


def az(*args):
    return subprocess.run(["az", *args, "-o", "none"], check=True)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    vault = sys.argv[1]
    for name, value in SECRETS.items():
        az("keyvault", "secret", "set", "--vault-name", vault, "--name", name, "--value", value)
    az("keyvault", "key", "create", "--vault-name", vault, "--name", KEY, "--kty", "RSA", "--size", "2048")
    az("keyvault", "certificate", "create", "--vault-name", vault, "--name", CERTIFICATE, "-p", CERT_POLICY)
    print("seeded %d secrets, 1 key, 1 certificate" % len(SECRETS))


if __name__ == "__main__":
    main()
