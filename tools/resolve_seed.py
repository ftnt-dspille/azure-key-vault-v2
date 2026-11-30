#!/usr/bin/env python3
"""Resolve the lab vault name and resource group for the live harness into scratch/seed.json.

Reads the vault list through the box's own configuration (so no subscription or vault name is typed by hand),
keeps the single vault the configuration can see, and writes its name and resource group to the gitignored
scratch/seed.json. Re-running rewrites the same values. Nothing is created in Azure.

Usage (make seed passes the alias):
    python3 tools/resolve_seed.py --instance <pyfsr-alias> [--vault <name>]

Pass --vault when the configuration sees more than one vault. The output holds lab names: never copy it into a
tracked file.
"""
from __future__ import annotations

import argparse
import json
import uuid
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "scratch" / "seed.json"
CONNECTOR = "azure-key-vault-v2"
CONFIG = "Azure Key Vault v2 Lab"
RG_PATTERN = re.compile(r"/resourceGroups/([^/]+)/", re.IGNORECASE)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--instance", required=True)
    ap.add_argument("--vault", default="")
    args = ap.parse_args(argv)

    from pyfsr.instances import InstanceRegistry

    client = InstanceRegistry.load().client(args.instance)
    client.timeout = 120
    version = client.connectors.resolve_version(CONNECTOR)
    out = client.connectors.execute(CONNECTOR, "list_key_vault", version=version, config=CONFIG, params={"size": 25})
    if str(getattr(out, "status", None) or "Success").lower() != "success":
        print("resolve_seed: list_key_vault failed on the box", file=sys.stderr)
        return 1
    vaults = [v for v in (out.data or {}).get("value", []) if isinstance(v, dict)]
    if args.vault:
        vaults = [v for v in vaults if v.get("name") == args.vault]
    if len(vaults) != 1:
        print("resolve_seed: %d vaults visible; pass --vault <name> to pick one" % len(vaults), file=sys.stderr)
        return 1
    vault = vaults[0]
    match = RG_PATTERN.search(vault.get("id") or "")
    if not match:
        print("resolve_seed: the vault record carries no resource group", file=sys.stderr)
        return 1
    seed = json.loads(SEED.read_text()) if SEED.is_file() else {}
    # A fresh scratch secret name per run: a deleted secret keeps its name in the soft-deleted state.
    seed.update({"akv_vault": vault["name"], "akv_resource_group": match.group(1),
                 "akv_scratch_secret": "soc-scratch-" + uuid.uuid4().hex[:12],
                 "akv_scratch_vault": "soc-scratch-" + uuid.uuid4().hex[:8],
                 "akv_scratch_key": "soc-scratch-key-" + uuid.uuid4().hex[:8],
                 "akv_scratch_cert": "soc-scratch-cert-" + uuid.uuid4().hex[:8]})
    SEED.parent.mkdir(parents=True, exist_ok=True)
    SEED.write_text(json.dumps(seed, indent=2) + "\n", encoding="utf-8")
    print("resolved the lab vault and its resource group into %s" % SEED)
    return 0


if __name__ == "__main__":
    sys.exit(main())
