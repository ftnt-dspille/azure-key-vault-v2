# Test, seed and live targets for azure-key-vault-v2.
#   make test                                  offline pytest with a coverage gate (no Azure call)
#   make seed INSTANCE=<alias>                 resolves the lab vault and resource group into scratch/seed.json
#   make live INSTANCE=<alias>                 live run on one box (instance is required)
# The app credentials live in the box's configuration, so the live run needs no Azure secret in the shell.
# Setup: see README "Setting up a test environment".
#   PYFSR="-e /path/to/pyfsr" points the venv at a local pyfsr build that has the live harness.

VENV ?= .venv
PY ?= python3
PYTHON := $(VENV)/bin/python
PYFSR ?= pyfsr
COV_MIN ?= 80
INSTANCE ?=
LIVE_ENV ?=

ENVRUN := $(if $(LIVE_ENV),envrun $(LIVE_ENV) --,)

.PHONY: setup test seed live

setup: $(VENV)/.installed

$(VENV)/.installed: requirements.txt
	$(PY) -m venv $(VENV)
	$(VENV)/bin/pip install -q -r requirements.txt pytest pytest-cov $(PYFSR)
	@touch $@

test: setup
	$(PYTHON) -m pytest -q tests --cov=. --cov-config=.coveragerc --cov-report=term --cov-fail-under=$(COV_MIN)

seed: setup
	@test -n "$(INSTANCE)" || { echo "usage: make seed INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) tools/resolve_seed.py --instance $(INSTANCE) $(if $(VAULT),--vault $(VAULT),)

live: setup
	@test -n "$(INSTANCE)" || { echo "usage: make live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(MAKE) --no-print-directory seed INSTANCE=$(INSTANCE) $(if $(VAULT),VAULT=$(VAULT),) LIVE_ENV=$(LIVE_ENV)
	@test -n "$(INSTANCE)" || { echo "usage: make live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) -m pyfsr.connector_live --instance $(INSTANCE)
