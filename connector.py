"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""

from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import check_health as _check_health, operations
from .typed import OPERATION_MODELS

logger = get_logger('azure-key-vault-v2')


def _clean(params: dict) -> dict:
    """Empty form fields are absent fields: a playbook that passes '' for an optional value means 'not set'."""
    return {key: value for key, value in (params or {}).items() if value not in ('', None)}


class AzureKeyVaultV2(Connector):
    def execute(self, config, operation, params, **kwargs):
        handler = operations.get(operation)
        if handler is None:
            raise ConnectorError('Unsupported operation: %s' % operation)
        cleaned = _clean(params)
        model_in, _ = OPERATION_MODELS[operation]
        try:
            model_in.model_validate(cleaned)
        except Exception as error:
            first = str(error).splitlines()
            raise ConnectorError('Invalid input for %s: %s' % (operation, first[-1] if first else error))
        try:
            return handler(config, cleaned)
        except ConnectorError:
            raise
        except Exception as error:
            logger.error(str(error))
            raise ConnectorError(str(error))

    def check_health(self, config):
        try:
            return _check_health(config)
        except ConnectorError:
            raise
        except Exception as error:
            logger.error(str(error))
            raise ConnectorError(str(error))
