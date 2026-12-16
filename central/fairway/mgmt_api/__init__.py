"""Authenticated REST Management API (/api/v1/*) modular package."""

from .auth import (
    ALL_API_SCOPES,
    EDITABLE_SETTINGS_ALLOWLIST,
    RANGE_SECONDS,
    SECRET_SETTING_KEYS,
    TOKEN_PREFIX,
    VALID_API_SCOPES,
    create_api_token,
    hash_api_token,
    mgmt_api_bp,
    normalize_api_scopes,
    require_api_token,
    serialize_api_token,
    token_has_scope,
)

# Register all route modules onto mgmt_api_bp
from . import activity, blocklists, config, decisions, detectors, engines, pow, status  # noqa: E402, F401

__all__ = [
    "ALL_API_SCOPES",
    "EDITABLE_SETTINGS_ALLOWLIST",
    "RANGE_SECONDS",
    "SECRET_SETTING_KEYS",
    "TOKEN_PREFIX",
    "VALID_API_SCOPES",
    "create_api_token",
    "hash_api_token",
    "mgmt_api_bp",
    "normalize_api_scopes",
    "require_api_token",
    "serialize_api_token",
    "token_has_scope",
]
