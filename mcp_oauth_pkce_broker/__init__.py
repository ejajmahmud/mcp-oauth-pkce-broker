"""MCP OAuth PKCE Broker: OAuth 2.1 + S256 PKCE + RFC 8707 + DCR validator."""
from .core import (
    ALLOWED_AUTH_METHODS,
    AuthError,
    AuthorizationSession,
    DcrClientMetadata,
    IssuedToken,
    McpOAuthPkceBroker,
    PkceChallengeMethod,
    generate_pkce_pair,
    normalize_resource_uri,
    validate_dcr_metadata,
    verify_pkce_s256,
)

__version__ = "0.1.0"
__all__ = [
    "ALLOWED_AUTH_METHODS",
    "AuthError",
    "AuthorizationSession",
    "DcrClientMetadata",
    "IssuedToken",
    "McpOAuthPkceBroker",
    "PkceChallengeMethod",
    "generate_pkce_pair",
    "normalize_resource_uri",
    "validate_dcr_metadata",
    "verify_pkce_s256",
]
