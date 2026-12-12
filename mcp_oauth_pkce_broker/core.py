"""Core OAuth 2.1, PKCE S256, RFC 8707 resource binding, and DCR validation logic."""
import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterable, Optional, Set, Tuple
from urllib.parse import urlparse, urlunparse


ALLOWED_AUTH_METHODS: Tuple[str, ...] = (
    "none",
    "client_secret_post",
    "client_secret_basic",
    "private_key_jwt",
)
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


class PkceChallengeMethod(str, Enum):
    """Supported PKCE challenge methods under OAuth 2.1."""

    S256 = "S256"


class AuthError(ValueError):
    """OAuth 2.1 validation or authorization failure with standard error code."""

    def __init__(self, error_code: str, description: str) -> None:
        super().__init__(f"{error_code}: {description}")
        self.error_code = error_code
        self.description = description


@dataclass(frozen=True)
class DcrClientMetadata:
    """RFC 7591 Dynamic Client Registration metadata for an MCP OAuth client."""

    client_name: str
    redirect_uris: Tuple[str, ...]
    grant_types: Tuple[str, ...] = ("authorization_code", "refresh_token")
    response_types: Tuple[str, ...] = ("code",)
    token_endpoint_auth_method: str = "none"
    scope: str = "mcp:tools:read"
    client_id: Optional[str] = None
    contacts: Tuple[str, ...] = ()


@dataclass
class AuthorizationSession:
    """Short-lived authorization code record bound to PKCE and RFC 8707 resource."""

    code: str
    client_id: str
    redirect_uri: str
    resource: str
    code_challenge: str
    scope: str
    state: str
    expires_at: float
    consumed: bool = False


@dataclass(frozen=True)
class IssuedToken:
    """Audience-restricted OAuth 2.1 access token issued for an MCP server."""

    access_token: str
    token_type: str
    audience: str
    scope: str
    client_id: str
    expires_at: float


def _is_loopback_host(hostname: Optional[str]) -> bool:
    if not hostname:
        return False
    lowered = hostname.lower()
    if lowered == "localhost":
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def normalize_resource_uri(uri: str) -> str:
    """Canonicalize and validate an RFC 8707 resource indicator URI."""
    if not isinstance(uri, str) or not uri.strip():
        raise AuthError("invalid_target", "Resource indicator URI must be non-empty.")
    parsed = urlparse(uri.strip())
    if parsed.fragment:
        raise AuthError("invalid_target", "RFC 8707 resource URI must not include a fragment.")
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise AuthError("invalid_target", f"Unsupported resource URI scheme '{parsed.scheme}'.")
    if scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise AuthError("invalid_target", "Non-loopback resource URIs must use https.")
    if not parsed.netloc:
        raise AuthError("invalid_target", "Resource URI must contain a host.")
    netloc = parsed.netloc.lower()
    path = (parsed.path or "").rstrip("/")
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


def validate_redirect_uri(uri: str) -> str:
    """Validate an OAuth 2.1 redirect URI (exact HTTPS or loopback HTTP, no fragments/wildcards)."""
    if not isinstance(uri, str) or not uri.strip():
        raise AuthError("invalid_client_metadata", "Redirect URI must be non-empty.")
    if "*" in uri:
        raise AuthError("invalid_client_metadata", "Wildcard redirect URIs are forbidden.")
    parsed = urlparse(uri.strip())
    if parsed.fragment:
        raise AuthError("invalid_client_metadata", "Redirect URI must not contain a fragment.")
    scheme = parsed.scheme.lower()
    if scheme == "https":
        if not parsed.netloc:
            raise AuthError("invalid_client_metadata", "HTTPS redirect URI requires a host.")
        return uri.strip()
    if scheme == "http":
        if not _is_loopback_host(parsed.hostname):
            raise AuthError(
                "invalid_client_metadata",
                "HTTP redirect URIs are restricted to loopback addresses (127.0.0.1/::1/localhost).",
            )
        return uri.strip()
    raise AuthError("invalid_client_metadata", f"Unsupported redirect scheme '{parsed.scheme}'.")


def validate_dcr_metadata(metadata: DcrClientMetadata) -> DcrClientMetadata:
    """Validate RFC 7591 Dynamic Client Registration metadata against OAuth 2.1 rules."""
    if not metadata.client_name.strip():
        raise AuthError("invalid_client_metadata", "client_name must not be empty.")
    if not metadata.redirect_uris:
        raise AuthError("invalid_client_metadata", "At least one redirect_uri is required.")
    validated_redirects = tuple(validate_redirect_uri(u) for u in metadata.redirect_uris)

    disallowed_grants = {"implicit", "password", "client_credentials"}
    for grant in metadata.grant_types:
        if grant in disallowed_grants:
            raise AuthError("invalid_client_metadata", f"Disallowed OAuth 2.1 grant_type '{grant}'.")
    if "authorization_code" not in metadata.grant_types:
        raise AuthError("invalid_client_metadata", "grant_types must include 'authorization_code'.")
    if "code" not in metadata.response_types or "token" in metadata.response_types:
        raise AuthError(
            "invalid_client_metadata",
            "response_types must include 'code' and must not include implicit 'token'.",
        )
    if metadata.token_endpoint_auth_method not in ALLOWED_AUTH_METHODS:
        raise AuthError(
            "invalid_client_metadata",
            f"Unsupported token_endpoint_auth_method '{metadata.token_endpoint_auth_method}'.",
        )
    return DcrClientMetadata(
        client_name=metadata.client_name.strip(),
        redirect_uris=validated_redirects,
        grant_types=tuple(metadata.grant_types),
        response_types=tuple(metadata.response_types),
        token_endpoint_auth_method=metadata.token_endpoint_auth_method,
        scope=metadata.scope.strip(),
        client_id=metadata.client_id,
        contacts=tuple(metadata.contacts),
    )


def generate_pkce_pair(entropy_bytes: int = 32) -> Tuple[str, str]:
    """Generate a compliant RFC 7636 PKCE (code_verifier, S256 code_challenge) tuple."""
    if entropy_bytes < 32 or entropy_bytes > 96:
        raise ValueError("entropy_bytes must be between 32 and 96 to yield 43-128 char verifiers.")
    verifier = _b64url_encode(secrets.token_bytes(entropy_bytes))
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = _b64url_encode(digest)
    return verifier, challenge


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> bool:
    """Verify a PKCE S256 code_verifier against an expected challenge in constant time."""
    if not isinstance(code_verifier, str) or not PKCE_VERIFIER_RE.match(code_verifier):
        raise AuthError(
            "invalid_grant",
            "code_verifier must be 43-128 characters from [A-Za-z0-9-._~].",
        )
    if not expected_challenge:
        raise AuthError("invalid_request", "Missing expected code_challenge.")
    computed = _b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
    return hmac.compare_digest(computed, expected_challenge)


class McpOAuthPkceBroker:
    """Stateful broker managing DCR clients, PKCE S256 sessions, and RFC 8707 token binding."""

    def __init__(
        self,
        allowed_resources: Iterable[str],
        code_ttl_seconds: float = 120.0,
        token_ttl_seconds: float = 3600.0,
    ) -> None:
        self.allowed_resources: Set[str] = {normalize_resource_uri(r) for r in allowed_resources}
        if not self.allowed_resources:
            raise ValueError("At least one allowed MCP resource URI must be configured.")
        self.code_ttl_seconds = float(code_ttl_seconds)
        self.token_ttl_seconds = float(token_ttl_seconds)
        self._clients: Dict[str, DcrClientMetadata] = {}
        self._sessions: Dict[str, AuthorizationSession] = {}

    def register_client(self, metadata: DcrClientMetadata) -> DcrClientMetadata:
        """Validate and register an MCP OAuth client via Dynamic Client Registration."""
        cleaned = validate_dcr_metadata(metadata)
        client_id = cleaned.client_id or f"mcp_cli_{secrets.token_hex(8)}"
        if client_id in self._clients:
            raise AuthError("invalid_client_metadata", f"Client '{client_id}' is already registered.")
        registered = DcrClientMetadata(
            client_name=cleaned.client_name,
            redirect_uris=cleaned.redirect_uris,
            grant_types=cleaned.grant_types,
            response_types=cleaned.response_types,
            token_endpoint_auth_method=cleaned.token_endpoint_auth_method,
            scope=cleaned.scope,
            client_id=client_id,
            contacts=cleaned.contacts,
        )
        self._clients[client_id] = registered
        return registered

    def create_authorization_request(
        self,
        client_id: str,
        redirect_uri: str,
        resource: str,
        code_challenge: str,
        scope: str,
        state: str,
        code_challenge_method: str = "S256",
        now: float = 0.0,
    ) -> AuthorizationSession:
        """Validate an OAuth 2.1 authorization request and mint a single-use auth code."""
        client = self._clients.get(client_id)
        if client is None:
            raise AuthError("invalid_client", f"Unknown client_id '{client_id}'.")
        if redirect_uri not in client.redirect_uris:
            raise AuthError("invalid_request", "redirect_uri does not match registered client URIs.")
        if code_challenge_method != PkceChallengeMethod.S256.value:
            raise AuthError("invalid_request", "OAuth 2.1 requires code_challenge_method='S256'.")
        if not PKCE_VERIFIER_RE.match(code_challenge):
            raise AuthError("invalid_request", "Malformed S256 code_challenge.")
        if not state:
            raise AuthError("invalid_request", "state parameter is required for CSRF protection.")

        canonical_resource = normalize_resource_uri(resource)
        if canonical_resource not in self.allowed_resources:
            raise AuthError(
                "invalid_target",
                f"Resource '{canonical_resource}' is not in broker allowlist.",
            )

        requested_scopes = set(scope.split())
        allowed_scopes = set(client.scope.split())
        if not requested_scopes or not requested_scopes.issubset(allowed_scopes):
            raise AuthError("invalid_scope", "Requested scope exceeds registered client scope.")

        code = f"ac_{secrets.token_urlsafe(24)}"
        session = AuthorizationSession(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            resource=canonical_resource,
            code_challenge=code_challenge,
            scope=" ".join(sorted(requested_scopes)),
            state=state,
            expires_at=now + self.code_ttl_seconds,
        )
        self._sessions[code] = session
        return session

    def exchange_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        resource: str,
        code_verifier: str,
        now: float = 0.0,
    ) -> IssuedToken:
        """Exchange an authorization code with PKCE verifier and RFC 8707 resource verification."""
        session = self._sessions.get(code)
        if session is None:
            raise AuthError("invalid_grant", "Unknown authorization code.")
        if session.consumed:
            raise AuthError("invalid_grant", "Authorization code has already been consumed.")
        if now > session.expires_at:
            session.consumed = True
            raise AuthError("invalid_grant", "Authorization code has expired.")
        if session.client_id != client_id:
            raise AuthError("invalid_grant", "client_id mismatch on code exchange.")
        if session.redirect_uri != redirect_uri:
            raise AuthError("invalid_grant", "redirect_uri mismatch on code exchange.")

        canonical_resource = normalize_resource_uri(resource)
        if canonical_resource != session.resource:
            raise AuthError(
                "invalid_target",
                "RFC 8707 resource indicator does not match authorization request.",
            )

        if not verify_pkce_s256(code_verifier, session.code_challenge):
            raise AuthError("invalid_grant", "PKCE S256 verification failed.")

        session.consumed = True
        return IssuedToken(
            access_token=f"mcp_tok_{secrets.token_urlsafe(24)}",
            token_type="Bearer",
            audience=session.resource,
            scope=session.scope,
            client_id=session.client_id,
            expires_at=now + self.token_ttl_seconds,
        )
