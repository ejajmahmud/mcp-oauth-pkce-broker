"""CLI entrypoint for mcp-oauth-pkce-broker."""
import argparse
import json
import sys
from typing import List, Optional

from .core import (
    AuthError,
    DcrClientMetadata,
    McpOAuthPkceBroker,
    generate_pkce_pair,
)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-oauth-pkce-broker",
        description="Simulate OAuth 2.1 + PKCE S256 + RFC 8707 + DCR for remote MCP servers.",
    )
    parser.add_argument("--resource", default="https://mcp.example.com/v1", help="Target MCP resource URI")
    parser.add_argument("--exchange-resource", default=None, help="Override resource URI during exchange")
    parser.add_argument("--redirect-uri", default="http://127.0.0.1:4321/callback", help="Client redirect URI")
    parser.add_argument("--client-name", default="mcp-cli-client", help="DCR client name")
    parser.add_argument("--demo", action="store_true", help="Run full DCR + PKCE + RFC 8707 flow (default)")
    args = parser.parse_args(argv)

    exchange_resource = args.exchange_resource or args.resource
    try:
        broker = McpOAuthPkceBroker(allowed_resources=(args.resource,))
        client = broker.register_client(
            DcrClientMetadata(
                client_name=args.client_name,
                redirect_uris=(args.redirect_uri,),
            )
        )
        verifier, challenge = generate_pkce_pair()
        auth = broker.create_authorization_request(
            client_id=client.client_id or "",
            redirect_uri=args.redirect_uri,
            resource=args.resource,
            code_challenge=challenge,
            scope="mcp:tools:read",
            state="cli_state_1",
            now=100.0,
        )
        token = broker.exchange_code(
            code=auth.code,
            client_id=client.client_id or "",
            redirect_uri=args.redirect_uri,
            resource=exchange_resource,
            code_verifier=verifier,
            now=102.0,
        )
        print(
            json.dumps(
                {
                    "status": "ok",
                    "client_id": client.client_id,
                    "audience": token.audience,
                    "scope": token.scope,
                    "token_type": token.token_type,
                },
                indent=2,
            )
        )
        return 0
    except AuthError as exc:
        print(
            json.dumps(
                {"status": "error", "error_code": exc.error_code, "description": exc.description},
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
