"""Unit tests for mcp_oauth_pkce_broker."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from mcp_oauth_pkce_broker import (
    AuthError,
    DcrClientMetadata,
    McpOAuthPkceBroker,
    generate_pkce_pair,
    normalize_resource_uri,
    validate_dcr_metadata,
    verify_pkce_s256,
)
from mcp_oauth_pkce_broker.cli import main


class TestMcpOAuthPkceBroker(unittest.TestCase):
    def setUp(self) -> None:
        self.broker = McpOAuthPkceBroker(
            allowed_resources=("https://MCP.Example.com/v1/", "https://tools.example.com"),
            code_ttl_seconds=60.0,
        )
        self.client = self.broker.register_client(
            DcrClientMetadata(
                client_name="agent-host",
                redirect_uris=("http://127.0.0.1:9000/cb", "https://app.example.com/cb"),
                scope="mcp:tools:read mcp:prompts:read",
            )
        )

    def test_pkce_s256_roundtrip_and_mismatch(self) -> None:
        verifier, challenge = generate_pkce_pair()
        self.assertTrue(verify_pkce_s256(verifier, challenge))
        other_verifier, _ = generate_pkce_pair()
        self.assertFalse(verify_pkce_s256(other_verifier, challenge))

    def test_dcr_rejects_implicit_wildcard_and_non_loopback_http(self) -> None:
        with self.assertRaises(AuthError) as ctx1:
            validate_dcr_metadata(
                DcrClientMetadata(
                    client_name="bad",
                    redirect_uris=("https://app.example.com/*",),
                )
            )
        self.assertEqual(ctx1.exception.error_code, "invalid_client_metadata")

        with self.assertRaises(AuthError):
            validate_dcr_metadata(
                DcrClientMetadata(
                    client_name="bad-http",
                    redirect_uris=("http://remote.example.com/cb",),
                )
            )

        with self.assertRaises(AuthError):
            validate_dcr_metadata(
                DcrClientMetadata(
                    client_name="implicit-client",
                    redirect_uris=("https://app.example.com/cb",),
                    grant_types=("implicit",),
                )
            )

    def test_rfc8707_canonicalization_and_fragment_rejection(self) -> None:
        self.assertEqual(
            normalize_resource_uri("HTTPS://MCP.Example.com:443/v1"),
            "https://mcp.example.com:443/v1",
        )
        with self.assertRaises(AuthError) as ctx:
            normalize_resource_uri("https://mcp.example.com/v1#frag")
        self.assertEqual(ctx.exception.error_code, "invalid_target")

    def test_end_to_end_code_exchange_and_replay_protection(self) -> None:
        verifier, challenge = generate_pkce_pair()
        session = self.broker.create_authorization_request(
            client_id=self.client.client_id,
            redirect_uri="http://127.0.0.1:9000/cb",
            resource="https://mcp.example.com/v1",
            code_challenge=challenge,
            scope="mcp:tools:read",
            state="xyz",
            now=10.0,
        )
        tok = self.broker.exchange_code(
            code=session.code,
            client_id=self.client.client_id,
            redirect_uri="http://127.0.0.1:9000/cb",
            resource="https://mcp.example.com/v1",
            code_verifier=verifier,
            now=20.0,
        )
        self.assertEqual(tok.audience, "https://mcp.example.com/v1")
        self.assertEqual(tok.token_type, "Bearer")

        with self.assertRaises(AuthError) as replay_ctx:
            self.broker.exchange_code(
                code=session.code,
                client_id=self.client.client_id,
                redirect_uri="http://127.0.0.1:9000/cb",
                resource="https://mcp.example.com/v1",
                code_verifier=verifier,
                now=21.0,
            )
        self.assertEqual(replay_ctx.exception.error_code, "invalid_grant")

    def test_resource_mismatch_on_exchange_fails(self) -> None:
        verifier, challenge = generate_pkce_pair()
        session = self.broker.create_authorization_request(
            client_id=self.client.client_id,
            redirect_uri="https://app.example.com/cb",
            resource="https://mcp.example.com/v1",
            code_challenge=challenge,
            scope="mcp:tools:read",
            state="s1",
            now=10.0,
        )
        with self.assertRaises(AuthError) as ctx:
            self.broker.exchange_code(
                code=session.code,
                client_id=self.client.client_id,
                redirect_uri="https://app.example.com/cb",
                resource="https://tools.example.com",
                code_verifier=verifier,
                now=15.0,
            )
        self.assertEqual(ctx.exception.error_code, "invalid_target")

    def test_plain_pkce_and_expired_code_rejected(self) -> None:
        verifier, challenge = generate_pkce_pair()
        with self.assertRaises(AuthError):
            self.broker.create_authorization_request(
                client_id=self.client.client_id,
                redirect_uri="https://app.example.com/cb",
                resource="https://mcp.example.com/v1",
                code_challenge=challenge,
                scope="mcp:tools:read",
                state="s2",
                code_challenge_method="plain",
            )
        session = self.broker.create_authorization_request(
            client_id=self.client.client_id,
            redirect_uri="https://app.example.com/cb",
            resource="https://mcp.example.com/v1",
            code_challenge=challenge,
            scope="mcp:tools:read",
            state="s3",
            now=10.0,
        )
        with self.assertRaises(AuthError):
            self.broker.exchange_code(
                code=session.code,
                client_id=self.client.client_id,
                redirect_uri="https://app.example.com/cb",
                resource="https://mcp.example.com/v1",
                code_verifier=verifier,
                now=100.0,
            )

    def test_cli_demo_and_mismatch_exit_code(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["status"], "ok")

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_err = main(["--exchange-resource", "https://evil.example.com"])
        self.assertEqual(rc_err, 1)
