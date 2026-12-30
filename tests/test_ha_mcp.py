"""Unit and live local HTTPS/mTLS integration tests for ha_mcp.py."""

from __future__ import annotations

import base64
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = REPO_ROOT / "skills" / "home-assistant" / "scripts"
sys.path.insert(0, str(CLI_DIR))

import ha_mcp  # noqa: E402


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


@pytest.fixture(scope="module")
def tls_bundle(tmp_path_factory):
    """Generate an ephemeral CA, server cert (SAN=127.0.0.1,localhost), and client cert."""
    if not shutil.which("openssl"):
        pytest.skip("openssl binary not available on PATH")
    d = tmp_path_factory.mktemp("tls")
    ca_key, ca_crt = d / "ca.key", d / "ca.crt"
    srv_key, srv_csr, srv_crt, srv_ext = d / "server.key", d / "server.csr", d / "server.crt", d / "server.ext"
    cli_key, cli_csr, cli_crt, cli_ext = d / "client.key", d / "client.csr", d / "client.crt", d / "client.ext"

    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1", "-subj", "/CN=Test Root CA")

    srv_ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost")
    _openssl("x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(srv_ext))

    cli_ext.write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=test-client")
    _openssl("x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_crt), "-days", "1", "-extfile", str(cli_ext))

    return {
        "dir": d,
        "ca_crt": ca_crt,
        "srv_key": srv_key,
        "srv_crt": srv_crt,
        "cli_key": cli_key,
        "cli_crt": cli_crt,
        "ca_pem": ca_crt.read_text(encoding="utf-8"),
        "cli_key_pem": cli_key.read_text(encoding="utf-8"),
        "cli_crt_pem": cli_crt.read_text(encoding="utf-8"),
    }


def _start_mock_ha(tls_bundle, require_mtls: bool = False, expected_token: str = "test-bearer-token"):
    state = {"deleted_sessions": [], "requests": [], "session_id": "sess-1"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _auth_ok(self) -> bool:
            return self.headers.get("Authorization") == f"Bearer {expected_token}"

        def _send_json(self, code: int, payload: dict | list, headers: dict[str, str] | None = None):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            state["requests"].append(("GET", self.path, self.headers.get("Authorization")))
            if not self._auth_ok():
                return self._send_json(401, {"message": "Unauthorized"})
            if self.path == "/api/":
                return self._send_json(200, {"message": "API running."})
            if self.path == "/api/states/sun.sun":
                return self._send_json(200, {"entity_id": "sun.sun", "state": "above_horizon"})
            if self.path == "/api/states/sensor.missing":
                return self._send_json(404, {"message": "Entity not found."})
            if self.path == "/api/empty":
                self.send_response(204)
                self.end_headers()
                return
            if self.path == "/api/redirect":
                self.send_response(302)
                self.send_header("Location", "https://attacker.example.com/steal")
                self.end_headers()
                return
            if self.path == "/api/echo-boundary-token":
                # Token straddles char index 400 to verify redact-before-slice.
                pad = "a" * 390
                return self._send_json(500, {"error": f"{pad}{expected_token} trailing"})
            return self._send_json(404, {"message": "Not Found"})

        def do_DELETE(self):
            if self.path == "/api/mcp":
                state["deleted_sessions"].append(self.headers.get("Mcp-Session-Id"))
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(404, {"message": "Not Found"})

        def do_POST(self):
            state["requests"].append(("POST", self.path, self.headers.get("Authorization")))
            if not self._auth_ok():
                return self._send_json(401, {"message": "Unauthorized"})
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length else "{}"
            if self.path == "/api/template":
                obj = json.loads(raw_body)
                return self._send_json(200, {"rendered": obj.get("template", "")})

            payload = json.loads(raw_body)
            method = payload.get("method")
            req_id = payload.get("id")

            if self.path != "/api/mcp":
                return self._send_json(404, {"message": "Not Found"})

            if method == "initialize":
                return self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "serverInfo": {"name": "mock-ha", "version": "2025.2.0"},
                        },
                    },
                    headers={"Mcp-Session-Id": state["session_id"]},
                )
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "tools/list":
                cursor = (payload.get("params") or {}).get("cursor")
                if not cursor:
                    return self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "homeassistant__GetLiveContext",
                                        "description": "Get live device context",
                                        "annotations": {"readOnlyHint": True},
                                        "inputSchema": {"type": "object", "properties": {}},
                                    }
                                ],
                                "nextCursor": "page2",
                            },
                        },
                    )
                ev = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {
                                "name": "light__HassLightSet",
                                "description": "Set light brightness",
                                "annotations": {"destructiveHint": True, "idempotentHint": True},
                                "inputSchema": {"type": "object", "properties": {}},
                            }
                        ]
                    },
                }
                body = f"event: message\ndata: {json.dumps(ev)}\n\n".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if method == "tools/call":
                params = payload.get("params") or {}
                if params.get("name") == "test__error_structured":
                    return self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "isError": True,
                                "structuredContent": {"detail": f"bad {expected_token}"},
                            },
                        },
                    )
                return self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [
                                {"type": "text", "text": json.dumps({"tool": params.get("name"), "args": params.get("arguments")})}
                            ]
                        },
                    },
                )
            if method == "resources/list":
                return self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"resources": [{"uri": "homeassistant://assist/context-snapshot", "name": "Context"}]},
                    },
                )
            if method == "resources/read":
                return self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"contents": [{"uri": payload["params"]["uri"], "text": "sun: above_horizon"}]},
                    },
                )
            if method == "prompts/list":
                return self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"prompts": [{"name": "Merged LLM API", "description": "Overview"}]},
                    },
                )
            if method == "prompts/get":
                return self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"messages": [{"role": "user", "content": {"type": "text", "text": "Overview text"}}]},
                    },
                )
            return self._send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(tls_bundle["srv_crt"]), keyfile=str(tls_bundle["srv_key"]))
        if require_mtls:
            ctx.load_verify_locations(cafile=str(tls_bundle["ca_crt"]))
            ctx.verify_mode = ssl.CERT_REQUIRED
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    except Exception:
        server.server_close()
        raise
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"https://127.0.0.1:{port}", state


def _run_cli(args: list[str], env: dict[str, str], input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HA_")}
    clean_env.update(env)
    return subprocess.run(
        [sys.executable, str(CLI_DIR / "ha_mcp.py"), *args],
        env=clean_env,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )


def test_normalize_pem_variants_and_safety(tls_bundle):
    raw = tls_bundle["cli_crt_pem"]
    expected = ha_mcp.normalize_pem(raw, "TEST_CERT")

    b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    assert ha_mcp.normalize_pem(b64, "TEST_CERT") == expected
    assert ha_mcp.normalize_pem("\ufeff" + b64, "TEST_CERT") == expected
    assert ha_mcp.normalize_pem(raw.replace("\n", "\\n"), "TEST_CERT") == expected
    assert ha_mcp.normalize_pem(" ".join(raw.splitlines()), "TEST_CERT") == expected

    # Mixed real + escaped newlines in chained certs
    chained_mixed = raw.replace("\n", "\\n") + "\n" + tls_bundle["ca_pem"].replace("\n", "\\n")
    normalized_chain = ha_mcp.normalize_pem(chained_mixed, "TEST_CHAIN")
    assert normalized_chain.decode("utf-8").count("-----BEGIN CERTIFICATE-----") == 2

    # Truncated trailing block must raise (not be silently dropped)
    with pytest.raises(ValueError, match="Truncated or mismatched"):
        ha_mcp.normalize_pem(raw + "\n-----BEGIN CERTIFICATE-----\nAAAA", "TRUNCATED")

    # Encrypted private key must be rejected immediately (never hang on stdin prompt)
    enc_hdr = "-----BEGIN ENCRYPTED" + " PRIVATE KEY-----"
    enc_ftr = "-----END ENCRYPTED" + " PRIVATE KEY-----"
    with pytest.raises(ValueError, match="passphrase-encrypted"):
        ha_mcp.normalize_pem(f"{enc_hdr}\nAAAA\n{enc_ftr}", "HA_MTLS_KEY")

    for bad in ("", "not-a-cert-or-base64!!!", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----"):
        with pytest.raises(ValueError):
            ha_mcp.normalize_pem(bad, "BAD")


def test_validate_timeout_and_session_id(monkeypatch):
    assert ha_mcp.validate_timeout(5) == 5.0
    assert ha_mcp.validate_timeout(0.5) == 0.5
    for bad in (True, False, 0, -1, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            ha_mcp.validate_timeout(bad)

    monkeypatch.setenv("HA_TIMEOUT", "not-a-number")
    with pytest.raises(ValueError, match="HA_TIMEOUT"):
        ha_mcp._resolve_timeout(None)
    monkeypatch.setenv("HA_TIMEOUT", "-5")
    with pytest.raises(ValueError):
        ha_mcp._resolve_timeout(None)
    monkeypatch.delenv("HA_TIMEOUT", raising=False)

    assert ha_mcp.validate_session_id("abc-123") == "abc-123"
    with pytest.raises(ValueError):
        ha_mcp.validate_session_id("abc\r\nX-Injected: 1")
    with pytest.raises(ValueError):
        ha_mcp.validate_session_id("a" * 513)


def test_validate_base_url():
    assert ha_mcp.validate_base_url("https://home.example.com/") == "https://home.example.com"
    assert ha_mcp.validate_base_url("https://home.example.com:8123") == "https://home.example.com:8123"
    assert ha_mcp.validate_base_url("http://homeassistant.local:8123", allow_insecure_http=True) == "http://homeassistant.local:8123"

    for bad in (
        None,
        "",
        "http://home.example.com",
        "file:///etc/passwd",
        "ftp://home.example.com",
        "https://user:pass@home.example.com",
        "https://evil.example.com\\home.example.com",
        "https://home.example.com?token=secret",
        "https://home.example.com#frag",
        "https://home.example.com\nX-Injected: 1",
    ):
        with pytest.raises(ValueError):
            ha_mcp.validate_base_url(bad)


def test_validate_rest_path():
    assert ha_mcp.validate_rest_path("/api/states/sun.sun") == "/api/states/sun.sun"
    assert ha_mcp.validate_rest_path("api/states") == "/api/states"
    assert ha_mcp.validate_rest_path("/api/history/period?filter_entity_id=sun.sun") == "/api/history/period?filter_entity_id=sun.sun"

    for bad in (
        "",
        "/other",
        "//evil.example.com/api/states",
        "/api/../secret",
        "/api/%2e%2e/secret",
        "/api/%252e%252e/secret",
        "/api/%25252e%25252e/secret",
        "/api/states/%255c..%255csecret",
        "/api/states/%2500foo",
        "/api/states/%0d%0aX-Injected:1",
        "/api/states?x=%0d%0a",
        "/api/states\r\nX-Evil: 1",
        "/api/states#frag",
    ):
        with pytest.raises(ValueError):
            ha_mcp.validate_rest_path(bad)


def test_token_crlf_rejected_without_leak(monkeypatch):
    bad_token = "SECRET_LEAK_TOKEN\r\nX-Injected: 1"
    monkeypatch.setenv("HA_TOKEN", bad_token)
    with pytest.raises(ValueError) as exc_info:
        ha_mcp.get_credentials()
    assert "SECRET_LEAK_TOKEN" not in str(exc_info.value)


def test_ca_bundle_missing_file_and_base64_with_slash(tls_bundle, monkeypatch):
    monkeypatch.setenv("HA_TOKEN", "tok")
    with pytest.raises(ValueError, match="file not found"):
        ha_mcp.get_credentials(ca_bundle="/nonexistent/path/ca.pem")

    # Non-echoing error for ambiguous secret-like value containing '/'
    with pytest.raises(ValueError) as exc_info:
        ha_mcp.get_credentials(ca_bundle="SECRET_KEY_WITH/SLASH_IN_IT")
    assert "SECRET_KEY_WITH" not in str(exc_info.value)

    # Encrypted base64 PEM containing '/' must report passphrase-encrypted (not file-not-found)
    enc_hdr = "-----BEGIN ENCRYPTED" + " PRIVATE KEY-----"
    enc_ftr = "-----END ENCRYPTED" + " PRIVATE KEY-----"
    enc_b64 = base64.b64encode(f"\ufeff{enc_hdr}\nAAAA/BBB\n{enc_ftr}\n".encode("utf-8")).decode("ascii")
    with pytest.raises(ValueError, match="passphrase-encrypted") as exc_enc:
        ha_mcp.get_credentials(ca_bundle=enc_b64)
    assert enc_b64 not in str(exc_enc.value)

    # BOM-prefixed base64 starts with '77u/' (contains '/') and must decode cleanly
    b64_bom_ca = base64.b64encode(("\ufeff" + tls_bundle["ca_pem"]).encode("utf-8")).decode("ascii")
    assert "/" in b64_bom_ca
    creds = ha_mcp.get_credentials(ca_bundle=b64_bom_ca)
    assert creds.ca_pem is not None and b"BEGIN CERTIFICATE" in creds.ca_pem


def test_partial_mtls_and_conflicting_sources(tls_bundle, monkeypatch):
    monkeypatch.setenv("HA_TOKEN", "tok")
    for var in ("HA_MTLS_CERT", "HA_MTLS_KEY", "HA_MTLS_CERT_FILE", "HA_MTLS_KEY_FILE"):
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setenv("HA_MTLS_CERT", tls_bundle["cli_crt_pem"])
    with pytest.raises(ValueError, match="Partial mTLS"):
        ha_mcp.get_credentials()

    monkeypatch.setenv("HA_MTLS_KEY", tls_bundle["cli_key_pem"])
    with pytest.raises(ValueError, match="not both"):
        ha_mcp.get_credentials(mtls_cert_file=str(tls_bundle["cli_crt"]))


def test_parse_mcp_payload_and_redaction():
    assert ha_mcp.parse_mcp_payload('\ufeff{"jsonrpc":"2.0","id":1,"result":{"ok":true}}', request_id=1)["id"] == 1
    with pytest.raises(RuntimeError, match="did not match"):
        ha_mcp.parse_mcp_payload('{"jsonrpc":"2.0","id":999,"result":{"ok":true}}', request_id=1)
    with pytest.raises(RuntimeError, match="did not match"):
        ha_mcp.parse_mcp_payload('{"jsonrpc":"2.0","id":1,"result":{"ok":true}}', request_id=True)
    with pytest.raises(RuntimeError, match="missing id"):
        ha_mcp.parse_mcp_payload('{"jsonrpc":"2.0","result":{"ok":true}}', request_id=1)

    sse = (
        'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"text":"a\u2028b"}}\n\n'
        'data: {"jsonrpc":"2.0","id":2,"result":{"b":2}}\n\n'
    )
    assert ha_mcp.parse_mcp_payload(sse, request_id=1)["result"] == {"text": "a\u2028b"}
    assert ha_mcp.parse_mcp_payload(sse, request_id=2)["result"] == {"b": 2}
    with pytest.raises(RuntimeError, match="no response matching"):
        ha_mcp.parse_mcp_payload(sse, request_id=99)
    with pytest.raises(RuntimeError, match="no response matching"):
        ha_mcp.parse_mcp_payload(sse, request_id=True)
    sse_err = 'data: {"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"bad"}}\n\n'
    assert ha_mcp.parse_mcp_payload(sse_err, request_id=1)["error"]["code"] == -32700

    # McpClient.request must reject response missing both result and error WITHOUT persisting session_id
    client = ha_mcp.McpClient(None, "tok", "https://home.example.com")
    with mock.patch.object(client, "_post", return_value=(200, {"mcp-session-id": "bad-sid"}, '{"jsonrpc":"2.0","id":1}')):
        with pytest.raises(RuntimeError, match="missing result and error"):
            client.request("tools/list", {})
    assert client.session_id == ""

    secret = "tok/with+special=chars"
    assert "[REDACTED]" in ha_mcp.redact_secret(f"url={urllib.parse.quote(secret, safe='')}", secret)
    assert "[REDACTED]" in ha_mcp.redact_secret(f"json={json.dumps(secret)[1:-1]}", secret)
    assert "[REDACTED]" in ha_mcp.redact_secret("Authorization: Bearer abc123xyz", "other")
    assert "[REDACTED]" in ha_mcp.redact_secret('{"Authorization": "Bearer abc123xyz"}', "other")
    assert "[REDACTED]" in ha_mcp.redact_secret(r'{\"Authorization\": \"Bearer abc123xyz\"}', "other")
    pad = "x" * 395
    snippet = ha_mcp._describe_http_status(500, "https://home.example.com/api/", pad + "MY_SECRET_TOKEN", "MY_SECRET_TOKEN")
    assert "MY_SECRET" not in snippet
    url_msg = ha_mcp._describe_http_status(404, "https://home.example.com/api/foo?t=mysecret", "not found", "mysecret")
    assert "mysecret" not in url_msg and "[REDACTED]" in url_msg
    tls_msg = ha_mcp._format_tls_error(RuntimeError("boom"), "https://home.example.com/api/foo?t=mysecret", "mysecret", False)
    assert "mysecret" not in tls_msg and "[REDACTED]" in tls_msg


def test_describe_http_status_hints():
    redir = ha_mcp._describe_http_status(302, "https://home.example.com/api/mcp", "", "tok")
    assert "redirects are refused" in redir
    mcp_404 = ha_mcp._describe_http_status(404, "https://home.example.com/api/mcp", "", "tok")
    assert "MCP Server integration" in mcp_404
    rest_404 = ha_mcp._describe_http_status(404, "https://home.example.com/api/states/sensor.missing", "", "tok")
    assert "MCP Server integration" not in rest_404
    assert "entity ID" in rest_404


def test_build_ssl_context_cleans_up_temp_files(tls_bundle):
    created_dirs: list[str] = []
    real_tempdir = ha_mcp.tempfile.TemporaryDirectory

    class SpyTempDir(real_tempdir):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created_dirs.append(self.name)

    creds = ha_mcp.Credentials(
        token="tok",
        cert_pem=ha_mcp.normalize_pem(tls_bundle["cli_crt_pem"], "CERT"),
        key_pem=ha_mcp.normalize_pem(tls_bundle["cli_key_pem"], "KEY"),
        ca_pem=ha_mcp.normalize_pem(tls_bundle["ca_pem"], "CA"),
    )
    with mock.patch.object(ha_mcp.tempfile, "TemporaryDirectory", SpyTempDir):
        ctx = ha_mcp.build_ssl_context(creds)
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert len(created_dirs) == 1
    assert not os.path.exists(created_dirs[0])


def test_live_https_cli_workflow_and_security(tls_bundle):
    server, thread, url, state = _start_mock_ha(tls_bundle, require_mtls=False)
    try:
        env = {
            "HA_URL": url,
            "HA_TOKEN": "test-bearer-token",
            "HA_CA_BUNDLE": str(tls_bundle["ca_crt"]),
        }

        res = _run_cli(["check"], env)
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout)
        assert data["ok"] is True
        assert data["auth_mode"] == "bearer"
        assert data["custom_ca"] is True
        assert data["mcp"]["toolCount"] == 2
        assert "length" not in json.dumps(data["env"])
        assert "sess-1" in state["deleted_sessions"]

        res = _run_cli(["tools", "--filter", "light"], env)
        assert res.returncode == 0, res.stderr
        assert "light__HassLightSet" in res.stdout
        assert "GetLiveContext" not in res.stdout

        res = _run_cli(["describe", "homeassistant__GetLiveContext"], env)
        assert res.returncode == 0, res.stderr
        assert "inputSchema" in json.loads(res.stdout)

        res = _run_cli(["call", "homeassistant__GetLiveContext", '{"domain": "light"}'], env)
        assert res.returncode == 0, res.stderr
        assert json.loads(res.stdout)["args"] == {"domain": "light"}

        # structuredContent isError must go to stderr with token redacted
        res = _run_cli(["call", "test__error_structured"], env)
        assert res.returncode == 1
        assert res.stdout == ""
        assert "test-bearer-token" not in res.stderr
        assert "[REDACTED]" in res.stderr

        # Resource & prompt defaults
        res = _run_cli(["resource"], env)
        assert res.returncode == 0, res.stderr
        assert "above_horizon" in res.stdout

        res = _run_cli(["prompt"], env)
        assert res.returncode == 0, res.stderr
        assert "Overview text" in res.stdout

        # REST GET, POST template via stdin, 204 empty body, and 404 hint
        res = _run_cli(["rest", "GET", "/api/states/sun.sun"], env)
        assert res.returncode == 0, res.stderr
        assert json.loads(res.stdout)["state"] == "above_horizon"

        res = _run_cli(["rest", "POST", "/api/template", "--body-file", "-"], env, input_text='{"template": "hi"}')
        assert res.returncode == 0, res.stderr
        assert json.loads(res.stdout)["rendered"] == "hi"

        res = _run_cli(["rest", "POST", "/api/template", "not-json"], env)
        assert res.returncode == 1
        assert "valid JSON" in res.stderr

        res = _run_cli(["rest", "GET", "/api/empty"], env)
        assert res.returncode == 0
        assert res.stdout == ""

        res = _run_cli(["rest", "GET", "/api/states/sensor.missing"], env)
        assert res.returncode == 1
        assert "MCP Server integration" not in res.stderr

        # Redirect is refused with explicit hint
        res = _run_cli(["rest", "GET", "/api/redirect"], env)
        assert res.returncode == 1
        assert "302" in res.stderr and "redirects are refused" in res.stderr

        # Boundary token redaction (redact-before-slice)
        res = _run_cli(["rest", "GET", "/api/echo-boundary-token"], env)
        assert res.returncode == 1
        assert "test-bearer" not in res.stderr
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_live_mtls_cli_success_and_failure(tls_bundle):
    server, thread, url, _ = _start_mock_ha(tls_bundle, require_mtls=True)
    try:
        res_fail = _run_cli(
            ["check"],
            {
                "HA_URL": url,
                "HA_TOKEN": "test-bearer-token",
                "HA_CA_BUNDLE": str(tls_bundle["ca_crt"]),
            },
        )
        assert res_fail.returncode == 1
        assert "TLS" in res_fail.stderr or "mTLS" in res_fail.stderr

        b64_cert = base64.b64encode(tls_bundle["cli_crt_pem"].encode("utf-8")).decode("ascii")
        b64_key = base64.b64encode(tls_bundle["cli_key_pem"].encode("utf-8")).decode("ascii")
        res_ok = _run_cli(
            ["check"],
            {
                "HA_URL": url,
                "HA_TOKEN": "test-bearer-token",
                "HA_CA_BUNDLE": str(tls_bundle["ca_crt"]),
                "HA_MTLS_CERT": b64_cert,
                "HA_MTLS_KEY": b64_key,
            },
        )
        assert res_ok.returncode == 0, res_ok.stderr
        assert json.loads(res_ok.stdout)["auth_mode"] == "mtls+bearer"

        res_file = _run_cli(
            [
                "--mtls-cert-file", str(tls_bundle["cli_crt"]),
                "--mtls-key-file", str(tls_bundle["cli_key"]),
                "check",
            ],
            {
                "HA_URL": url,
                "HA_TOKEN": "test-bearer-token",
                "HA_CA_BUNDLE": str(tls_bundle["ca_crt"]),
            },
        )
        assert res_file.returncode == 0, res_file.stderr
        assert json.loads(res_file.stdout)["auth_mode"] == "mtls+bearer"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
