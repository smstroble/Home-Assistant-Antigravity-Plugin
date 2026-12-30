"""End-to-end and unit tests for scripts/ha_mcp_stdio.py."""

from __future__ import annotations

import io
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
BRIDGE_SCRIPT = SCRIPTS_DIR / "ha_mcp_stdio.py"
sys.path.insert(0, str(SCRIPTS_DIR))

import ha_mcp_stdio  # noqa: E402


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


@pytest.fixture(scope="module")
def mtls_server(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl binary not available on PATH")
    d = tmp_path_factory.mktemp("stdio_tls")
    ca_key, ca_crt = d / "ca.key", d / "ca.crt"
    srv_key, srv_csr, srv_crt, srv_ext = d / "srv.key", d / "srv.csr", d / "srv.crt", d / "srv.ext"
    cli_key, cli_csr, cli_crt, cli_ext = d / "cli.key", d / "cli.csr", d / "cli.crt", d / "cli.ext"

    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1", "-subj", "/CN=Stdio Test CA")
    srv_ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost")
    _openssl("x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(srv_ext))
    cli_ext.write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=stdio-client")
    _openssl("x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cli_crt), "-days", "1", "-extfile", str(cli_ext))

    state = {"session_counter": 0, "deleted": [], "expire_next_call": True}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, code: int, body_obj: dict, headers: dict[str, str] | None = None):
            data = json.dumps(body_obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_DELETE(self):
            state["deleted"].append(self.headers.get("Mcp-Session-Id"))
            self.send_response(204)
            self.end_headers()

        def do_POST(self):
            if self.headers.get("Authorization") != "Bearer stdio-secret":
                return self._send_json(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            method = msg.get("method")
            req_id = msg.get("id")

            if method == "initialize":
                if (msg.get("params") or {}).get("force_error"):
                    return self._send_json(
                        200,
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "bad params"}},
                        headers={"Mcp-Session-Id": "bad-sid"},
                    )
                if (msg.get("params") or {}).get("force_empty"):
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                state["session_counter"] += 1
                sid = f"sid-{state['session_counter']}"
                return self._send_json(
                    200,
                    {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "mock"}}},
                    headers={"Mcp-Session-Id": sid},
                )
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "notifications/noisy":
                pad = "n" * 195
                return self._send_json(500, {"err": f"{pad}stdio-secret"})
            if method == "tools/list":
                return self._send_json(
                    200,
                    {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "homeassistant__GetLiveContext"}]}},
                )
            if method == "tools/call":
                if state["expire_next_call"]:
                    state["expire_next_call"] = False
                    return self._send_json(404, {"error": "session expired"})
                return self._send_json(
                    200,
                    {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "ok"}]}},
                )
            if method == "test/mismatch_id":
                return self._send_json(200, {"jsonrpc": "2.0", "id": 9999, "result": {"wrong": True}})
            return self._send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
        ctx.load_verify_locations(cafile=str(ca_crt))
        ctx.verify_mode = ssl.CERT_REQUIRED
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    except Exception:
        server.server_close()
        raise
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "url": f"https://127.0.0.1:{port}",
            "ca_crt": str(ca_crt),
            "cli_crt": str(cli_crt),
            "cli_key": str(cli_key),
            "state": state,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_read_bounded_line_crlf_and_oversized(monkeypatch):
    monkeypatch.setattr(ha_mcp_stdio, "MAX_LINE_BYTES", 10)
    exact_crlf = io.BytesIO(b"0123456789\r\nnext\n")
    line, oversized = ha_mcp_stdio._read_bounded_line(exact_crlf)
    assert not oversized and line == b"0123456789\r\n"

    # MAX_LINE_BYTES + 1 ending in \r\n splits between \r and \n and recovers cleanly
    plus_one_crlf = io.BytesIO(b"0123456789A\r\nnext\n")
    line, oversized = ha_mcp_stdio._read_bounded_line(plus_one_crlf)
    assert oversized and line == b""
    line, oversized = ha_mcp_stdio._read_bounded_line(plus_one_crlf)
    assert not oversized and line == b"next\n"

    too_big = io.BytesIO(b"0123456789AB\nnext\n")
    line, oversized = ha_mcp_stdio._read_bounded_line(too_big)
    assert oversized and line == b""
    line, oversized = ha_mcp_stdio._read_bounded_line(too_big)
    assert not oversized and line == b"next\n"


def test_sanitize_log_prevents_forging():
    cleaned = ha_mcp_stdio._sanitize_log("foo\r\n\u2028[ha-mcp-stdio] forged secret123", "secret123")
    assert "\r" not in cleaned and "\n" not in cleaned and "\u2028" not in cleaned
    assert "secret123" not in cleaned


def test_bridge_init_null_id_and_reinit_restore(monkeypatch):
    from unittest import mock

    client = ha_mcp_stdio.ha_mcp.McpClient(None, "tok", "https://home.example.com")
    bridge = ha_mcp_stdio.StdioBridge(client)

    # Non-error initialize with id: null must be rejected and NOT persist session ID
    with mock.patch.object(
        client,
        "post_raw",
        return_value=(200, {"mcp-session-id": "bad-null-sid"}, '{"jsonrpc":"2.0","id":null,"result":{"ok":true}}'),
    ):
        with pytest.raises(RuntimeError, match="did not match"):
            bridge.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert client.session_id == ""

    # Non-error initialize with missing id must be rejected and NOT persist session ID
    with mock.patch.object(
        client,
        "post_raw",
        return_value=(200, {"mcp-session-id": "bad-missing-sid"}, '{"jsonrpc":"2.0","result":{"ok":true}}'),
    ):
        with pytest.raises(RuntimeError, match="missing id"):
            bridge.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert client.session_id == ""

    # Response missing both result and error must fail and NOT persist session ID
    with mock.patch.object(
        client,
        "post_raw",
        return_value=(200, {"mcp-session-id": "bad-sid-2"}, '{"jsonrpc":"2.0","id":1}'),
    ):
        reply = bridge.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        assert reply is not None and "missing both result and error" in reply["error"]["message"]
        assert client.session_id == ""

    # BOM-only line must be skipped cleanly without emitting -32700
    out_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out_buf)
    assert bridge.run(io.BytesIO(b"\xef\xbb\xbf\n")) == 0
    assert out_buf.getvalue() == ""

    # Non-numeric HA_TIMEOUT must name HA_TIMEOUT consistently
    monkeypatch.setenv("HA_URL", "https://home.example.com")
    monkeypatch.setenv("HA_TOKEN", "tok")
    monkeypatch.setenv("HA_TIMEOUT", "abc")
    with pytest.raises(ValueError, match="HA_TIMEOUT"):
        ha_mcp_stdio.build_client_from_env()
    monkeypatch.delenv("HA_TIMEOUT", raising=False)

    # _reinitialize failure must restore previous session ID so later requests can retry
    client.session_id = "old-sid"
    with mock.patch.object(client, "initialize", side_effect=RuntimeError("transient")):
        with pytest.raises(RuntimeError, match="transient"):
            bridge._reinitialize()
    assert client.session_id == "old-sid"

    # _write_json must return False cleanly on BrokenPipeError
    class BrokenOut:
        def write(self, _):
            raise BrokenPipeError()

        def flush(self):
            pass

    monkeypatch.setattr(sys, "stdout", BrokenOut())
    assert ha_mcp_stdio._write_json({"jsonrpc": "2.0", "id": 1, "result": {}}) is False


def test_stdio_bridge_end_to_end_and_errors(mtls_server):
    env = {k: v for k, v in os.environ.items() if not k.startswith("HA_")}
    env.update(
        {
            "HA_URL": mtls_server["url"],
            "HA_TOKEN": "stdio-secret",
            "HA_CA_BUNDLE": mtls_server["ca_crt"],
            "HA_MTLS_CERT_FILE": mtls_server["cli_crt"],
            "HA_MTLS_KEY_FILE": mtls_server["cli_key"],
        }
    )

    messages = [
        "{bad json",
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"force_error": True}}),
        json.dumps({"jsonrpc": "2.0", "id": 11, "method": "initialize", "params": {"force_empty": True}}),
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1"}}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/noisy"}),
        "\ufeff" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "homeassistant__GetLiveContext", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "test/mismatch_id"}),
    ]
    proc = subprocess.run(
        [sys.executable, str(BRIDGE_SCRIPT)],
        input="\n".join(messages) + "\n",
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr

    lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(lines) == 8
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["id"] == 10 and "error" in lines[1]
    assert lines[2]["id"] == 11 and "error" in lines[2] and lines[2]["jsonrpc"] == "2.0"
    assert lines[3]["id"] == 1 and lines[3]["result"]["serverInfo"]["name"] == "mock"
    assert lines[4] == {"jsonrpc": "2.0", "id": 2, "result": {}}
    assert lines[5]["id"] == 3 and lines[5]["result"]["tools"][0]["name"] == "homeassistant__GetLiveContext"
    assert lines[6]["id"] == 4 and lines[6]["result"]["content"][0]["text"] == "ok"
    assert lines[7]["id"] == 5 and "did not match" in lines[7]["error"]["message"]
    assert mtls_server["state"]["session_counter"] == 2
    assert "bad-sid" not in mtls_server["state"]["deleted"]
    assert "sid-2" in mtls_server["state"]["deleted"]
    assert "stdio-secret" not in proc.stderr


def test_stdio_bridge_sigterm_shuts_down_and_cleans_session(mtls_server):
    if os.name != "posix":
        pytest.skip("SIGTERM test requires POSIX")
    env = {k: v for k, v in os.environ.items() if not k.startswith("HA_")}
    env.update(
        {
            "HA_URL": mtls_server["url"],
            "HA_TOKEN": "stdio-secret",
            "HA_CA_BUNDLE": mtls_server["ca_crt"],
            "HA_MTLS_CERT_FILE": mtls_server["cli_crt"],
            "HA_MTLS_KEY_FILE": mtls_server["cli_key"],
        }
    )
    before = len(mtls_server["state"]["deleted"])
    proc = subprocess.Popen(
        [sys.executable, str(BRIDGE_SCRIPT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        init_msg = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1"}}})
        proc.stdin.write(init_msg + "\n")
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply["id"] == 1
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=5)
        assert proc.returncode == 0
        assert len(mtls_server["state"]["deleted"]) > before
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()
