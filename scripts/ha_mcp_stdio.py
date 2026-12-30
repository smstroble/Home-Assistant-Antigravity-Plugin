#!/usr/bin/env python3
"""Optional stdio-to-Streamable-HTTP MCP bridge for Home Assistant with optional mTLS.

Reads newline-delimited JSON-RPC 2.0 messages from stdin, forwards them to
<HA_URL>/api/mcp over standard HTTPS/Bearer or optional mTLS/custom CA, and
writes JSON-RPC responses strictly to stdout. All diagnostics go to stderr.
"""

from __future__ import annotations

import json
import os
import re
import signal
import sys
from pathlib import Path
from typing import Any

# Ensure sibling skill script is importable regardless of current working directory.
_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
_CLI_DIR = _PLUGIN_ROOT / "skills" / "home-assistant" / "scripts"
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

import ha_mcp  # noqa: E402

MAX_LINE_BYTES = 10 * 1024 * 1024  # 10 MiB
_LOG_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


class _ShutdownSignal(BaseException):
    """Raised by signal handlers so blocking stdin.readline() exits promptly (PEP 475)."""


def _sanitize_log(value: str, token: str = "") -> str:
    redacted = ha_mcp.redact_secret(value, token)
    return _LOG_CTRL_RE.sub(" ", redacted)


def _log(message: str, token: str = "") -> None:
    safe = _sanitize_log(message, token)
    print(f"[ha-mcp-stdio] {safe}", file=sys.stderr, flush=True)


def _write_json(obj: dict[str, Any]) -> bool:
    """Write a JSON-RPC message to stdout. Returns False on broken pipe."""
    try:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()
        return True
    except BrokenPipeError:
        return False


def _error_response(req_id: Any, code: int, message: str, token: str = "") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": ha_mcp.redact_secret(message, token),
        },
    }


def _read_bounded_line(stream) -> tuple[bytes, bool]:
    """Read a line up to MAX_LINE_BYTES payload bytes (allowing LF or CRLF terminator).

    Returns (data, oversized).
    """
    # Read up to payload + CRLF (2 bytes) so an exact MAX_LINE_BYTES line ending in \r\n succeeds.
    line = stream.readline(MAX_LINE_BYTES + 2)
    if not line:
        return b"", False

    if line.endswith(b"\r\n"):
        payload = line[:-2]
        if len(payload) > MAX_LINE_BYTES:
            return b"", True
        return line, False

    if line.endswith(b"\n"):
        payload = line[:-1]
        if len(payload) > MAX_LINE_BYTES:
            return b"", True
        return line, False

    # EOF without trailing newline: allowed as long as payload fits.
    if len(line) <= MAX_LINE_BYTES:
        return line, False

    # Oversized line without newline terminator: drain remainder so framing recovers cleanly.
    while True:
        chunk = stream.readline(65536)
        if not chunk or chunk.endswith(b"\n"):
            break
    return b"", True


class StdioBridge:
    """Forwards JSON-RPC 2.0 messages over stdio to a Home Assistant MCP client."""

    def __init__(self, client: ha_mcp.McpClient) -> None:
        self.client = client
        self._init_params: dict[str, Any] | None = None
        self._had_session = False
        self._running = True

    def stop(self) -> None:
        self._running = False

    def _reinitialize(self) -> None:
        """Re-establish an expired MCP session once using cached initialize params."""
        prev_sid = self.client.session_id
        try:
            self.client.initialize(params=self._init_params)
            self._had_session = bool(self.client.session_id)
        except Exception:
            # Restore prior session state marker so later requests can still retry recovery.
            if prev_sid and not self.client.session_id:
                self.client.session_id = prev_sid
            raise

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")

        if not isinstance(method, str) or not method:
            return (
                _error_response(req_id, -32600, "Invalid Request: missing method", self.client.token)
                if has_id
                else None
            )

        if method == "ping" and has_id:
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            # Never send a stale session ID during a fresh initialize handshake.
            self.client.session_id = ""
            params = msg.get("params")
            status, resp_headers, text = self.client.post_raw(msg)
            if status >= 300:
                return (
                    _error_response(
                        req_id,
                        -32000,
                        ha_mcp._describe_http_status(status, self.client.endpoint, text, self.client.token),
                        self.client.token,
                    )
                    if has_id
                    else None
                )
            if status in (202, 204):
                return (
                    _error_response(
                        req_id,
                        -32000,
                        f"MCP initialize returned HTTP {status} with no JSON-RPC result",
                        self.client.token,
                    )
                    if has_id
                    else None
                )
            parsed = ha_mcp.parse_mcp_payload(text, request_id=req_id if has_id else None)
            if not parsed:
                return (
                    _error_response(req_id, -32000, "Empty response from Home Assistant MCP server", self.client.token)
                    if has_id
                    else None
                )
            if not has_id:
                return None
            if "id" in parsed:
                if not ha_mcp.jsonrpc_ids_match(parsed["id"], req_id) and not (
                    "error" in parsed and parsed["id"] is None
                ):
                    return _error_response(req_id, -32000, "Mismatched JSON-RPC response id from server", self.client.token)
            else:
                return _error_response(req_id, -32000, "Server response missing JSON-RPC id", self.client.token)
            if "error" not in parsed:
                if "result" not in parsed or not isinstance(parsed["result"], dict):
                    return _error_response(
                        req_id, -32000, "MCP initialize returned invalid response (missing object result)", self.client.token
                    )
                if isinstance(params, dict):
                    self._init_params = params
                sid = ha_mcp.validate_session_id(resp_headers.get("mcp-session-id", ""))
                self.client.session_id = sid
                self._had_session = bool(sid)
            return parsed

        # Notifications (no id) never receive a stdout response.
        if not has_id:
            try:
                status, _, text = self.client.post_raw(msg)
                if status >= 300 and status != 404:
                    # Redact BEFORE slicing to avoid leaking token prefixes.
                    snippet = ha_mcp.redact_secret(text, self.client.token)[:200]
                    _log(
                        f"Notification {method} returned HTTP {status}: {snippet}",
                        self.client.token,
                    )
            except Exception as exc:
                _log(f"Notification {method} failed: {exc}", self.client.token)
            return None

        status, resp_headers, text = self.client.post_raw(msg)

        # Retry once if the server restarted and invalidated the MCP session ID.
        if status == 404 and (self.client.session_id or self._had_session):
            _log("MCP session expired (HTTP 404); attempting one-time re-initialize", self.client.token)
            try:
                self._reinitialize()
                status, resp_headers, text = self.client.post_raw(msg)
            except Exception as exc:
                return _error_response(
                    req_id, -32000, f"Session re-initialization failed: {exc}", self.client.token
                )

        if status >= 300:
            return _error_response(
                req_id,
                -32000,
                ha_mcp._describe_http_status(status, self.client.endpoint, text, self.client.token),
                self.client.token,
            )
        if status in (202, 204):
            return _error_response(
                req_id,
                -32000,
                f"MCP {method} returned HTTP {status} with no JSON-RPC result",
                self.client.token,
            )

        parsed = ha_mcp.parse_mcp_payload(text, request_id=req_id)
        if not parsed:
            return _error_response(req_id, -32000, "Empty response from Home Assistant MCP server", self.client.token)
        if "id" in parsed:
            if not ha_mcp.jsonrpc_ids_match(parsed["id"], req_id) and not (
                "error" in parsed and parsed["id"] is None
            ):
                return _error_response(req_id, -32000, "Mismatched JSON-RPC response id from server", self.client.token)
        else:
            return _error_response(req_id, -32000, "Server response missing JSON-RPC id", self.client.token)
        if "error" not in parsed and "result" not in parsed:
            return _error_response(
                req_id, -32000, "Server response missing both result and error", self.client.token
            )

        raw_sid = resp_headers.get("mcp-session-id", "")
        if raw_sid:
            self.client.session_id = ha_mcp.validate_session_id(raw_sid)
            self._had_session = True
        return parsed

    def run(self, in_stream=None) -> int:
        stream = in_stream if in_stream is not None else sys.stdin.buffer
        while self._running:
            raw_line, oversized = _read_bounded_line(stream)
            if oversized:
                if not _write_json(
                    _error_response(None, -32600, f"Message exceeded {MAX_LINE_BYTES} bytes", self.client.token)
                ):
                    return 0
                continue
            if not raw_line:
                break
            try:
                decoded = raw_line.decode("utf-8-sig").strip()
                if not decoded:
                    continue
                msg = json.loads(decoded)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                if not _write_json(_error_response(None, -32700, f"Parse error: {exc}", self.client.token)):
                    return 0
                continue
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                req_id = msg.get("id") if isinstance(msg, dict) else None
                if not _write_json(_error_response(req_id, -32600, "Invalid JSON-RPC 2.0 request", self.client.token)):
                    return 0
                continue

            try:
                reply = self.handle_message(msg)
            except Exception as exc:
                if "id" in msg:
                    reply = _error_response(msg.get("id"), -32000, str(exc), self.client.token)
                else:
                    _log(f"Unhandled notification error: {exc}", self.client.token)
                    reply = None
            if reply is not None and not _write_json(reply):
                return 0
        return 0


def build_client_from_env() -> ha_mcp.McpClient:
    allow_http = ha_mcp.is_truthy(os.environ.get("HA_ALLOW_INSECURE_HTTP"))
    base_url = ha_mcp.validate_base_url(os.environ.get("HA_URL"), allow_insecure_http=allow_http)
    timeout = ha_mcp._resolve_timeout(None)
    creds = ha_mcp.get_credentials()
    if base_url.startswith("http://") and creds.auth_mode == "mtls+bearer":
        raise ValueError("mTLS requires an https:// URL (cannot present client certificates over plain http://)")
    ctx = None
    if base_url.startswith("https://"):
        ctx = ha_mcp.build_ssl_context(creds)
        setattr(ctx, "_ha_is_mtls", creds.auth_mode == "mtls+bearer")
    return ha_mcp.McpClient(ctx, creds.token, base_url, timeout=timeout)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        except (OSError, ValueError):
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass

    try:
        client = build_client_from_env()
    except Exception as exc:
        _log(f"Startup failed: {exc}", os.environ.get("HA_TOKEN", "").strip())
        return 1

    bridge = StdioBridge(client)

    def _handle_signal(signum, frame):
        bridge.stop()
        raise _ShutdownSignal()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _handle_signal)

    try:
        return bridge.run()
    except (_ShutdownSignal, KeyboardInterrupt):
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
