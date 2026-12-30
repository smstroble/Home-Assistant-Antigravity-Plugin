#!/usr/bin/env python3
"""Zero-dependency CLI for Home Assistant MCP & REST API (HTTPS/Bearer & optional mTLS)."""

from __future__ import annotations

import argparse
import base64
import binascii
import http.client
import json
import math
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_TIMEOUT = 20.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_INPUT_BYTES = MAX_RESPONSE_BYTES
MAX_PEM_FILE_BYTES = 1024 * 1024  # 1 MiB
MAX_SESSION_ID_LEN = 512
MAX_PAGINATION_PAGES = 100
MAX_UNQUOTE_PASSES = 5
USER_AGENT = "ha-antigravity-plugin/1.0"
PROTOCOL_VERSION = "2025-03-26"
DEFAULT_CONTEXT_RESOURCE = "homeassistant://assist/context-snapshot"
DEFAULT_OVERVIEW_PROMPT = "Merged LLM API"

_PEM_BLOCK_RE = re.compile(
    r"(-----BEGIN ([A-Z0-9 ]+)-----)(.*?)(-----END \2-----)",
    re.DOTALL,
)
_ENCRYPTED_PEM_RE = re.compile(
    r"(-----BEGIN ENCRYPTED" r" PRIVATE KEY-----|Proc-Type:\s*4,\s*ENCRYPTED|DEK-Info:)",
    re.IGNORECASE,
)
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_AUTH_BEARER_RE = re.compile(
    r'(?i)(authorization(?:\\?["\'])?\s*:\s*(?:\\?["\'])?bearer\s+)[^\s"\'\\,;}\]]+'
)
_SSE_SPLIT_RE = re.compile(r"\r\n|\r|\n")
_TRUTHY_VALUES = {"1", "true", "yes", "on"}
_VALID_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_PEM_EXTS = (".pem", ".crt", ".cer", ".key")


@dataclass(frozen=True)
class Credentials:
    """Resolved authentication and optional TLS material."""

    token: str
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    ca_pem: bytes | None = None

    @property
    def auth_mode(self) -> str:
        return "mtls+bearer" if (self.cert_pem and self.key_pem) else "bearer"


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent automatic redirects so Authorization headers are never leaked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _secret_variants(secret: str) -> list[str]:
    """Return raw, URL-encoded, JSON-escaped, and repr-escaped forms of a secret."""
    if not secret:
        return []
    candidates = [
        secret,
        urllib.parse.quote(secret, safe=""),
        urllib.parse.quote_plus(secret),
        json.dumps(secret)[1:-1],
        json.dumps(secret)[1:-1].replace("/", "\\/"),
        repr(secret)[1:-1],
    ]
    # Replace longest variants first so partial prefixes are not left behind.
    unique = {c for c in candidates if c}
    return sorted(unique, key=len, reverse=True)


def redact_secret(text: str, secret: str) -> str:
    """Redact a bearer token (raw and common encoded forms) and Authorization headers."""
    result = _AUTH_BEARER_RE.sub(r"\1[REDACTED]", text)
    for variant in _secret_variants(secret):
        result = result.replace(variant, "[REDACTED]")
    return result


def is_truthy(value: str | None) -> bool:
    return bool(value and value.strip().lower() in _TRUTHY_VALUES)


def validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"Timeout must be a positive finite number (got {timeout!r})")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"Timeout must be a positive finite number (got {timeout!r})")
    return float(timeout)


def validate_session_id(sid: str) -> str:
    """Validate Mcp-Session-Id from server headers before re-sending it."""
    if not sid:
        return ""
    if len(sid) > MAX_SESSION_ID_LEN or _CONTROL_RE.search(sid):
        raise ValueError("Server returned an invalid Mcp-Session-Id header")
    return sid


def _validate_header_pair(name: str, value: str) -> None:
    if not name or _CONTROL_OR_SPACE_RE.search(name):
        raise ValueError("HTTP header name must not be empty or contain whitespace/control characters")
    if _CONTROL_RE.search(value):
        raise ValueError(f"HTTP header '{name}' contains disallowed control characters")


def validate_base_url(raw_url: str | None, allow_insecure_http: bool = False) -> str:
    """Validate and normalize the Home Assistant base URL."""
    if not raw_url or not raw_url.strip():
        raise ValueError(
            "Home Assistant base URL is required. Set HA_URL or pass --url "
            "(for example, https://home.example.com)."
        )
    url = raw_url.strip().rstrip("/")
    if _CONTROL_OR_SPACE_RE.search(url) or "\\" in url:
        raise ValueError("Home Assistant URL must not contain whitespace, control characters, or backslashes")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}': only https:// (or opt-in http://) is allowed"
        )
    if scheme == "http" and not allow_insecure_http:
        raise ValueError(
            "Refusing plain http:// URL because credentials would be sent unencrypted. "
            "Use https://, or pass --allow-insecure-http / set HA_ALLOW_INSECURE_HTTP=true "
            "for a trusted local network."
        )
    if not parsed.hostname:
        raise ValueError("Home Assistant URL must include a valid hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Home Assistant URL must not contain embedded userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("Home Assistant base URL must not contain a query string or fragment")
    # Force canonical port validation by accessing parsed.port.
    _ = parsed.port
    return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def _fully_unquote(value: str, label: str) -> str:
    current = value
    for _ in range(MAX_UNQUOTE_PASSES):
        nxt = urllib.parse.unquote(current)
        if nxt == current:
            return current
        current = nxt
    if urllib.parse.unquote(current) != current:
        raise ValueError(f"REST {label} contains excessive URL encoding")
    return current


def validate_rest_path(raw_path: str) -> str:
    """Validate a Home Assistant REST API path under /api."""
    if not raw_path or _CONTROL_OR_SPACE_RE.search(raw_path):
        raise ValueError("REST path must be non-empty and free of whitespace or control characters")

    path = raw_path if raw_path.startswith("/") else f"/{raw_path}"

    if path.startswith("//"):
        raise ValueError("REST path must not be protocol-relative")

    parts = urllib.parse.urlsplit(path)
    if parts.fragment:
        raise ValueError("REST path must not include a URL fragment")
    if not (parts.path == "/api" or parts.path.startswith("/api/")):
        raise ValueError("REST path must start with /api or /api/")

    decoded_path = _fully_unquote(parts.path, "path")
    if "\\" in decoded_path or _CONTROL_RE.search(decoded_path):
        raise ValueError("REST path contains disallowed characters")
    if any(seg == ".." for seg in decoded_path.split("/")):
        raise ValueError("REST path must not contain '..' traversal segments")

    decoded_query = _fully_unquote(parts.query, "query")
    if _CONTROL_RE.search(decoded_query):
        raise ValueError("REST query string contains disallowed control characters")

    safe_path = urllib.parse.quote(parts.path, safe="/:@!$&'()*+,;=-._~%")
    safe_query = urllib.parse.quote(parts.query, safe="/?:@!$&'()*+,;=-._~%")
    return urllib.parse.urlunsplit(("", "", safe_path, safe_query, ""))


def normalize_pem(raw: str, kind: str) -> bytes:
    """Normalize raw, base64, escaped-newline, or space-flattened PEM (single or chained)."""
    s = raw.lstrip("\ufeff").strip()
    if not s:
        raise ValueError(f"Missing or empty {kind}")

    if "-----BEGIN " not in s:
        compact = re.sub(r"\s+", "", s)
        try:
            decoded = base64.b64decode(compact, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise ValueError(f"{kind} is neither valid PEM nor base64-encoded PEM") from exc
        if "-----BEGIN " not in decoded:
            raise ValueError(f"{kind} decoded base64 content does not contain a PEM block")
        s = decoded.lstrip("\ufeff").strip()

    if "\\r\\n" in s or "\\n" in s:
        s = s.replace("\\r\\n", "\n").replace("\\n", "\n")

    s = s.replace("\r\n", "\n").replace("\r", "\n")

    if _ENCRYPTED_PEM_RE.search(s):
        raise ValueError(
            f"{kind} appears to be passphrase-encrypted. "
            "Decrypt it first or supply an unencrypted PEM private key for headless use."
        )

    blocks: list[str] = []
    for match in _PEM_BLOCK_RE.finditer(s):
        header, _, body, footer = match.groups()
        b64 = re.sub(r"\s+", "", body)
        if not b64:
            raise ValueError(f"Empty PEM block in {kind}")
        try:
            base64.b64decode(b64, validate=True)
        except binascii.Error as exc:
            raise ValueError(f"Invalid base64 body in PEM block for {kind}") from exc
        lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
        blocks.append("\n".join([header, *lines, footer]))

    if not blocks:
        raise ValueError(f"Could not find valid PEM block in {kind}")

    if s.count("-----BEGIN ") != len(blocks) or s.count("-----END ") != len(blocks):
        raise ValueError(f"Truncated or mismatched PEM block detected in {kind}")

    return ("\n".join(blocks) + "\n").encode("utf-8")


def _looks_like_path(value: str) -> bool:
    return (
        value.startswith("~")
        or "/" in value
        or "\\" in value
        or value.lower().endswith(_PEM_EXTS)
    )


def _read_bounded_file_text(path: str, max_bytes: int, label: str) -> str:
    with open(path, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeded maximum allowed size ({max_bytes} bytes)")
    return data.decode("utf-8-sig")


def _read_pem_file(path: str, kind: str) -> bytes:
    expanded = os.path.expanduser(path.strip())
    if not os.path.isfile(expanded):
        raise ValueError(f"{kind} file not found: {expanded}")
    raw = _read_bounded_file_text(expanded, MAX_PEM_FILE_BYTES, kind)
    return normalize_pem(raw, kind)


def _resolve_pem_source(
    inline_value: str | None,
    file_path: str | None,
    kind: str,
    allow_raw_or_file: bool = False,
) -> bytes | None:
    inline = (inline_value or "").strip()
    fpath = (file_path or "").strip()
    if inline and fpath:
        raise ValueError(f"Provide either inline {kind} or {kind}_FILE, not both")
    if fpath:
        return _read_pem_file(fpath, kind)
    if not inline:
        return None
    if allow_raw_or_file:
        expanded = os.path.expanduser(inline)
        if os.path.isfile(expanded):
            return _read_pem_file(expanded, kind)
        try:
            return normalize_pem(inline, kind)
        except ValueError as exc:
            err_msg = str(exc)
            # Only suggest missing file when the input did not already look like PEM or decoded base64,
            # and never echo raw inline payloads back in the error message.
            if (
                "-----BEGIN " not in inline
                and "neither valid PEM nor base64-encoded PEM" in err_msg
                and _looks_like_path(inline)
                and not inline.startswith("77u/")
                and "\n" not in inline
            ):
                raise ValueError(
                    f"{kind} file not found or value is not valid PEM/base64-encoded PEM"
                ) from exc
            raise
    return normalize_pem(inline, kind)


def get_credentials(
    mtls_cert_file: str | None = None,
    mtls_key_file: str | None = None,
    ca_bundle: str | None = None,
) -> Credentials:
    """Load HA bearer token and optional mTLS/CA material from flags or environment."""
    token = os.environ.get("HA_TOKEN", "").strip()
    if not token:
        raise RuntimeError(
            "Missing required environment variable: HA_TOKEN. "
            "Create a Long-Lived Access Token in Home Assistant under Profile > Security."
        )
    if _CONTROL_OR_SPACE_RE.search(token):
        raise ValueError("HA_TOKEN must not contain whitespace or control characters")

    cert_file = mtls_cert_file if mtls_cert_file is not None else os.environ.get("HA_MTLS_CERT_FILE")
    key_file = mtls_key_file if mtls_key_file is not None else os.environ.get("HA_MTLS_KEY_FILE")
    ca_source = ca_bundle if ca_bundle is not None else os.environ.get("HA_CA_BUNDLE")

    cert_pem = _resolve_pem_source(os.environ.get("HA_MTLS_CERT"), cert_file, "HA_MTLS_CERT")
    key_pem = _resolve_pem_source(os.environ.get("HA_MTLS_KEY"), key_file, "HA_MTLS_KEY")

    if bool(cert_pem) != bool(key_pem):
        present = "certificate" if cert_pem else "private key"
        missing = (
            "private key (HA_MTLS_KEY / HA_MTLS_KEY_FILE)"
            if cert_pem
            else "certificate (HA_MTLS_CERT / HA_MTLS_CERT_FILE)"
        )
        raise ValueError(f"Partial mTLS configuration: {present} provided without matching {missing}")

    ca_pem = _resolve_pem_source(ca_source, None, "HA_CA_BUNDLE", allow_raw_or_file=True)
    return Credentials(token=token, cert_pem=cert_pem, key_pem=key_pem, ca_pem=ca_pem)


def _write_secure_temp_file(directory: str, filename: str, data: bytes) -> str:
    """Create a file atomically with 0600 permissions inside a private temp directory."""
    path = os.path.join(directory, filename)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY  # type: ignore[attr-defined]
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW  # type: ignore[attr-defined]
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def build_ssl_context(creds: Credentials) -> ssl.SSLContext:
    """Build a hardened TLS context and remove temporary PEM files before returning."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    if not creds.ca_pem and not (creds.cert_pem and creds.key_pem):
        return ctx

    with tempfile.TemporaryDirectory(prefix="ha-mcp-") as td:
        try:
            os.chmod(td, 0o700)
        except OSError:
            pass
        if creds.ca_pem:
            ca_path = _write_secure_temp_file(td, "ca.crt", creds.ca_pem)
            try:
                ctx.load_verify_locations(cafile=ca_path)
            except (ssl.SSLError, OSError) as exc:
                raise ValueError(
                    f"Failed to load HA_CA_BUNDLE certificate(s): {redact_secret(str(exc), creds.token)}"
                ) from exc
        if creds.cert_pem and creds.key_pem:
            cert_path = _write_secure_temp_file(td, "client.crt", creds.cert_pem)
            key_path = _write_secure_temp_file(td, "client.key", creds.key_pem)
            try:
                # Pass an empty password callback so OpenSSL never blocks prompting on stdin/TTY.
                ctx.load_cert_chain(certfile=cert_path, keyfile=key_path, password=lambda: "")
            except (ssl.SSLError, OSError) as exc:
                raise ValueError(
                    "Failed to load mTLS client certificate/key pair. Verify they match and the "
                    f"private key is unencrypted: {redact_secret(str(exc), creds.token)}"
                ) from exc
    return ctx


def _read_bounded(stream, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"Response exceeded maximum allowed size ({max_bytes} bytes)")
    return data


def _format_tls_error(exc: BaseException, url: str, token: str, is_mtls: bool) -> str:
    safe_url = redact_secret(url, token)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return (
            f"TLS certificate verification failed for {safe_url}: "
            f"{redact_secret(str(exc), token)}. "
            "If using a private CA or self-signed cert, pass --ca-bundle or set HA_CA_BUNDLE."
        )
    if isinstance(exc, ssl.SSLError):
        hint = (
            "Verify your mTLS client certificate and private key match and are trusted by the server."
            if is_mtls
            else "If the server requires mTLS, configure HA_MTLS_CERT and HA_MTLS_KEY."
        )
        return f"TLS/mTLS handshake failed for {safe_url}: {redact_secret(str(exc), token)}. {hint}"
    return f"Connection failed for {safe_url}: {redact_secret(str(exc), token)}"


def _describe_http_status(status: int, endpoint: str, body: str, token: str) -> str:
    # Redact BEFORE slicing so a token straddling the truncation boundary cannot leak a prefix.
    snippet = redact_secret(body.strip(), token)[:400]
    safe_endpoint = redact_secret(endpoint, token)
    if 300 <= status < 400:
        hint = " (redirects are refused to protect HA_TOKEN — point HA_URL directly at the final HTTPS origin)"
    elif status == 401:
        hint = " (check HA_TOKEN — Unauthorized)"
    elif status == 403:
        hint = " (check HA_TOKEN scopes or mTLS client certificate policy — Forbidden)"
    elif status == 404:
        if urllib.parse.urlsplit(endpoint).path.rstrip("/") == "/api/mcp":
            hint = " (verify Home Assistant URL and that the MCP Server integration is enabled)"
        else:
            hint = " (verify Home Assistant URL and API path or entity ID)"
    else:
        hint = ""
    return (
        f"HTTP {status}{hint} from {safe_endpoint}: {snippet}"
        if snippet
        else f"HTTP {status}{hint} from {safe_endpoint}"
    )


def http_request(
    ctx: ssl.SSLContext | None,
    token: str,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], str]:
    """Execute an HTTP/HTTPS request without following redirects and with bounded reads."""
    timeout = validate_timeout(timeout)
    method_u = method.upper()
    if method_u not in _VALID_METHODS:
        raise ValueError(f"Unsupported HTTP method '{method}'")
    if _CONTROL_OR_SPACE_RE.search(token):
        raise ValueError("HA_TOKEN must not contain whitespace or control characters")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    handlers: list[urllib.request.BaseHandler] = [NoRedirectHandler()]
    if scheme == "https":
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    elif scheme == "http":
        # Avoid leaking plaintext bearer tokens via ambient HTTP_PROXY env vars.
        handlers.append(urllib.request.ProxyHandler({}))
    else:
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'")

    opener = urllib.request.build_opener(*handlers)
    is_mtls = ctx is not None and bool(getattr(ctx, "_ha_is_mtls", False))

    req_headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": USER_AGENT,
    }
    if headers:
        for k, v in headers.items():
            _validate_header_pair(k, v)
            req_headers[k] = v

    req = urllib.request.Request(url, data=body, headers=req_headers, method=method_u)
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            text = _read_bounded(resp, max_bytes=max_bytes).decode("utf-8", errors="replace")
            return resp.status, resp_headers, text
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            text = _read_bounded(exc, max_bytes=max_bytes).decode("utf-8", errors="replace")
        finally:
            exc.close()
        return exc.code, resp_headers, text
    except urllib.error.URLError as exc:
        raise RuntimeError(_format_tls_error(exc.reason, url, token, is_mtls)) from exc
    except (ssl.SSLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise RuntimeError(_format_tls_error(exc, url, token, is_mtls)) from exc
    except ValueError as exc:
        raise ValueError(f"Invalid HTTP request: {redact_secret(str(exc), token)}") from None


def jsonrpc_ids_match(actual: Any, expected: Any) -> bool:
    """Compare JSON-RPC IDs without conflating Python bool with int."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return type(actual) is type(expected) and actual == expected
    return actual == expected


def parse_mcp_payload(raw_text: str, request_id: int | str | None = None) -> dict[str, Any]:
    """Parse a JSON or Server-Sent Events (text/event-stream) MCP response body."""
    text = raw_text.lstrip("\ufeff").strip()
    if not text:
        return {}
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise RuntimeError("MCP response JSON was not an object")
        if request_id is not None:
            if "id" not in parsed:
                raise RuntimeError(
                    f"MCP JSON response missing id (expected request id {request_id!r})"
                )
            if not jsonrpc_ids_match(parsed["id"], request_id) and not (
                "error" in parsed and parsed["id"] is None
            ):
                raise RuntimeError(
                    f"MCP JSON response id {parsed['id']!r} did not match request id {request_id!r}"
                )
        return parsed

    events: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for line in _SSE_SPLIT_RE.split(text) + [""]:
        if line == "":
            if data_lines:
                payload = "\n".join(data_lines).lstrip("\ufeff").strip()
                data_lines.clear()
                if payload.startswith("{"):
                    try:
                        obj = json.loads(payload)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict):
                        events.append(obj)
        elif line.startswith("data:"):
            data_lines.append(line[5:].removeprefix(" "))

    if request_id is not None:
        for ev in events:
            if "id" in ev and jsonrpc_ids_match(ev["id"], request_id):
                return ev
        for ev in events:
            if "error" in ev and "id" in ev and ev["id"] is None:
                return ev
        raise RuntimeError(f"MCP SSE stream contained no response matching request id {request_id!r}")
    if events:
        return events[-1]
    raise RuntimeError(f"Unparseable MCP response (len={len(raw_text)})")


class McpClient:
    """Minimal Streamable HTTP client for Home Assistant's /api/mcp endpoint."""

    def __init__(
        self,
        ctx: ssl.SSLContext | None,
        token: str,
        base_url: str,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.ctx = ctx
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.endpoint = f"{self.base_url}/api/mcp"
        self.timeout = validate_timeout(timeout)
        self.session_id = ""
        self._next_id = 1
        self.server_info: dict[str, Any] = {}

    def __enter__(self) -> "McpClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _post(self, payload: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        return http_request(
            self.ctx,
            self.token,
            "POST",
            self.endpoint,
            body=json.dumps(payload).encode("utf-8"),
            headers=headers,
            timeout=self.timeout,
        )

    def post_raw(self, payload: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        """Forward a raw JSON-RPC payload (used by the stdio bridge)."""
        return self._post(payload)

    def close(self) -> None:
        """Best-effort MCP session teardown via HTTP DELETE."""
        if not self.session_id:
            return
        sid = self.session_id
        self.session_id = ""
        try:
            http_request(
                self.ctx,
                self.token,
                "DELETE",
                self.endpoint,
                headers={"Mcp-Session-Id": sid},
                timeout=min(self.timeout, 5.0),
            )
        except Exception:
            # Servers may respond 404/405 or already have dropped the session.
            pass

    def initialize(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        init_params = params or {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "home-assistant-antigravity-plugin", "version": "1.0.0"},
        }
        self.session_id = ""
        status, resp_headers, text = self._post(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": init_params,
            }
        )
        if status >= 300:
            raise RuntimeError(
                f"MCP initialize failed: {_describe_http_status(status, self.endpoint, text, self.token)}"
            )
        if status in (202, 204):
            raise RuntimeError(f"MCP initialize returned HTTP {status} with no JSON-RPC result")
        parsed = parse_mcp_payload(text, request_id=req_id)
        if not parsed:
            raise RuntimeError("MCP initialize returned an empty response body")
        if "error" in parsed:
            raise RuntimeError(
                f"MCP initialize error: {redact_secret(json.dumps(parsed['error']), self.token)}"
            )
        result = parsed.get("result")
        if not isinstance(result, dict):
            raise RuntimeError("MCP initialize returned a non-object result")

        raw_sid = resp_headers.get("mcp-session-id", "")
        self.session_id = validate_session_id(raw_sid)
        self.server_info = result

        notif_status, _, notif_text = self._post(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        if notif_status >= 300:
            raise RuntimeError(
                "MCP notifications/initialized failed: "
                f"{_describe_http_status(notif_status, self.endpoint, notif_text, self.token)}"
            )
        return self.server_info

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        status, resp_headers, text = self._post(payload)
        if status >= 300:
            raise RuntimeError(
                f"MCP {method} failed: {_describe_http_status(status, self.endpoint, text, self.token)}"
            )
        if status in (202, 204):
            raise RuntimeError(f"MCP {method} returned HTTP {status} with no JSON-RPC result")
        parsed = parse_mcp_payload(text, request_id=req_id)
        if not parsed:
            raise RuntimeError(f"MCP {method} returned an empty response body")
        if "error" in parsed:
            raise RuntimeError(
                f"MCP {method} error: {redact_secret(json.dumps(parsed['error']), self.token)}"
            )
        if "result" not in parsed:
            raise RuntimeError(f"MCP {method} response missing result and error")
        raw_sid = resp_headers.get("mcp-session-id", "")
        if raw_sid:
            self.session_id = validate_session_id(raw_sid)
        result = parsed["result"]
        if not isinstance(result, dict):
            return {"value": result}
        return result

    def _list_paginated(self, method: str, item_key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        for _ in range(MAX_PAGINATION_PAGES):
            params = {"cursor": cursor} if cursor else {}
            res = self.request(method, params)
            batch = res.get(item_key, [])
            if isinstance(batch, list):
                items.extend(item for item in batch if isinstance(item, dict))
            next_cursor = res.get("nextCursor")
            if next_cursor is None or next_cursor == "":
                return items
            if not isinstance(next_cursor, str):
                raise RuntimeError(f"MCP {method} returned a non-string nextCursor")
            if next_cursor in seen_cursors:
                raise RuntimeError(f"MCP {method} returned a duplicate pagination cursor")
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        raise RuntimeError(f"MCP {method} exceeded maximum pagination depth ({MAX_PAGINATION_PAGES})")

    def list_tools(self) -> list[dict[str, Any]]:
        return self._list_paginated("tools/list", "tools")

    def list_resources(self) -> list[dict[str, Any]]:
        return self._list_paginated("resources/list", "resources")

    def list_prompts(self) -> list[dict[str, Any]]:
        return self._list_paginated("prompts/list", "prompts")


def format_annotation_flags(ann: dict[str, Any] | None) -> str:
    if not ann or not isinstance(ann, dict):
        return ""
    flags = []
    if ann.get("readOnlyHint"):
        flags.append("read-only")
    if ann.get("destructiveHint"):
        flags.append("destructive")
    if ann.get("idempotentHint"):
        flags.append("idempotent")
    if ann.get("openWorldHint"):
        flags.append("open-world")
    return f" [{', '.join(flags)}]" if flags else ""


def read_text_input(inline: str | None, file_path: str | None, max_bytes: int = MAX_INPUT_BYTES) -> str | None:
    if inline is not None and file_path is not None:
        raise ValueError("Provide either inline input or file flag, not both")
    if file_path is not None:
        if file_path == "-":
            raw = sys.stdin.buffer.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(f"Standard input exceeded maximum allowed size ({max_bytes} bytes)")
            return raw.decode("utf-8-sig")
        return _read_bounded_file_text(file_path, max_bytes, "Input file")
    return inline


def read_json_input(inline: str | None, file_path: str | None, default_value=None):
    raw = read_text_input(inline, file_path)
    if raw is None:
        return default_value
    stripped = raw.lstrip("\ufeff").strip()
    if not stripped:
        return default_value
    return json.loads(stripped)


def _prepare_session(args: argparse.Namespace) -> tuple[str, Credentials, ssl.SSLContext | None]:
    allow_http = bool(args.allow_insecure_http or is_truthy(os.environ.get("HA_ALLOW_INSECURE_HTTP")))
    base_url = validate_base_url(args.url, allow_insecure_http=allow_http)
    args.timeout = _resolve_timeout(args.timeout)
    creds = get_credentials(
        mtls_cert_file=args.mtls_cert_file,
        mtls_key_file=args.mtls_key_file,
        ca_bundle=args.ca_bundle,
    )
    if base_url.startswith("http://") and creds.auth_mode == "mtls+bearer":
        raise ValueError("mTLS requires an https:// URL (cannot present client certificates over plain http://)")
    ctx: ssl.SSLContext | None = None
    if base_url.startswith("https://"):
        ctx = build_ssl_context(creds)
        setattr(ctx, "_ha_is_mtls", creds.auth_mode == "mtls+bearer")
    return base_url, creds, ctx


def _env_presence() -> dict[str, bool]:
    return {
        name: bool(os.environ.get(name, "").strip())
        for name in (
            "HA_URL",
            "HA_TOKEN",
            "HA_MTLS_CERT",
            "HA_MTLS_KEY",
            "HA_MTLS_CERT_FILE",
            "HA_MTLS_KEY_FILE",
            "HA_CA_BUNDLE",
        )
    }


def cmd_check(args: argparse.Namespace) -> int:
    base_url, creds, ctx = _prepare_session(args)
    api_url = f"{base_url}/api/"
    api_status, _, api_body = http_request(ctx, creds.token, "GET", api_url, timeout=args.timeout)
    if api_status != 200:
        raise RuntimeError(_describe_http_status(api_status, api_url, api_body, creds.token))

    with McpClient(ctx, creds.token, base_url, args.timeout) as client:
        init_res = client.initialize()
        tools = client.list_tools()

    rest_data: Any
    cleaned_api_body = api_body.lstrip("\ufeff")
    try:
        rest_data = (
            json.loads(cleaned_api_body)
            if cleaned_api_body.strip().startswith("{")
            else cleaned_api_body.strip()
        )
    except json.JSONDecodeError:
        rest_data = cleaned_api_body.strip()

    out = {
        "ok": True,
        "url": base_url,
        "auth_mode": creds.auth_mode,
        "custom_ca": bool(creds.ca_pem),
        "env": _env_presence(),
        "rest_api": rest_data,
        "mcp": {
            "protocolVersion": init_res.get("protocolVersion"),
            "serverInfo": init_res.get("serverInfo"),
            "toolCount": len(tools),
        },
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    base_url, creds, ctx = _prepare_session(args)
    with McpClient(ctx, creds.token, base_url, args.timeout) as client:
        client.initialize()
        tools = client.list_tools()

    if args.filter:
        needle = args.filter.lower()
        tools = [
            t
            for t in tools
            if needle in (t.get("name") or "").lower()
            or needle in (t.get("description") or "").lower()
            or needle in (t.get("title") or "").lower()
        ]

    if args.json:
        print(json.dumps(tools, indent=2))
        return 0

    for t in tools:
        flags = format_annotation_flags(t.get("annotations"))
        desc = (t.get("description") or "").strip().splitlines()
        summary = desc[0] if desc else ""
        if len(summary) > 120:
            summary = summary[:117] + "..."
        print(f"{t.get('name') or ''}{flags}: {summary}")
    return 0


def cmd_describe(args: argparse.Namespace) -> int:
    base_url, creds, ctx = _prepare_session(args)
    with McpClient(ctx, creds.token, base_url, args.timeout) as client:
        client.initialize()
        tools = client.list_tools()

    for t in tools:
        if t.get("name") == args.tool_name:
            print(json.dumps(t, indent=2))
            return 0

    needle = args.tool_name.lower()
    suggestions = [
        str(t.get("name"))
        for t in tools
        if needle in (t.get("name") or "").lower()
    ][:10]
    msg = f"Tool '{args.tool_name}' not found."
    if suggestions:
        msg += f" Similar tools: {', '.join(suggestions)}"
    print(msg, file=sys.stderr)
    return 1


def _emit_call_output(text: str, is_err: bool, token: str) -> int:
    if is_err:
        print(redact_secret(text, token), file=sys.stderr)
        return 1
    print(text)
    return 0


def cmd_call(args: argparse.Namespace) -> int:
    arguments = read_json_input(args.json_args, args.args_file, default_value={})
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object")

    base_url, creds, ctx = _prepare_session(args)
    with McpClient(ctx, creds.token, base_url, args.timeout) as client:
        client.initialize()
        res = client.request("tools/call", {"name": args.tool_name, "arguments": arguments})

    is_err = bool(res.get("isError"))
    if args.raw:
        return _emit_call_output(json.dumps(res, indent=2), is_err, creds.token)

    content = res.get("content")
    if isinstance(content, list) and content:
        out_parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                out_parts.append(item["text"])
            else:
                out_parts.append(json.dumps(item, indent=2))
        return _emit_call_output("\n".join(out_parts), is_err, creds.token)

    if "structuredContent" in res:
        return _emit_call_output(json.dumps(res["structuredContent"], indent=2), is_err, creds.token)

    return _emit_call_output(json.dumps(res, indent=2), is_err, creds.token)


def cmd_resource(args: argparse.Namespace) -> int:
    base_url, creds, ctx = _prepare_session(args)
    with McpClient(ctx, creds.token, base_url, args.timeout) as client:
        client.initialize()
        if args.list:
            print(json.dumps(client.list_resources(), indent=2))
            return 0
        uri = args.uri
        if not uri:
            available = client.list_resources()
            uris = {item.get("uri") for item in available if isinstance(item, dict)}
            if DEFAULT_CONTEXT_RESOURCE in uris:
                uri = DEFAULT_CONTEXT_RESOURCE
            else:
                print(json.dumps(available, indent=2))
                return 0
        res = client.request("resources/read", {"uri": uri})

    contents = res.get("contents")
    if not isinstance(contents, list) or not contents:
        print(json.dumps(res, indent=2))
        return 0
    for item in contents:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            print(item["text"])
        else:
            print(json.dumps(item, indent=2))
    return 0


def cmd_prompt(args: argparse.Namespace) -> int:
    base_url, creds, ctx = _prepare_session(args)
    with McpClient(ctx, creds.token, base_url, args.timeout) as client:
        client.initialize()
        if args.list:
            print(json.dumps(client.list_prompts(), indent=2))
            return 0
        name = args.name
        if not name:
            available = client.list_prompts()
            names = {item.get("name") for item in available if isinstance(item, dict)}
            if DEFAULT_OVERVIEW_PROMPT in names:
                name = DEFAULT_OVERVIEW_PROMPT
            else:
                print(json.dumps(available, indent=2))
                return 0
        res = client.request("prompts/get", {"name": name})

    messages = res.get("messages")
    if not isinstance(messages, list) or not messages:
        print(json.dumps(res, indent=2))
        return 0
    for msg in messages:
        content = msg.get("content", {}) if isinstance(msg, dict) else {}
        if isinstance(content, dict) and isinstance(content.get("text"), str):
            print(content["text"])
        else:
            print(json.dumps(msg, indent=2))
    return 0


def cmd_rest(args: argparse.Namespace) -> int:
    method = args.method.upper()
    if method not in _VALID_METHODS:
        raise ValueError(
            f"Unsupported HTTP method '{args.method}'. Expected one of: {', '.join(sorted(_VALID_METHODS))}"
        )
    path = validate_rest_path(args.path)

    raw_str = read_text_input(args.json_body, args.body_file)
    raw_body: bytes | None = None
    headers: dict[str, str] = {}
    if raw_str is not None and raw_str.lstrip("\ufeff").strip() != "":
        cleaned_body = raw_str.lstrip("\ufeff")
        content_type = args.content_type or "application/json"
        if content_type.split(";", 1)[0].strip().lower() == "application/json":
            try:
                json.loads(cleaned_body)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"REST request body is not valid JSON (use --content-type to send non-JSON): {exc}"
                ) from exc
        raw_body = cleaned_body.encode("utf-8")
        headers["Content-Type"] = content_type

    base_url, creds, ctx = _prepare_session(args)
    url = f"{base_url}{path}"
    status, _, text = http_request(
        ctx, creds.token, method, url, body=raw_body, headers=headers, timeout=args.timeout
    )

    if status >= 300:
        print(_describe_http_status(status, url, text, creds.token), file=sys.stderr)
        return 1

    if not text:
        return 0
    cleaned_text = text.lstrip("\ufeff")
    if cleaned_text.strip().startswith(("{", "[")):
        try:
            print(json.dumps(json.loads(cleaned_text), indent=2))
            return 0
        except json.JSONDecodeError:
            pass
    print(text)
    return 0


def _resolve_timeout(cli_timeout: float | None) -> float:
    if cli_timeout is not None:
        return validate_timeout(cli_timeout)
    raw = os.environ.get("HA_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_TIMEOUT
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise ValueError(f"HA_TIMEOUT must be a positive finite number (got {raw!r})") from exc
    return validate_timeout(parsed)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Home Assistant MCP & REST CLI (supports HTTPS/Bearer and optional mTLS)"
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("HA_URL") or None,
        help="Home Assistant base URL (defaults to HA_URL env var, e.g. https://home.example.com)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=f"HTTP timeout in seconds (default: HA_TIMEOUT env or {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--mtls-cert-file",
        default=None,
        help="Path to PEM client certificate for optional mTLS (overrides HA_MTLS_CERT_FILE)",
    )
    parser.add_argument(
        "--mtls-key-file",
        default=None,
        help="Path to PEM client private key for optional mTLS (overrides HA_MTLS_KEY_FILE)",
    )
    parser.add_argument(
        "--ca-bundle",
        default=None,
        help="Path or inline/base64 PEM custom CA bundle (overrides HA_CA_BUNDLE)",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Explicitly allow plain http:// URLs on trusted local networks (or set HA_ALLOW_INSECURE_HTTP=true)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Verify configuration, TLS/mTLS, REST API, and MCP")
    p_check.set_defaults(func=cmd_check)

    p_tools = sub.add_parser("tools", help="List available MCP tools")
    p_tools.add_argument("--filter", help="Case-insensitive substring filter")
    p_tools.add_argument("--json", action="store_true", help="Output raw JSON schemas")
    p_tools.set_defaults(func=cmd_tools)

    p_desc = sub.add_parser("describe", help="Show full JSON schema for an MCP tool")
    p_desc.add_argument("tool_name", help="Exact MCP tool name")
    p_desc.set_defaults(func=cmd_describe)

    p_call = sub.add_parser("call", help="Invoke an MCP tool")
    p_call.add_argument("tool_name", help="Exact MCP tool name")
    p_call.add_argument("json_args", nargs="?", default=None, help="JSON object arguments")
    p_call.add_argument(
        "--args-file", default=None, help="Read JSON arguments from file (or - for stdin)"
    )
    p_call.add_argument("--raw", action="store_true", help="Print raw MCP result JSON")
    p_call.set_defaults(func=cmd_call)

    p_res = sub.add_parser(
        "resource",
        help=(
            f"List or read MCP resources (with no URI, reads '{DEFAULT_CONTEXT_RESOURCE}' "
            "if available, otherwise lists resources)"
        ),
    )
    p_res.add_argument("uri", nargs="?", default=None, help="Resource URI to read")
    p_res.add_argument("--list", action="store_true", help="List available resources")
    p_res.set_defaults(func=cmd_resource)

    p_prm = sub.add_parser(
        "prompt",
        help=(
            f"List or fetch MCP prompts (with no name, fetches '{DEFAULT_OVERVIEW_PROMPT}' "
            "if available, otherwise lists prompts)"
        ),
    )
    p_prm.add_argument("name", nargs="?", default=None, help="Prompt name to fetch")
    p_prm.add_argument("--list", action="store_true", help="List available prompts")
    p_prm.set_defaults(func=cmd_prompt)

    p_rest = sub.add_parser("rest", help="Call Home Assistant REST API under /api")
    p_rest.add_argument("method", help="HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)")
    p_rest.add_argument("path", help="API path under /api, e.g. /api/states/sun.sun")
    p_rest.add_argument("json_body", nargs="?", default=None, help="Optional JSON body")
    p_rest.add_argument(
        "--body-file", default=None, help="Read request body from file (or - for stdin)"
    )
    p_rest.add_argument(
        "--content-type",
        default=None,
        help="Content-Type header for non-empty request body (default: application/json)",
    )
    p_rest.set_defaults(func=cmd_rest)

    return parser


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        token = os.environ.get("HA_TOKEN", "").strip()
        print(f"Error: {redact_secret(str(exc), token)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
