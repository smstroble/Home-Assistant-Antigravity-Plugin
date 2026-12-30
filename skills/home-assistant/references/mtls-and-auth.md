# Authentication, mTLS, Custom CAs & Troubleshooting

This plugin supports three common ways of securing a Home Assistant MCP endpoint (`/api/mcp`).

## 1. Standard HTTPS + Long-Lived Access Token

Best for:
- **Home Assistant Cloud (Nabu Casa)** remote URLs
- **Reverse proxies with public CA certificates** (Caddy, nginx, Traefik, Cloudflare Tunnel without mTLS)

Configure the plugin's built-in `mcp_config.json` variables in Antigravity:
- `HA_HOST`: hostname and optional `:port` without `https://` or trailing slash (e.g. `home.example.com` or `home.example.com:8123`)
- `HA_TOKEN`: Long-Lived Access Token from **Profile > Security > Long-Lived Access Tokens**

For the CLI (`scripts/ha_mcp.py`), export:

```bash
export HA_URL="https://home.example.com"
export HA_TOKEN="<your-long-lived-access-token>"
python3 scripts/ha_mcp.py check
```

## 2. Optional Mutual TLS (mTLS)

Best for instances protected by:
- **Cloudflare mTLS** (`cf.tls_client_auth.cert_verified` WAF rule)
- **Reverse proxies requiring client certificates** (nginx `ssl_verify_client on`, Caddy `client_auth`, Traefik `clientAuth`)

Because standard Streamable HTTP MCP configs cannot attach client TLS certificates, use either:

### Option A: Skill CLI (`scripts/ha_mcp.py`)

Provide the certificate and matching private key via **either** inline/base64 PEM environment variables **or** file paths (do not set both for the same credential):

```bash
# Using local PEM files
export HA_URL="https://home.example.com"
export HA_TOKEN="<your-long-lived-access-token>"
export HA_MTLS_CERT_FILE="/path/to/client.crt"
export HA_MTLS_KEY_FILE="/path/to/client.key"
python3 scripts/ha_mcp.py check
```

```bash
# Or using inline / base64-encoded / \n-escaped PEM env vars (ideal for headless/remote environments)
export HA_URL="https://home.example.com"
export HA_TOKEN="<your-long-lived-access-token>"
export HA_MTLS_CERT="<raw-or-base64-pem>"
export HA_MTLS_KEY="<raw-or-base64-pem>"
python3 scripts/ha_mcp.py check
```

How `ha_mcp.py` handles private keys safely:
1. Accepts raw PEM, base64-encoded PEM, `\n`-escaped PEM, or space-flattened PEM (including chained certs).
2. Writes temporary `0600` files inside a `0700` `TemporaryDirectory`.
3. Loads them into an in-memory `ssl.SSLContext` (`TLSv1.2+`, hostname and cert verification enforced).
4. Deletes the temporary directory **immediately before** making any network request.

### Option B: Optional Local stdio MCP Bridge (`scripts/ha_mcp_stdio.py`)

To expose an mTLS- or private-CA-protected Home Assistant instance as native Antigravity MCP tools on a local machine, copy `examples/mcp_config.mtls.json` into your local `~/.gemini/config/mcp_config.json` (never commit secrets!) and adjust:

- Replace `${PLUGIN_ROOT}` with the absolute path to this plugin directory when used outside a plugin bundle.
- In global `~/.gemini/config/mcp_config.json`, replace `${HA_*}` placeholders with concrete values (or omit `"variables"` and rely on inherited environment variables) — interactive `"variables"` prompting applies to plugin-bundled `mcp_config.json` files.
- On Windows, change `"command": "python3"` to `"command": "python"` if `python3` is unavailable.
- For **private-CA-only** setups, add `HA_CA_BUNDLE` to both `env` and `variables` and remove the `HA_MTLS_*` entries.
- To load certs from disk instead of inline env vars, replace `HA_MTLS_CERT`/`HA_MTLS_KEY` with `HA_MTLS_CERT_FILE`/`HA_MTLS_KEY_FILE` in **both** `env` and `variables` (leaving unused `${...}` placeholders in `env` will cause PEM parsing errors).

The stdio bridge reuses `ha_mcp.py`'s TLS/mTLS transport, keeps `stdout` strictly for JSON-RPC 2.0 messages, logs redacted diagnostics to `stderr`, automatically re-initializes once if Home Assistant restarts and invalidates `Mcp-Session-Id`, and sends a best-effort `DELETE /api/mcp` on shutdown.

## 3. Custom / Private CA Bundle

If your Home Assistant instance uses a local Certificate Authority (for example, Step-CA, mkcert, or a homelab CA) or self-signed certificate:

```bash
export HA_CA_BUNDLE="/path/to/root-ca.pem"   # or inline/base64 PEM
python3 scripts/ha_mcp.py check
```

Certificate verification and hostname matching always remain enabled (`ssl.CERT_REQUIRED`, `check_hostname = True`).

## 4. Plain HTTP on a Trusted Local Network

Plain `http://` is blocked by default so your `HA_TOKEN` is not sent unencrypted. Only on an isolated, trusted LAN, opt in explicitly:

```bash
python3 scripts/ha_mcp.py --url "http://homeassistant.local:8123" --allow-insecure-http check
```

(mTLS is rejected on plain `http://` URLs, and environment HTTP proxies are bypassed on opt-in plain `http://` requests so bearer tokens are not sent via an unexpected proxy.)

## 5. Troubleshooting

| Symptom | Likely Cause & Fix |
| --- | --- |
| `HTTP 401 Unauthorized` | Invalid, revoked, or mistyped `HA_TOKEN`. Regenerate a Long-Lived Access Token and ensure no trailing whitespace. |
| `HTTP 403 Forbidden` | Reverse proxy/WAF rejected the mTLS client cert, or access policy denied the request. Verify the client cert has not expired and matches the server CA. |
| `HTTP 404 Not Found` on `/api/mcp` | Home Assistant's **Model Context Protocol Server** integration is not enabled. Add it under **Settings > Devices & Services > Add Integration > Model Context Protocol Server**. |
| `TLS certificate verification failed` | Server uses a private CA or incomplete cert chain. Provide the CA bundle via `HA_CA_BUNDLE` / `--ca-bundle` or serve the full intermediate chain. |
| `TLS/mTLS handshake failed` | Client certificate and private key do not match, key is encrypted with a passphrase, or the server requires a client cert signed by a specific CA. |
| `Partial mTLS configuration` | Only cert or only key was supplied. Provide both `HA_MTLS_CERT` + `HA_MTLS_KEY` (or both `*_FILE` variants). |
| `3xx Redirect` error | `ha_mcp.py` intentionally refuses redirects so `Authorization` headers are never leaked. Point `HA_URL` directly at the final HTTPS origin. |
