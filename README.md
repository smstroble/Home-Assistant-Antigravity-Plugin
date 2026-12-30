<p align="center">
  <img src="assets/logo.svg" alt="Smart Home Automation Control icon" width="128" height="128" />
</p>

<h1 align="center">Home Assistant</h1>

<p align="center">
  Control smart home devices, inspect sensors, debug automations, and manage any Home Assistant instance from <strong>Google Antigravity</strong> via MCP and REST — supporting both standard HTTPS/Bearer authentication and optional mutual TLS (mTLS).
</p>

---

## Features

- **Native Streamable HTTP MCP (`mcp_config.json`):** Connect directly to any HTTPS Home Assistant instance running the built-in MCP Server integration (`/api/mcp`) with a Long-Lived Access Token. Works across Antigravity App, CLI, IDE, and Remote Agents.
- **Zero-Dependency Companion CLI (`skills/home-assistant/scripts/ha_mcp.py`):** Python 3.10+ stdlib-only client supporting standard HTTPS/Bearer, optional **mTLS client certificates** (raw PEM, base64 PEM, `\n`-escaped PEM, or file paths), optional **custom/private CA bundles**, and direct Home Assistant **REST API** (`/api/...`) calls.
- **Optional Local stdio MCP Bridge (`scripts/ha_mcp_stdio.py`):** Expose an mTLS- or private-CA-protected Home Assistant instance as native MCP tools on a local workstation using `examples/mcp_config.mtls.json`.
- **Safety Guardrails (`rules/home-assistant-safety.md`):** Instructs the agent to fetch live state before answering, discover exact entity IDs before acting, confirm high-impact/destructive operations (locks, alarms, covers/gates, deletions, core/energy config), and protect credentials.
- **Hardened Transport by Default:** Enforces TLS 1.2+ with certificate and hostname verification, refuses silent redirects (preventing `Authorization` header leaks), caps response sizes, redacts bearer tokens from errors, requires explicit opt-in for plain `http://`, and removes ephemeral `0600` PEM temp files before any network call.

## Prerequisites

- **Home Assistant Core 2025.2+** with the built-in **Model Context Protocol Server** integration enabled (**Settings > Devices & Services > Add Integration > Model Context Protocol Server**).
- A **Long-Lived Access Token** (**Profile > Security > Long-Lived Access Tokens**).
- **Python 3.10+** (only required for the companion CLI, optional stdio bridge, and validation/test scripts — zero external packages needed).

## Quick Start (Standard HTTPS + Bearer Token)

### Antigravity App

1. Install **Home Assistant** from the Marketplace (or install locally via `agy plugin install ./Home-Assistant-Antigravity-Plugin`).
2. Open **Plugins > Installed > Home Assistant** and configure the two prompted variables:
   - **`HA_HOST`**: Your Home Assistant hostname (and optional `:port`) **without** `https://` or a trailing slash — for example, `home.example.com` or `home.example.com:8123`.
   - **`HA_TOKEN`**: Your Home Assistant Long-Lived Access Token (stored securely as a secret).
3. Enable the plugin. The `home-assistant` MCP server connects to `https://${HA_HOST}/api/mcp` with `Authorization: Bearer ${HA_TOKEN}`.

### Antigravity CLI

```bash
# Install from GitHub or a local clone
agy plugin install https://github.com/smstroble/Home-Assistant-Antigravity-Plugin

# Enable and fill in HA_HOST and HA_TOKEN when prompted (or configure in /plugin)
agy plugin enable home-assistant
```

## Optional: mTLS or Private CA Setup

If your Home Assistant instance sits behind Cloudflare mTLS, nginx/Caddy client certificate authentication, or a private/self-signed Certificate Authority, standard HTTP MCP configs cannot present client certificates. You have two options:

### Option 1: Companion CLI (`skills/home-assistant/scripts/ha_mcp.py`)

Export your connection details and run `check` to verify REST + MCP connectivity:

```bash
export HA_URL="https://home.example.com"
export HA_TOKEN="<your-long-lived-access-token>"

# Optional mTLS (use file paths OR inline/base64 PEM env vars)
export HA_MTLS_CERT_FILE="/path/to/client.crt"
export HA_MTLS_KEY_FILE="/path/to/client.key"
# Alternative inline/base64 env vars:
# export HA_MTLS_CERT="<pem-or-base64-pem>"
# export HA_MTLS_KEY="<pem-or-base64-pem>"

# Optional private/custom CA bundle (path or inline/base64 PEM)
# export HA_CA_BUNDLE="/path/to/root-ca.pem"

python3 skills/home-assistant/scripts/ha_mcp.py check
```

### Option 2: Local stdio MCP Bridge

Copy [`examples/mcp_config.mtls.json`](examples/mcp_config.mtls.json) into your local MCP configuration (`~/.gemini/config/mcp_config.json`; never commit populated configs with real credentials) and adjust as needed:

- Replace `${PLUGIN_ROOT}` with the absolute path to this plugin directory when installing outside a plugin bundle.
- In global `~/.gemini/config/mcp_config.json`, replace `${HA_*}` placeholders with concrete values (or omit `"variables"` and rely on inherited environment variables) — interactive `"variables"` prompting applies to plugin-bundled `mcp_config.json` files.
- On Windows, use `"command": "python"` if `python3` is not on `PATH`.
- For **private-CA-only** setups, add `HA_CA_BUNDLE` to both `env` and `variables` and remove the `HA_MTLS_*` entries.
- To load certs from disk instead of inline env vars, replace `HA_MTLS_CERT`/`HA_MTLS_KEY` with `HA_MTLS_CERT_FILE`/`HA_MTLS_KEY_FILE` in **both** `env` and `variables`.

See [`skills/home-assistant/references/mtls-and-auth.md`](skills/home-assistant/references/mtls-and-auth.md) for full details and troubleshooting.

## CLI & REST Usage Examples

```bash
# Verify configuration, TLS/mTLS, REST /api/, and MCP tool count
python3 skills/home-assistant/scripts/ha_mcp.py check

# List live MCP tools (filtered)
python3 skills/home-assistant/scripts/ha_mcp.py tools --filter light

# Inspect a tool's live JSON schema
python3 skills/home-assistant/scripts/ha_mcp.py describe homeassistant__GetLiveContext

# Fetch live state for lights
python3 skills/home-assistant/scripts/ha_mcp.py call homeassistant__GetLiveContext '{"domain": "light"}'

# Render a Jinja2 template via stdin
python3 skills/home-assistant/scripts/ha_mcp.py call homeassistant__render_template --args-file - <<'EOF'
{"template": "{{ states('sun.sun') }}"}
EOF

# List MCP resources or prompts
python3 skills/home-assistant/scripts/ha_mcp.py resource --list
python3 skills/home-assistant/scripts/ha_mcp.py prompt --list

# Direct authenticated REST API call under /api
python3 skills/home-assistant/scripts/ha_mcp.py rest GET /api/states/sun.sun
```

## Example Prompts

- *"Show which lights and switches are currently on across my home"*
- *"List recent Home Assistant system log errors and active repair issues"*
- *"Inspect my automations and trace the most recent run of any failing one"*

## Repository Structure

```text
.
├── plugin.json                              # Antigravity plugin manifest
├── mcp_config.json                          # Default HTTPS/Bearer Streamable HTTP MCP config
├── assets/
│   └── logo.svg                             # 128×128 static SVG logo (light/dark legible)
├── examples/
│   └── mcp_config.mtls.json                 # Template for optional mTLS stdio MCP bridge
├── rules/
│   └── home-assistant-safety.md             # model_decision safety & transport guardrails
├── scripts/
│   ├── ha_mcp_stdio.py                      # Optional stdio-to-HTTP MCP bridge (mTLS/CA)
│   └── validate_plugin.py                   # Offline plugin manifest & hygiene validator
├── skills/
│   └── home-assistant/
│       ├── SKILL.md                         # Progressive-disclosure skill entrypoint
│       ├── scripts/
│       │   └── ha_mcp.py                    # Zero-dependency MCP & REST CLI
│       └── references/
│           ├── assist-and-control.md
│           ├── automations-and-diagnostics.md
│           ├── config-and-rest.md
│           └── mtls-and-auth.md
└── tests/
    ├── test_ha_mcp.py                       # Unit + live HTTPS/mTLS integration tests
    ├── test_ha_mcp_stdio.py                 # End-to-end stdio bridge tests
    └── test_plugin_validation.py            # Plugin manifest, SVG, and hygiene tests
```

## Security & Safety Notes

- **Least privilege:** The agent has the same permissions as the user account owning `HA_TOKEN`. Consider using a dedicated non-admin Home Assistant user for read-mostly workflows.
- **No secret persistence:** `ha_mcp.py` writes PEM material to atomic `0600` files inside an ephemeral `0700` temp directory, loads them into an in-memory `SSLContext`, and deletes the directory immediately before opening any socket.
- **No plaintext defaults:** Plain `http://` is rejected unless `--allow-insecure-http` or `HA_ALLOW_INSECURE_HTTP=true` is explicitly set.
- **Confirmation for physical security & destructive actions:** The bundled rule instructs agents to confirm before acting on locks, alarms, garage doors/gates, deletions, core/energy configuration, integration reloads, or broad service calls.

## Validation & Testing

```bash
# Offline plugin structure & manifest check
python3 scripts/validate_plugin.py .

# Official Antigravity CLI validator (when installed)
agy plugin validate --strict .

# Automated unit & local HTTPS/mTLS integration tests (requires openssl + pytest)
pytest -v
```

## License

[MIT](LICENSE) © 2026 smstroble

---

*This is an independent community plugin and is not affiliated with, endorsed by, or sponsored by the Open Home Foundation / Home Assistant or Google.*