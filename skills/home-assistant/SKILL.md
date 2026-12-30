---
name: home-assistant
description: >-
  Connect to, query, control, diagnose, and configure a user's Home Assistant
  instance via MCP and REST API, supporting standard HTTPS/Bearer auth and
  optional mutual TLS (mTLS) or custom CA bundles. Use when checking live smart
  home device or sensor states, controlling lights, climate, fans, covers,
  media players, locks, or to-do lists, inspecting automations, scripts,
  scenes, traces, logs, or repair issues, or managing configuration.
license: MIT
compatibility: >-
  Requires Python 3.10+ (standard library only) and network access to a Home
  Assistant instance with the MCP Server integration enabled (2025.2+).
---

# Home Assistant

Operate any user-configured Home Assistant instance over standard HTTPS/Bearer authentication or optional mutual TLS (mTLS) and custom CA bundles.

## 1. Choose the Transport

1. **Prefer the plugin's native `home-assistant` MCP server first.** When MCP tools are already connected in your session, call them directly without invoking the CLI.
2. **Use `scripts/ha_mcp.py` when:**
   - The instance requires **mTLS client certificates** or a **private/custom CA bundle**.
   - You are in a **Remote Agent / headless environment** where `HA_URL`, `HA_TOKEN`, and optional `HA_MTLS_*` variables are exported.
   - You need direct **Home Assistant REST API** endpoints (`/api/...`) not wrapped by MCP tools.
   - You explicitly opt into plain `http://` on a trusted local network (`--allow-insecure-http` or `HA_ALLOW_INSECURE_HTTP=true`).

## 2. Credentials & Missing-Secret Handling

Required environment variables:
- `HA_URL`: Base URL of your Home Assistant instance (for example, `https://home.example.com`).
- `HA_TOKEN`: Home Assistant Long-Lived Access Token (Profile > Security > Long-Lived Access Tokens).

Optional TLS / mTLS environment variables:
- `HA_MTLS_CERT` and `HA_MTLS_KEY`: Client certificate and matching private key (raw PEM, base64 PEM, `\n`-escaped PEM, or space-flattened PEM).
- `HA_MTLS_CERT_FILE` and `HA_MTLS_KEY_FILE`: File paths to PEM certificate and key (alternative to inline env vars; do not mix inline and file for the same item).
- `HA_CA_BUNDLE`: Path or inline/base64 PEM custom CA certificate bundle.
- `HA_ALLOW_INSECURE_HTTP`: Set to `true` only to permit plain `http://` on a trusted local network.

Verify credential presence without printing any secret values:

```bash
python3 -c 'import os; print({k: bool(os.environ.get(k,"").strip()) for k in ("HA_URL","HA_TOKEN","HA_MTLS_CERT","HA_MTLS_KEY","HA_MTLS_CERT_FILE","HA_MTLS_KEY_FILE","HA_CA_BUNDLE")})'
```

If required credentials are missing:
- **NEVER** ask the user to paste tokens, client certificates, or private keys into chat.
- Explain which environment variables are needed (or direct local users to configure the plugin variables in **Plugins > Installed**).
- In remote environments, use the host environment's secure credential-prompt mechanism for the missing variable(s) rather than asking for secrets in chat.
- Never print, echo, log, or commit secret values into files or artifacts.

## 3. CLI Quick Reference

Run `python3 scripts/ha_mcp.py` from this skill directory (or pass its full path; use `python` on Windows if `python3` is unavailable). Global flags appear before the subcommand:

- `--url <base_url>` (overrides `HA_URL`)
- `--timeout <seconds>` (default `HA_TIMEOUT` env or `20`)
- `--mtls-cert-file <path>` / `--mtls-key-file <path>`
- `--ca-bundle <path_or_pem>`
- `--allow-insecure-http`

| Subcommand | Purpose | Example |
| --- | --- | --- |
| `check` | Verify config, TLS/mTLS, `GET /api/`, MCP `initialize`, and tool count | `python3 scripts/ha_mcp.py check` |
| `tools [--filter <str>] [--json]` | List live MCP tools (optionally filtered) | `python3 scripts/ha_mcp.py tools --filter light` |
| `describe <tool_name>` | Print full JSON schema and annotations for one MCP tool | `python3 scripts/ha_mcp.py describe homeassistant__GetLiveContext` |
| `call <tool_name> [json_args] [--args-file <path\|->] [--raw]` | Invoke an MCP tool | `python3 scripts/ha_mcp.py call search__search '{"query": "living room"}'` |
| `resource [uri] [--list]` | List resources, read `uri`, or default to `homeassistant://assist/context-snapshot` (falls back to list) | `python3 scripts/ha_mcp.py resource --list` |
| `prompt [name] [--list]` | List prompts, fetch `name`, or default to `"Merged LLM API"` (falls back to list) | `python3 scripts/ha_mcp.py prompt --list` |
| `rest <METHOD> <PATH> [json_body] [--body-file <path\|->]` | Direct authenticated REST call under `/api` | `python3 scripts/ha_mcp.py rest GET /api/states/sun.sun` |

Verify connectivity first after configuring credentials:

```bash
python3 scripts/ha_mcp.py check
```

## 4. Reference Guides (Read On Demand)

| Guide | Contents |
| --- | --- |
| [references/assist-and-control.md](references/assist-and-control.md) | Live context, date/time, voice broadcasts, lights, climate, fans, humidifiers, covers, media players, and to-do lists |
| [references/automations-and-diagnostics.md](references/automations-and-diagnostics.md) | Automations, blueprints, scripts, scenes, search, history/statistics, repairs, system health, logs, and traces |
| [references/config-and-rest.md](references/config-and-rest.md) | Config entries/flows, area/floor/label/entity/device settings, energy, templates, generic service actions, and direct REST endpoints |
| [references/mtls-and-auth.md](references/mtls-and-auth.md) | HTTPS/Nabu Casa, mTLS (Cloudflare/nginx), custom CA bundles, optional stdio MCP bridge, and troubleshooting |

Always confirm live tool schemas with `tools` and `describe` when working against a new Home Assistant Core version.

## 5. Operational & Safety Guidance

- **Fetch live state first:** Never guess current device states, temperatures, lock status, or sensor values.
- **Discover before acting:** Verify exact entity IDs, names, and areas using `search__search` or `homeassistant__GetLiveContext` before controlling devices.
- **Confirm high-impact or destructive actions:** Always confirm with the user before unlocking/locking doors, arming/disarming alarms, operating garage doors or gates, removing/deleting entities/areas/floors/labels, changing core or energy config, reloading integrations, or calling broad `homeassistant__call_action` / `POST /api/services/...` actions.
- **No workspace clutter:** Keep any temporary JSON payloads in `/tmp/` or pass them via stdin (`--args-file -` / `--body-file -`).
