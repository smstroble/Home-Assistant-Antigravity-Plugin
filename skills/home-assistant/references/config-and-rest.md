# Configuration, Energy, Templates, Actions & REST API

Reference summary of configuration/management MCP tools and direct Home Assistant REST API endpoints. Run `python3 scripts/ha_mcp.py describe <tool_name>` to verify exact live schemas before calling.

## Core Config & Integrations

- **`config__get_core_config`** *(read-only)* — Home name, coordinates/elevation/radius, time zone, country, currency, language, unit system, and internal/external URLs.
- **`config__update_core_config`** — Updates core configuration fields. **Confirm with the user first.**
- **`config__get_config_entries`** *(read-only)* — Lists installed integrations/helpers (`domain`, `status`: `loaded`, `error`, `not_loaded`), entry IDs, errors, and flow capabilities.
- **`config__reload_config_entry`** — Reloads a config entry by `entry_id`. **Confirm with the user first.**
- **`config__search_integrations`** *(read-only)* — Searches the catalog of available integrations/helpers (`query`, `category`, `offset`).
- **`config__get_flows_in_progress`** *(read-only)* — Lists pending discovery or reauthentication flows (optional `domain`).
- **`config__start_flow`** — Starts a `config`, `options`, `reconfigure`, or `subentry` flow.
- **`config__configure_flow`** — Inspects, submits `user_input`, selects `next_step_id`, or aborts (`abort: true`) a flow by `flow_id`.

## Registries (Entities, Devices, Areas, Floors & Labels)

| Resource | Read | Create | Update | Remove / Delete |
| --- | --- | --- | --- | --- |
| Entities | `config__get_entity_settings` | — | `config__update_entity_settings` | `config__remove_entity` *(destructive)* |
| Devices | `config__get_device_settings` | — | `config__update_device_settings` | — |
| Areas | `config__get_area_settings` | `config__create_area` | `config__update_area_settings` | `config__delete_area` *(destructive)* |
| Floors | `config__get_floor_settings` | `config__create_floor` | `config__update_floor_settings` | `config__delete_floor` *(destructive)* |
| Labels | `config__get_label_settings` | `config__create_label` | `config__update_label_settings` | `config__delete_label` *(destructive)* |

**Safety:** Always confirm with the user before calling `config__remove_*` or `config__delete_*`, disabling devices/entities, or renaming `entity_id` (renaming does not automatically update referencing automations or scripts).

## Energy Dashboard

- **`energy__get_preferences`** *(read-only)* — Reads grid, solar, battery, gas, water, home, and per-device consumption sources.
- **`energy__update_preferences`** *(destructive)* — Replaces each supplied list wholesale. Always fetch current preferences first and send complete lists. **Confirm with the user first.**

## Templates & Generic Service Actions

- **`homeassistant__render_template`** *(read-only)* — Renders a Jinja2 template against live Home Assistant state (`template` string).
- **`homeassistant__search_actions`** *(read-only)* — Searches available service actions (domains/services) and schemas.
- **`homeassistant__call_action`** — Invokes an arbitrary Home Assistant service action. **Verify target entity IDs and confirm high-impact or broad calls with the user first.**

## Direct Home Assistant REST API (`rest` subcommand)

Use `python3 scripts/ha_mcp.py rest <METHOD> <PATH>` for endpoints under `/api` that are not wrapped by MCP tools:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/` | `GET` | Health check (`{"message": "API running."}`) |
| `/api/config` | `GET` | Core configuration JSON |
| `/api/states` | `GET` | All entity states (can be large) |
| `/api/states/<entity_id>` | `GET` | Single entity state and attributes |
| `/api/services` | `GET` | All registered services and field schemas |
| `/api/error_log` | `GET` | Raw Core error log text |
| `/api/template` | `POST` | Render Jinja2 template (`{"template": "..."}`) |
| `/api/services/<domain>/<service>` | `POST` | Call a service (requires confirmation for high-impact actions) |

```bash
# Check a single entity state
python3 scripts/ha_mcp.py rest GET /api/states/sun.sun

# Render a Jinja2 template via REST from stdin (avoids shell-quoting issues)
python3 scripts/ha_mcp.py rest POST /api/template --body-file - <<'EOF'
{"template": "{{ states('sun.sun') }}"}
EOF
```
