---
trigger: model_decision
description: Apply when querying, controlling, diagnosing, or configuring a Home Assistant instance via MCP or REST.
---

# Home Assistant Safety & Transport Rules

Follow these rules whenever interacting with a Home Assistant instance:

1. **Prefer the attached MCP server first.** When the plugin's `home-assistant` MCP server tools are available in the session, use them directly. Use the `home-assistant` skill CLI (`skills/home-assistant/scripts/ha_mcp.py`) when mutual TLS (mTLS), a custom CA bundle, explicit local HTTP, Remote Agent `HA_*` environment variables, or raw REST API endpoints (`/api/...`) are required.
2. **Fetch live state before answering.** Never guess device states, sensor readings, lock status, thermostat setpoints, or automation states. Read current state via live MCP tools, resources, or `GET /api/states/<entity_id>`.
3. **Discover exact targets before acting.** Use search tools or live context to verify exact entity IDs, friendly names, areas, and available services before sending control or configuration calls.
4. **Confirm high-impact or destructive actions.** Before acting, verify the exact target and ask for explicit user confirmation when the request is ambiguous or involves physical security or destructive changes, including:
   - Locking or unlocking doors (`lock.*`), arming or disarming alarms (`alarm_control_panel.*`), or opening/closing garage doors, gates, or entry covers (`cover.*`).
   - Deleting or removing entities, areas, floors, labels, or config entries (`config__remove_*`, `config__delete_*`), or renaming/disabling entities or devices.
   - Starting or submitting repair fix flows (`repairs__start_fix_flow`, `repairs__configure_fix_flow`).
   - Editing core settings or energy dashboard preferences (`config__update_core_config`, `energy__update_preferences`).
   - Reloading integrations or issuing broad/multi-entity `homeassistant__call_action` or REST `POST /api/services/...` calls.
5. **Protect credentials at all times.** Never print, echo, log, commit, or write `HA_TOKEN`, `HA_MTLS_CERT`, `HA_MTLS_KEY`, private keys, or client certificates into workspace files, artifacts, or chat messages. Never ask users to paste secrets directly into chat.
