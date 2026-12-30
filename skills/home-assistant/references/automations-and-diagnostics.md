# Automations, Scripts, Scenes, Search & Diagnostics

Reference summary of common Home Assistant MCP tools for discovery, automation inspection, long-term statistics, repairs, logs, and execution traces. Run `python3 scripts/ha_mcp.py describe <tool_name>` to inspect exact live schemas.

## Search & Discovery

- **`search__search`** *(read-only)* — Case-insensitive search across entities, devices, areas, floors, labels, automations, scripts, and scenes.
  - Parameters: `query` (string, required), `type` (optional: `entity`, `device`, `area`, `floor`, `label`, `automation`, `script`, `scene`), `offset` (integer, requires `type`), `include_disabled` (boolean, default `false`).

## Automations, Blueprints, Scenes & Scripts

- **`automation__list_automations`** *(read-only)* — Lists up to 50 automations sorted by name (`offset` for pagination), including state (`on`, `off`, `unavailable`), last triggered time, area, category, and labels.
- **`automation__get_config`** *(read-only)* — Returns triggers, conditions, actions, or blueprint inputs for `entity_id` (e.g. `automation.evening_lights`).
- **`script__list_scripts`** *(read-only)* — Lists up to 50 scripts sorted by name (`offset` for pagination).
- **`script__get_config`** *(read-only)* — Returns fields, sequence, or blueprint inputs for `entity_id` (e.g. `script.bedtime_routine`).
- **`scene__list_scenes`** *(read-only)* — Lists up to 50 scenes sorted by name (`offset` for pagination).
- **`scene__get_config`** *(read-only)* — Returns entity target states for a UI/YAML scene (`entity_id`, e.g. `scene.movie_time`).
- **`blueprint__list_blueprints`** *(read-only)* — Lists installed blueprints (optional `domain`: `automation` or `script`).
- **`blueprint__get_blueprint`** *(read-only)* — Returns raw blueprint YAML for `domain` and `path`.

## Traces

- **`trace__list_traces`** *(read-only)* — Lists recent stored runs for an automation or script (`entity_id`, newest first; Home Assistant stores 5 runs by default).
- **`trace__get_trace`** *(read-only)* — Returns step-by-step execution trace, errors, and changed variables for a `trace_id` (e.g. `automation:3f2a`).

## History & Statistics

- **`history__search_statistics`** *(read-only)* — Searches long-term statistics (up to 20 per call). Filter by `query`, `unit_class` (e.g. `temperature`, `energy`, `power`), `statistic_type` (`sum` or `mean`), and `offset`.
- **`history__get_history`** *(read-only)* — Returns CSV aggregated long-term statistics for `statistic_ids` (array, required, e.g. `["sensor.outside_temperature"]`), optional `start_time` / `end_time` (ISO 8601), and `period` (`5minute`, `hour`, `day`, `week`, `month`).

## System Health, Logs & Repairs

- **`system_health__get_system_info`** *(read-only)* — Returns Home Assistant installation type, time zone, Core/Frontend/Python/OS/Supervisor versions.
- **`system_log__get_entries`** *(read-only)* — Inspects in-memory `warning`, `error`, and `critical` entries. Optional filters: `level`, `logger`, `limit` (`1`–`50`, default `25`), `include_traceback` (boolean).
- **`system_log__get_logs`** *(read-only)* — Reads full merged logs including `debug` and `info` over a time window (`source`, `start_time`, `end_time`, `level`, `contains`, `limit` up to `500`).
- **`repairs__get_issues`** *(read-only)* — Lists active repair issues (`domain`, `severity`, `include_ignored`).
- **`repairs__start_fix_flow`** *(destructive)* — Starts a repair fix flow for a fixable issue (`domain`, `issue_id`). **Confirm with the user first.**
- **`repairs__configure_fix_flow`** *(destructive)* — Inspects, submits `user_input`, selects `next_step_id`, or aborts (`abort: true`) an in-progress repair flow (`flow_id`). **Confirm with the user before submitting changes.**

## Quick CLI Examples

```bash
# Search for temperature sensors
python3 scripts/ha_mcp.py call search__search '{"query": "temperature", "type": "entity"}'

# Fetch recent error log entries with tracebacks
python3 scripts/ha_mcp.py call system_log__get_entries '{"level": "error", "limit": 10, "include_traceback": true}'

# Read 24h hourly outside temperature history
python3 scripts/ha_mcp.py call history__get_history '{"statistic_ids": ["sensor.outside_temperature"], "period": "hour"}'
```
