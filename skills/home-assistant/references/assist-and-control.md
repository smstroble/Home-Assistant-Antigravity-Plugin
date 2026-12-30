# Assist & Device Control Tools

Reference summary of common Home Assistant MCP tools exposed by the built-in MCP Server and Assist LLM APIs. Exact availability and schemas vary by Home Assistant Core version and which integrations or Assist entities are exposed — run `python3 scripts/ha_mcp.py describe <tool_name>` to verify live schemas before calling.

## Live Context & Time

- **`homeassistant__GetLiveContext`** *(read-only)* — Returns real-time states for exposed devices, sensors, and entities.
  - Optional filters: `name` (string), `domain` (string or string array, e.g. `["light", "switch"]`), `area` (string).
  - Always call this (or read `homeassistant://assist/context-snapshot`) before answering current-state questions or performing conditional actions.
- **`llm__GetDateTime`** *(read-only)* — Returns the Home Assistant instance's current local date and time. No parameters.

## Voice Broadcasts

- **`assist_satellite__broadcast`** — Announces a message through voice assistant satellites.
  - Parameters: `message` (string, required), `area` (string, optional), `floor` (string, optional).

## Generic Intents

- **`intent__HassTurnOn`** — Turns on, opens, presses, or locks a target entity/device (`name`, `area`, `floor`, `domain`, `device_class`).
- **`intent__HassTurnOff`** — Turns off, closes, or unlocks a target entity/device (`name`, `area`, `floor`, `domain`, `device_class`).
- **`intent__HassSetPosition`** — Sets position (`0`–`100`) on covers, blinds, curtains, shades, shutters, valves, or dampers (`position` required; optional `name`, `area`, `floor`, `domain`, `device_class`).
- **`intent__HassStopMoving`** — Stops a moving cover or actuator (`name`, `area`, `floor`, `domain`, `device_class`).
- **`intent__HassCancelAllTimers`** — Cancels active timers (optional `area`).

> **Safety:** Always verify the target entity and confirm with the user before locking or unlocking doors, or opening/closing garage doors, gates, or entry covers via `intent__HassTurnOn`, `intent__HassTurnOff`, or `intent__HassSetPosition`.

## Lighting

- **`light__HassLightSet`** — Adjusts brightness (`0`–`100`), color name (`color`), or color temperature (`temperature`) on matching lights (`name`, `area`, `floor`, `domain`).

## Climate, Fans & Humidifiers

- **`climate__HassClimateSetTemperature`** — Sets target thermostat temperature (`temperature` number required; optional `name`, `area`, `floor`).
- **`fan__HassFanSetSpeed`** — Sets fan speed percentage `0`–`100` (`percentage` integer required; optional `name`, `area`, `floor`, `domain`).
- **`humidifier__HassHumidifierMode`** — Sets humidifier operating mode (`name` required, `mode` required).
- **`humidifier__HassHumidifierSetpoint`** — Sets target humidity percentage `0`–`100` (`name` required, `humidity` integer required).

## Media Players

- **`media_player__HassMediaPause`** / **`media_player__HassMediaUnpause`** — Pause or resume playback.
- **`media_player__HassMediaNext`** / **`media_player__HassMediaPrevious`** — Skip to next or previous item.
- **`media_player__HassMediaPlayerMute`** / **`media_player__HassMediaPlayerUnmute`** — Mute or unmute output (optional `is_volume_muted`).
- **`media_player__HassSetVolume`** — Set absolute volume percentage `0`–`100` (`volume_level` integer required).
- **`media_player__HassSetVolumeRelative`** — Adjust volume (`volume_step`: `"up"`, `"down"`, or integer `-100` to `100`).

All media tools accept optional `name`, `area`, `floor`, and (where supported) `domain` / `device_class` (`tv`, `speaker`, `receiver`, `projector`).

## To-Do Lists

- **`todo__get_items`** *(read-only)* — Reads items from an exposed to-do list.
  - Parameters: `todo_list` (string, required — exact friendly name returned by the instance's live schema, e.g. `"Shopping List"`), `status` (`"needs_action"`, `"completed"`, or `"all"`, default `"needs_action"`).
- **`todo__HassListAddItem`** — Adds an item (`name` list title required, `item` string required).
- **`todo__HassListCompleteItem`** — Marks an item completed (`name` required, `item` required).
- **`todo__HassListRemoveItem`** — Removes one or more matching items (`name` required, `item` required).

## Quick CLI Examples

```bash
# Check currently exposed lights
python3 scripts/ha_mcp.py call homeassistant__GetLiveContext '{"domain": "light"}'

# Dim a generic light to 40%
python3 scripts/ha_mcp.py call light__HassLightSet '{"name": "Floor Lamp", "brightness": 40}'

# Read items from a shopping list (replace with your list's live name)
python3 scripts/ha_mcp.py call todo__get_items '{"todo_list": "Shopping List", "status": "needs_action"}'
```
