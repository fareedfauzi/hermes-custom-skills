---
name: discord-server-administration
description: "Use when managing Discord servers. Discover, act, verify."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos]
metadata:
  hermes:
    tags: [discord, administration, channels, roles, connectors]
---

# Discord Server Administration

## When to Use

Use this skill for Discord server changes such as creating or organizing channels, managing roles, and other administrative writes. It applies when the task needs both Discord structure discovery and a verified external state change.

## Core workflow

1. **Resolve the guild and current structure before writing.** Use the Discord administration read tools to list guilds, channels, categories, or roles. Match targets by name, then carry forward their IDs; never guess a category or role ID.
2. **Check for an existing target.** Before creating a channel, inspect the destination category for a same-name channel so retries do not create duplicates.
3. **Discover the write tool by capability.** Search for the exact operation (for example, `discord create text channel category`) and load its schema. Discord read/admin tools and hosted write connectors may be separate surfaces.
4. **Submit an explicit write payload.** For channel creation, set the guild, channel name, channel type, parent category ID, and relevant flags explicitly rather than relying on provider defaults.
5. **Handle connector authorization as a resumable gate.** If the write returns `CONNECTION_REQUIRED`, initiate the hosted connector authorization once, give the user the authorization URL, and stop. After the user confirms completion, check connector status before retrying; do not start a second authorization flow.
6. **Handle Discord permission failures at the bot role.** If Discord returns `403` / `Missing Permissions`, identify the managed role belonging to the write connector and ask the user to grant only the permission required for the operation (for channel creation, `Manage Channels`). Retry only after the user confirms the role change.
7. **Verify every external write by reading back the exact object.** Fetch the created channel by returned ID and confirm its normalized name, type, guild ID, and parent category ID. A successful create response alone is not completion.
8. **Report only the verified result.** Keep the final message short: name the object created and its destination. Mention setup or permission details only if the task remains blocked.

## Pitfalls

- **Do not assume read access proves write access.** Different Discord tools can use different bot identities, so a bot that lists channels successfully may still lack permission to create them.
- **Do not treat Discord's lowercase normalization as a failure.** Text channel names are normalized (for example, `Threat-hunting` becomes `threat-hunting`); verify the resulting channel instead of retrying with capitalization variants.
- **Do not claim success before checking placement.** A channel can exist but be outside the requested category if `parent_id` was omitted or wrong.
- **Do not hardcode connector role names.** List roles and identify the connector's managed bot role, because installed connector names vary between servers.
