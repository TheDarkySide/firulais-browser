# Firulais — Configuration Guide

## Options

- **`auth_mode`** (`cloudflare_access` | `bearer_token`):
  - `cloudflare_access`: Validates the `Cf-Access-Jwt-Assertion` RS256 JWT header against `cf_team_domain` + `cf_aud`. Recommended when exposing via Cloudflare Tunnel + Cloudflare Access Service Tokens.
  - `bearer_token`: Validates `Authorization: Bearer <token>` (or `?token=` on WebSocket upgrade) using constant-time comparison.
- **`cf_team_domain`**: Your Cloudflare Access team URL, e.g. `https://lfnetwork.cloudflareaccess.com`.
- **`cf_aud`**: The 64-char Application Audience (AUD) tag of your Cloudflare Access Service Auth application.
- **`bearer_token`**: Secret token (minimum 16 characters) when using `bearer_token` mode.
- **`max_ram_mb`** (default `1250`): Rejects new sessions with `503 MEMORY_PRESSURE` when container cgroup usage exceeds this limit.
- **`idle_sleep_sec`** (default `180`): Automatically shuts down Chromium & Xvnc after inactivity (never interrupts `paused_hitl` or active Live View clients).
- **`ephemeral_ttl_sec`** (default `900`): Maximum lifetime for ephemeral sessions.
