# Firulais — Zero-Trust AI Browser Add-on for Home Assistant OS

> *Your loyal Home Assistant browser agent that fetches the web for you — and lets you take the wheel from your phone whenever MFA or a CAPTCHA shows up.*

**Firulais** turns any Home Assistant OS (HAOS) host (e.g., an 8 GB ThinkCentre/NUC) into a **sovereign, zero-open-ports, interactive cloud browser** for AI agents (LF Hub, MCP servers, n8n, custom bots, Claude/Gemini workflows).

## Highlights

- **Single HAOS Add-on, Zero Open Ports:** No ports exposed to LAN/WAN by default (`ports: { 8787/tcp: null }`). Expose cleanly via your existing **Cloudflared** HAOS add-on.
- **Token-Efficient AI Control (`/v1/*`):** Pruned Accessibility Tree snapshots with short refs (`[e1]`, `[e2]`), `domDigest` anti-drift verification, and JPEG screenshots with red bounding-box highlights + automatic password blur.
- **Live Human Takeover (`/ws/live`):** Powered by single-process **KasmVNC** (`127.0.0.1:6900`) behind an authenticated WebSocket proxy with server-side `viewOnly` locking while the agent is operating.
- **Dual Authentication Modes:**
  - `cloudflare_access`: Verifies `Cf-Access-Jwt-Assertion` (RS256 against your Cloudflare Access JWKS + `AUD`). Ideal for Cloudflare Workers Same-Origin passthrough.
  - `bearer_token`: Constant-time (`timingSafeEqual`) Bearer token for generic self-hosted setups.
- **Hardened Against SSRF & OOM:**
  - Double Anti-SSRF barrier (Chromium `--host-resolver-rules` + Playwright `context.route` DNS pre-resolution on every redirect) blocking LAN, HAOS Supervisor (`172.30.32.0/23`), AdGuard, `.local`, and IPv4-mapped IPv6.
  - Designed for 8 GB HAOS hosts: `--disable-dev-shm-usage`, 1 active context, cgroup RAM admission gate (`max_ram_mb`), and **auto-sleep** dropping RSS to `< 80 MB` when idle.
- **Isolated Persistent Profiles:** Default `ephemeral` contexts in `/tmp` (auto-deleted), or `persistent` workstream profiles in `/data/profiles/<slug>` so you only log in once.

## Quick Start (Home Assistant OS)

1. In Home Assistant: **Settings → Add-ons → Add-on Store → ⋮ (top right) → Repositories**.
2. Add your repository URL (or copy `firulais/` into `/addons/firulais/` for local testing).
3. Install **Firulais**, configure `auth_mode` + credentials in the **Configuration** tab, and start it.
4. In your **Cloudflared** HAOS add-on, map your private hostname (e.g. `browser-origin.yourdomain.com`) to `http://local-firulais:8787` (or the add-on's internal slug hostname) behind a Cloudflare Access **Service Auth** policy.

## API Overview (`:8787`)

| Endpoint | Purpose |
| :--- | :--- |
| `GET /health` | Minimal liveness probe (`{ ok: true }`) |
| `GET /v1/health` | Authenticated RAM/cgroup, Xvnc state, pressure level & active session |
| `POST /v1/sessions` | Create `ephemeral` or `persistent` (`profileSlug`) session |
| `GET /v1/sessions/:id/snapshot` | Pruned Accessibility Tree (`[eN]`) + `refs` metadata + `domDigest` |
| `POST /v1/sessions/:id/act` | `navigate`, `click`, `fill`, `insertText` (2FA bridge), `press`, `select`, `scroll` |
| `GET /v1/sessions/:id/screenshot?highlight=e14` | Annotated JPEG with bounding box & blurred password fields |
| `POST /v1/sessions/:id/pause` / `resume` | Pause agent mutations for HITL/takeover & persist profile state |
| `POST /v1/sessions/:id/oauth-capture` & `/consume` | Arm & single-use consume loopback `http://127.0.0.1:<port>/...` OAuth callbacks (zero localhost socket opened) |
| `GET /v1/profiles` & `DELETE /v1/profiles/:slug` | List or purge persistent workstream cookie profiles |
| `WS /ws/live?sid=<id>&viewOnly=<0|1>` | Authenticated KasmVNC WebSocket bridge with server-side `viewOnly` lock |

## Running Tests Locally

```bash
cd firulais/rootfs/opt/firulais
npm install --ignore-scripts
npm test
```

## License

MIT
