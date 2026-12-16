<p align="center">
  <img src="firulais/logo.png" alt="Firulais Browser" width="160" />
</p>

<h1 align="center">Firulais Browser</h1>

<p align="center">
  <strong>Zero-Trust Always-Cloud AI & Human-in-the-Loop Browser — Docker & Home Assistant OS</strong><br/>
  <em>Your loyal browser agent that fetches the web for you — and lets you take the wheel from your phone whenever MFA, OAuth, or a CAPTCHA shows up.</em>
</p>

**Firulais Browser** runs identically as a **standalone Docker container** (Docker Compose, Coolify, Portainer, Proxmox, Unraid, VPS) AND as a **Home Assistant OS (HAOS) Add-on** from the exact same image — zero drift, zero open ports, built for low-RAM hosts (8 GB ThinkCentre/NUC/VPS).

## Highlights

- **Single Image, Dual Distribution (Docker + HAOS):** One codebase and one CI build publishes both `ghcr.io/thedarkyside/firulais-browser` (generic Docker) and `ghcr.io/thedarkyside/firulais-amd64` (Home Assistant OS Add-on).
- **Token-Efficient AI Control (`/v1/*`):**
  - Cross-origin multi-iframe Accessibility Tree snapshots (`[e1]`, `[e2]`), `domDigest` anti-drift verification, and **semantic snapshot diffs** (`+/-/~`) saving 60–80% tokens.
  - **Pre-click hit-test (`<20 ms`):** detects `disabled` buttons or covering overlays/cookie banners immediately (`409 ELEMENT_DISABLED` / `ELEMENT_OCCLUDED`) instead of hanging 10 s.
  - **Reader Mode Markdown (`GET /v1/sessions/:id/read`)** and **Atomic `batch` actions (`POST /v1/sessions/:id/batch`)**.
  - Auto-handling for JS dialogs (`alert`/`confirm`/`beforeunload`), popup tab auto-switching, WebAuthn/Passkey modal deadlock prevention, and anti-automation hygiene.
- **Live Mobile/Desktop Human Takeover (`/ws/live`):**
  - Ultra-low-latency **CDP Screencast (`mode=cdp`)** with live Mobile (`390×844` + real touch/zoom-to-fit emulation) ↔ Desktop (`1280×800`) switching, plus **KasmVNC (`mode=rfb`)** fallback and server-side `viewOnly` lock.
- **Zero-Trust Auth & Hardened Security:**
  - Dual auth: `cloudflare_access` (RS256 JWKS + `AUD`) or `bearer_token` (constant-time `timingSafeEqual`).
  - Double Anti-SSRF barrier blocking LAN, HAOS Supervisor (`172.30.32.0/23`), `.local`, and DNS rebinding — plus **single-use OAuth Loopback Capture** (`http://127.0.0.1:<port>/...`) without opening local sockets.
  - **Auto-sleep & Profile Cache Pruner:** drops idle RAM to `<80 MB` and prunes regenerable Chromium cache directories (`Cache`, `Code Cache`, `GPUCache`, `ShaderCache`) while preserving cookies and storage intact.

---

## Quick Start 1 — Generic Docker / VPS / Coolify / Portainer

```bash
git clone https://github.com/TheDarkySide/firulais-browser.git
cd firulais-browser
cp .env.example .env
# Edit .env and set a strong BEARER_TOKEN (or AUTH_MODE=cloudflare_access)
docker compose up -d
```

Verify health:

```bash
curl http://127.0.0.1:8787/health
```

---

## Quick Start 2 — Home Assistant OS Add-on

1. In Home Assistant: **Settings → Apps / Add-ons → Add-on Store → ⋮ (top right) → Repositories**.
2. Add `https://github.com/TheDarkySide/firulais-browser`.
3. Install **Firulais Browser**, configure `auth_mode` + credentials in **Configuration**, and start it.
4. Expose privately via your **Cloudflared** add-on (no open ports) behind a Cloudflare Access **Service Auth** policy.

---

## API Overview (`:8787`)

| Endpoint | Purpose |
| :--- | :--- |
| `GET /health` | Minimal liveness probe (`{ ok: true }`) |
| `GET /v1/health` | Authenticated RAM/cgroup, Xvnc state, pressure level & active session |
| `POST /v1/sessions` | Create `ephemeral` or `persistent` (`profileSlug`) session |
| `GET /v1/sessions/:id/snapshot` | Multi-iframe Accessibility Tree (`[eN]`) + semantic `diff` + `recentDialogs` |
| `GET /v1/sessions/:id/read` | Clean Reader-Mode Markdown (`SEC-1` scrubbed) |
| `POST /v1/sessions/:id/act` | `navigate`, `click` (with pre-click hit-test), `fill`, `insertText`, `press`, `select`, `scroll` |
| `POST /v1/sessions/:id/batch` | Atomic multi-step sequence (up to 10 steps + `wait`) returning post-batch snapshot & diff |
| `GET /v1/sessions/:id/screenshot?highlight=e14` | Annotated JPEG with bounding box & blurred password fields |
| `POST /v1/sessions/:id/viewport` | Live Mobile (`390×844` with CDP mobile emulation) ↔ Desktop (`1280×800`) resize |
| `POST /v1/sessions/:id/pause` / `resume` | Pause agent mutations for HITL/takeover & persist profile state |
| `POST /v1/sessions/:id/oauth-capture` & `/consume` | Arm & single-use consume loopback OAuth callbacks remotely |
| `GET /v1/profiles` & `DELETE /v1/profiles/:slug` | List or purge persistent workstream cookie profiles |
| `WS /ws/live?sid=<id>&mode=cdp&viewOnly=<0|1>` | Live CDP screencast + touch/keyboard input (or `mode=rfb` KasmVNC bridge) |

## Running Tests Locally

```bash
cd firulais/rootfs/opt/firulais
npm install --ignore-scripts
npm test
```

## License

MIT
