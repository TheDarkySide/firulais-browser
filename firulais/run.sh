#!/usr/bin/env bash
set -euo pipefail

OPTIONS_FILE="/data/options.json"
mkdir -p /data/profiles /tmp/firulais
chown -R firulais:firulais /data/profiles /tmp/firulais

if [[ -f "${OPTIONS_FILE}" ]]; then
  export AUTH_MODE="${AUTH_MODE:-$(jq -r '.auth_mode // "bearer_token"' "${OPTIONS_FILE}")}"
  export CF_TEAM_DOMAIN="${CF_TEAM_DOMAIN:-$(jq -r '.cf_team_domain // ""' "${OPTIONS_FILE}")}"
  export CF_AUD="${CF_AUD:-$(jq -r '.cf_aud // ""' "${OPTIONS_FILE}")}"
  export BEARER_TOKEN="${BEARER_TOKEN:-$(jq -r '.bearer_token // ""' "${OPTIONS_FILE}")}"
  export MAX_RAM_MB="${MAX_RAM_MB:-$(jq -r '.max_ram_mb // 1250' "${OPTIONS_FILE}")}"
  export IDLE_SLEEP_SEC="${IDLE_SLEEP_SEC:-$(jq -r '.idle_sleep_sec // 180' "${OPTIONS_FILE}")}"
  export EPHEMERAL_TTL_SEC="${EPHEMERAL_TTL_SEC:-$(jq -r '.ephemeral_ttl_sec // 900' "${OPTIONS_FILE}")}"
  export ENABLE_STANDALONE_UI="${ENABLE_STANDALONE_UI:-$(jq -r '.enable_standalone_ui // false' "${OPTIONS_FILE}")}"
fi

export AUTH_MODE="${AUTH_MODE:-bearer_token}"
export MAX_RAM_MB="${MAX_RAM_MB:-1250}"
export IDLE_SLEEP_SEC="${IDLE_SLEEP_SEC:-180}"
export EPHEMERAL_TTL_SEC="${EPHEMERAL_TTL_SEC:-900}"
export ENABLE_STANDALONE_UI="${ENABLE_STANDALONE_UI:-false}"

export PORT="${PORT:-8787}"
export XVNC_HOST="${XVNC_HOST:-127.0.0.1}"
export XVNC_PORT="${XVNC_PORT:-6900}"
export PROFILES_DIR="${PROFILES_DIR:-/data/profiles}"

# KasmVNC requires a dummy password entry even with -disableBasicAuth;
# external auth is enforced strictly by server.mjs (Cloudflare Access JWT or Bearer).
su - firulais -c 'mkdir -p ~/.vnc && printf "unused\nunused\n" | kasmvncpasswd -u firulais -wo >/dev/null 2>&1 || true'

# Drop privileges in-place via setpriv (no intermediate su child) so dumb-init forwards
# SIGTERM directly to Node and HAOS Supervisor sees a clean exit code 0.
cd /opt/firulais
exec setpriv --reuid=firulais --regid=firulais --init-groups --inh-caps=-all \
  env HOME=/home/firulais USER=firulais node /opt/firulais/src/server.mjs
