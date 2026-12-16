ARG BUILD_FROM=mcr.microsoft.com/playwright:v1.66.0-noble
FROM ${BUILD_FROM}

ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    dumb-init \
    jq \
    curl \
    ca-certificates \
    openbox \
    xauth \
    ssl-cert \
    fonts-noto-color-emoji \
  && ARCH="${TARGETARCH:-amd64}" \
  && curl -fsSL -o /tmp/kasmvnc.deb \
    "https://github.com/kasmtech/KasmVNC/releases/download/v1.3.3/kasmvncserver_noble_1.3.3_${ARCH}.deb" \
  && apt-get install -y --no-install-recommends /tmp/kasmvnc.deb \
  && rm -rf /tmp/kasmvnc.deb /var/lib/apt/lists/* \
  && useradd -m -u 10001 -s /bin/bash firulais \
  && usermod -a -G ssl-cert firulais

COPY rootfs/ /
COPY icon.png /opt/firulais/assets/firulais-icon.png
COPY run.sh /run.sh

RUN chmod +x /run.sh \
  && cd /opt/firulais \
  && npm ci --omit=dev \
  && chown -R firulais:firulais /opt/firulais

LABEL org.opencontainers.image.title="Firulais Browser" \
      org.opencontainers.image.description="Zero-Trust always-cloud AI & human-in-the-loop browser (Docker & Home Assistant OS)" \
      org.opencontainers.image.source="https://github.com/TheDarkySide/firulais-browser" \
      org.opencontainers.image.licenses="MIT"

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8787}/health" >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/dumb-init", "--", "/run.sh"]
