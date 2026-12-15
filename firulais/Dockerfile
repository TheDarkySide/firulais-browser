ARG BUILD_FROM=mcr.microsoft.com/playwright:v1.66.0-noble
FROM ${BUILD_FROM}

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
  && curl -fsSL -o /tmp/kasmvnc.deb \
    "https://github.com/kasmtech/KasmVNC/releases/download/v1.3.3/kasmvncserver_noble_1.3.3_amd64.deb" \
  && apt-get install -y --no-install-recommends /tmp/kasmvnc.deb \
  && rm -rf /tmp/kasmvnc.deb /var/lib/apt/lists/* \
  && useradd -m -u 10001 -s /bin/bash firulais \
  && usermod -a -G ssl-cert firulais

COPY rootfs/ /
COPY run.sh /run.sh

RUN chmod +x /run.sh \
  && cd /opt/firulais \
  && npm ci --omit=dev \
  && chown -R firulais:firulais /opt/firulais

EXPOSE 8787

ENTRYPOINT ["/usr/bin/dumb-init", "--", "/run.sh"]
