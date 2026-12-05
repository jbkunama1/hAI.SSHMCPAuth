# Syntax: Dockerfile for the SSHMCPAuth gateway container (auth proxy + embedded SSH MCP core + admin + Telegram bot)

FROM node:22-alpine

# Arbeitsverzeichnis im Container
WORKDIR /usr/src/app

# SSH-Bibliothek fuer den eingebetteten Core (pure JavaScript, major 1 gepinnt)
RUN npm install --omit=dev --no-audit --no-fund ssh2@^1

# Auth-Proxy, Core, Admin-Server, Admin-UI, Telegram-Bot und Einstiegspunkt ins Image kopieren
COPY auth/auth-proxy.js ./auth-proxy.js
COPY auth/ssh-core.js ./ssh-core.js
COPY auth/admin-server.js ./admin-server.js
COPY auth/admin-ui.html ./admin-ui.html
COPY auth/telegram-bot.js ./telegram-bot.js
COPY auth/start.js ./start.js
COPY auth/manage-aliases.mjs ./manage-aliases.mjs

# Alias-Registrierung liegt auf dem /data-Volume (docker-compose mountet ./data dorthin).
# Echte Zugangsdaten gehoeren NICHT ins Image; ohne Mount startet der Proxy mit leerer Registry.
RUN mkdir -p /data

# Standard-Umgebungsvariablen (können zur Laufzeit überschrieben werden)
# TARGET_* gelten nur mit SSHMCP_EMBEDDED_CORE=0; sonst setzt start.js sie auf den eingebetteten Core.
ENV SSHMCP_EMBEDDED_CORE=1 \
    SSHMCP_CORE_PORT=8000 \
    SSHMCP_TARGET_HOST=127.0.0.1 \
    SSHMCP_TARGET_PORT=8000 \
    SSHMCP_LISTEN_PORT=8822 \
    SSHMCP_ADMIN_PORT=8825 \
    SSHMCP_ADMIN_PASSWORD="" \
    SSHMCP_ALIASES_FILE=/data/ssh_aliases.json

# API-Key wird NICHT ins Image gebacken, sondern zur Laufzeit per Env gesetzt:
#   SSHMCP_API_KEY="DEIN_STARKER_API_KEY"
# Optionaler Telegram-Admin-Bot (aus, solange SSHMCP_TELEGRAM_TOKEN leer ist):
#   SSHMCP_TELEGRAM_TOKEN, SSHMCP_TELEGRAM_ADMIN_IDS

# Liveness-Check: unauthentifizierter /health-Endpunkt des Proxys (BusyBox-wget)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${SSHMCP_LISTEN_PORT}/health" || exit 1

# Startkommando: Core + Proxy + Admin-Server (+ Telegram-Bot, falls konfiguriert)
CMD ["node", "./start.js"]
