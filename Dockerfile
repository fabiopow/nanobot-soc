FROM python:3.12-slim

LABEL maintainer="fabiopow"
LABEL description="Nanobot SOC - AI-Powered Security Operations Center"

WORKDIR /opt/nanobot

# Variabili d'ambiente per Python
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/nanobot

# Installa dipendenze di sistema CRITICHE per Scapy, GeoIP e script bash
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    curl \
    jq \
    iproute2 \
    net-tools \
    tcpdump \
    iputils-ping \
    cron \
    libpcap0.8 \
    git \
    libmaxminddb0 \
    sqlite3 \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copia e installa le dipendenze Python
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir numpy==1.26.4 scipy==1.13.1 scikit-learn==1.5.2 pandas==2.2.3 joblib==1.4.2 && \
    pip install --no-cache-dir -r requirements.txt pyflakes && \
    printf '#!/bin/sh\nexec python3 -m pyflakes "$@"\n' > /usr/local/bin/pyflakes3 && \
    chmod +x /usr/local/bin/pyflakes3

# Copia il codice
COPY . .

# Crea directory necessarie
RUN mkdir -p /opt/nanobot/data /opt/nanobot/logs /var/log/suricata

# Healthcheck per la web app
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://127.0.0.1:8000/api/health || exit 1

# Setup per il container CRON (richiede root)
RUN git config --global --add safe.directory /opt/nanobot
COPY nanobot.crontab /etc/cron.d/nanobot-cron
RUN chmod 0644 /etc/cron.d/nanobot-cron && \
    crontab /etc/cron.d/nanobot-cron

# Crea directory log PRIMA di diventare utente non-root
RUN mkdir -p /var/log/nanobot && \
    mkdir -p /var/run/nanobot && \
    chown -R nanobot:nanobot /var/log/nanobot 2>/dev/null || true && \
    chown -R nanobot:nanobot /var/run/nanobot 2>/dev/null || true

# Crea utente non-root per sicurezza
RUN useradd -m -s /bin/bash nanobot 2>/dev/null || true && \
    chown -R nanobot:nanobot /opt/nanobot && \
    chown -R nanobot:nanobot /var/log/suricata 2>/dev/null || true && \
    chown -R nanobot:nanobot /var/log/nanobot && \
    chown -R nanobot:nanobot /var/run/nanobot

# Esegui come utente non-root
USER nanobot

# Default command (sovrascritto da docker-compose)
CMD ["python3", "-u", "web/app.py"]
