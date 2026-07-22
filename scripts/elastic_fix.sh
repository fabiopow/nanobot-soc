[ -f /opt/nanobot/config/secrets.env ] && source /opt/nanobot/config/secrets.env
[ -f /opt/nanobot/config/secrets.env ] && source /opt/nanobot/config/secrets.env
#!/bin/bash

LOG="/opt/nanobot/logs/elastic_cron.log"

echo "$(date '+%Y-%m-%d %H:%M:%S') [elastic_fix] Avvio fix repliche..." >> "$LOG"

USER="elastic"
PASS="${ELASTIC_PASS}"
ES="https://localhost:9200"

# Forza replica=0 su tutti gli indici
curl -k -u "$USER:$PASS" -XPUT "$ES/_all/_settings" \
  -H "Content-Type: application/json" \
  -d '{"index":{"number_of_replicas":0}}' >/dev/null 2>&1

echo "$(date '+%Y-%m-%d %H:%M:%S') [elastic_fix] Completato." >> "$LOG"
