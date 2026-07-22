#!/bin/bash
[ -f /opt/nanobot/config/secrets.env ] && source /opt/nanobot/config/secrets.env

LOG="/opt/nanobot/logs/elastic_cron.log"

echo "$(date '+%Y-%m-%d %H:%M:%S') [health_check] Avvio controllo..." >> "$LOG"

USER="elastic"
PASS="${ELASTIC_PASS}"
ES="https://localhost:9200"

STATUS=$(curl -sk -u "$USER:$PASS" "$ES/_cluster/health" | jq -r '.status')

echo "$(date '+%Y-%m-%d %H:%M:%S') [health_check] Stato Elastic: $STATUS" >> "$LOG"

if [[ "$STATUS" == "red" ]]; then
    curl -s -X POST "https://api.telegram.org/bot<YOUR_BOT>/sendMessage" \
        -d chat_id="<YOUR_CHAT_ID>" \
        -d text="⚠️ Elastic è in stato RED!" >/dev/null 2>&1
fi
