#!/bin/bash
# Pulizia beaconing logs più vecchi di 30 giorni
# Eseguito settimanalmente via cron

LOG_DIR="/opt/nanobot/logs/beaconing_events"
RETENTION_DAYS=30

if [ -d "$LOG_DIR" ]; then
    COUNT_BEFORE=$(find "$LOG_DIR" -name "beaconing_*.json" | wc -l)
    find "$LOG_DIR" -name "beaconing_*.json" -mtime +$RETENTION_DAYS -delete
    COUNT_AFTER=$(find "$LOG_DIR" -name "beaconing_*.json" | wc -l)
    DELETED=$((COUNT_BEFORE - COUNT_AFTER))
    echo "[$(date)] Beaconing logs cleanup: $DELETED file rimossi (retention: $RETENTION_DAYS giorni)"
else
    echo "[$(date)] Directory $LOG_DIR non esiste"
fi
