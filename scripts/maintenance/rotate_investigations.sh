#!/bin/bash
# Rotazione automatica dei report di auto-investigation
# Mantiene gli ultimi 30 giorni, elimina i precedenti.

REPORT_DIR="/opt/nanobot/data/investigations"
KEEP_DAYS=30

if [ ! -d "$REPORT_DIR" ]; then
    echo "❌ Cartella $REPORT_DIR non trovata."
    exit 1
fi

COUNT_BEFORE=$(ls -1 "$REPORT_DIR"/*.txt 2>/dev/null | wc -l)
find "$REPORT_DIR" -type f -mtime +$KEEP_DAYS -delete
COUNT_AFTER=$(ls -1 "$REPORT_DIR"/*.txt 2>/dev/null | wc -l)
DELETED=$((COUNT_BEFORE - COUNT_AFTER))

LOG_FILE="/var/log/nanobot_rotation.log"
echo "$(date): Rotation completed. Deleted $DELETED files. Remaining: $COUNT_AFTER" >> "$LOG_FILE"
