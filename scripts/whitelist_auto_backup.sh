#!/bin/bash
# ============================================================
# Nanobot SOC - Backup Automatico Whitelist
# Esegue backup giornaliero e pulizia backup vecchi (>30 giorni)
# ============================================================

BACKUP_DIR="/opt/nanobot/backups/whitelist"
EXPORT_CMD="python3 /opt/nanobot/modules/whitelist_backup.py backup"
LOG_FILE="/opt/nanobot/logs/whitelist_backup.log"
RETENTION_DAYS=30

# Crea directory se non esiste
mkdir -p "$BACKUP_DIR"
mkdir -p "$(dirname $LOG_FILE)"

# Log
echo "========================================" >> "$LOG_FILE"
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Avvio backup whitelist" >> "$LOG_FILE"

# Esegui backup
cd /opt/nanobot
$EXPORT_CMD >> "$LOG_FILE" 2>&1

if [ $? -eq 0 ]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ✅ Backup completato con successo" >> "$LOG_FILE"
else
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ❌ Errore durante il backup" >> "$LOG_FILE"
fi

# Pulizia backup vecchi (> RETENTION_DAYS giorni)
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Pulizia backup più vecchi di $RETENTION_DAYS giorni" >> "$LOG_FILE"
find "$BACKUP_DIR" -name "whitelist_backup_*.json" -mtime +$RETENTION_DAYS -delete >> "$LOG_FILE" 2>&1

# Conta backup rimanenti
BACKUP_COUNT=$(ls -1 "$BACKUP_DIR"/whitelist_backup_*.json 2>/dev/null | wc -l)
echo "[$(date '+%Y-%m-%d %H:%M:%S')] 📦 Backup totali: $BACKUP_COUNT" >> "$LOG_FILE"
echo "========================================" >> "$LOG_FILE"

exit 0
