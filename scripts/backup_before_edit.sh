#!/bin/bash
# Script di backup automatico prima di modifiche critiche
# Uso: ./scripts/backup_before_edit.sh <file_path>

FILE_PATH="$1"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BASENAME=$(basename "$FILE_PATH")
DIRNAME=$(dirname "$FILE_PATH" | sed 's|/opt/nanobot/||' | tr '/' '_')

if [ ! -f "$FILE_PATH" ]; then
    echo "❌ File non trovato: $FILE_PATH"
    exit 1
fi

BACKUP_DIR="/opt/nanobot/backups/${DIRNAME}"
mkdir -p "$BACKUP_DIR"

BACKUP_FILE="${BACKUP_DIR}/${BASENAME}.backup_${TIMESTAMP}"
cp "$FILE_PATH" "$BACKUP_FILE"

echo "✅ Backup creato: $BACKUP_FILE"
echo "   Dimensione: $(du -h "$BACKUP_FILE" | cut -f1)"
echo "   Righe: $(wc -l < "$BACKUP_FILE")"

# Mantieni solo gli ultimi 5 backup per file
ls -t "${BACKUP_DIR}/${BASENAME}.backup_"* 2>/dev/null | tail -n +6 | xargs -r rm

echo "✅ Backup precedente preservato (mantenuti ultimi 5)"
