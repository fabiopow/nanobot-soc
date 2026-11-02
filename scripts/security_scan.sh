#!/bin/bash
set -euo pipefail

# === CONFIGURAZIONE ===
LOG_FILE="/var/log/nanobot_security_scan.log"
DATE_START=$(date "+%Y-%m-%d %H:%M:%S")
INFECTED_FOUND=0
SCAN_DURATION_LIMIT_SEC=3600 # Limite massimo 1 ora per evitare hang infiniti

# Target specifici del SOC-bot (.155)
# Evitiamo di scansionare tutto il disco per risparmiare I/O e CPU
TARGET_DIRS=(
    "/tmp"                          # File temporanei spesso trascurati
    "/opt/nanobot/data/downloads"   # Cartella download TI (se esiste)
    "/home/fabiopow/.cache"         # Cache utente (spesso contiene residui)
    "/var/www/html/uploads"         # Se hai upload web esposti
)

# Funzione di logging sicuro
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"; }

mkdir -p "$(dirname "$LOG_FILE")"
log "=== AVVIO SCAN SECURITY SOC-BOT (.155) ==="

# 1. Aggiorna FIRME VIRUS (On-Demand)
# Eseguiamo freshclam manualmente. Se fallisce per rete/permessi, usiamo le cache locali.
log "→ Aggiornamento firme virus..."
if sudo freshclam --quiet; then
    log "✓ Firme aggiornate con successo."
else
    log "⚠️ Aggiornamento firme fallito (offline o errore permessi). Uso cache locale."
fi

# 2. Scansione con clamscan (Standalone, niente daemon attivo h24)
for dir in "${TARGET_DIRS[@]}"; do
    if [ -d "$dir" ]; then
        log "→ Scanning: $dir"
        
        # Opzioni ClamAV ottimizzate per server low-resource:
        # --max-filesize=50M : Ignora file enormi (risparmia RAM)
        # --max-scansize=50M : Limita la dimensione totale scansionata per cartella
        # --exclude-dir=/proc,/sys,/dev : Esclusione standard sicurezza
        # -r : Ricorsivo
        
        START_TIME_DIR=$(date +%s)
        
        # Usiamo timeout per bloccare eventuali hang su file corrotti o troppi piccoli file
        if timeout ${SCAN_DURATION_LIMIT_SEC} sudo clamscan \
            --stdout \
            --infected \
            --max-filesize=50M \
            --max-scansize=50M \
            --exclude-dir=/proc \
            --exclude-dir=/sys \
            --exclude-dir=/dev \
            -r "$dir" >> "$LOG_FILE" 2>&1; then
            
            END_TIME_DIR=$(date +%s)
            DUR_DIR=$((END_TIME_DIR - START_TIME_DIR))
            log "✓ Pulito: $dir (Durata: ${DUR_DIR}s)"
            
        else
            EXIT_CODE=$?
            END_TIME_DIR=$(date +%s)
            DUR_DIR=$((END_TIME_DIR - START_TIME_DIR))
            
            if [ $EXIT_CODE -eq 1 ]; then
                log "🦠 MINACCIA TROVATA in $dir! Controlla log dettagli sopra."
                INFECTED_FOUND=$((INFECTED_FOUND + 1))
                
                # QUI PUOI INSERIRE UN ALERT TELEGRAM SE VUOI
                # curl -s -X POST "https://api.telegram.org/bot<TOKEN>/sendMessage" ...
                
            elif [ $EXIT_CODE -eq 124 ]; then
                log "⏱️ TIMEOUT scansione $dir dopo ${SCAN_DURATION_LIMIT_SEC}s. Abortito per sicurezza."
            else
                log "❌ Errore tecnico scan $dir (Exit code: $EXIT_CODE)."
            fi
        fi
    else
        log "ℹ️ Directory non trovata, salto: $dir"
    fi
done

DATE_END=$(date "+%Y-%m-%d %H:%M:%S")
TOTAL_DURATION=$(( $(date -d "$DATE_END" +%s) - $(date -d "$DATE_START" +%s) ))
log "=== SCAN COMPLETATO (Durata Totale: ${TOTAL_DURATION}s, Infezioni Totali: $INFECTED_FOUND) ==="
log "--------------------------------------------------------------------------"

exit 0
