#!/bin/bash

# --- CONFIGURAZIONE ---
DATA_DIR="/opt/nanobot/data/blacklists"
LOG_FILE="/opt/nanobot/logs/blacklist_update.log"

echo "[$(date +'%Y-%m-%d %H:%M:%S')] Avvio aggiornamento blacklist..." >> "$LOG_FILE"

# Funzione per scaricare e pulire
download_list() {
    local url=$1
    local filename=$2
    local label=$3

    echo "Scarico $label..."
    curl -sS "$url" | grep -E -v "^#|^;|^$" | sed 's/[[:space:]].*//' > "$DATA_DIR/$filename.tmp"
    
    if [ -s "$DATA_DIR/$filename.tmp" ]; then
        mv "$DATA_DIR/$filename.tmp" "$DATA_DIR/$filename"
        echo "Catturati $(wc -l < "$DATA_DIR/$filename") IP da $label" >> "$LOG_FILE"
    else
        echo "ERRORE: Download fallito o file vuoto per $label" >> "$LOG_FILE"
        rm -f "$DATA_DIR/$filename.tmp"
    fi
}

# --- DOWNLOAD FEED ---
download_list "https://feodotracker.abuse.ch/downloads/ipblocklist.txt" "abuse_feodo.txt" "Abuse.ch Feodo"
download_list "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset" "firehol_l1.txt" "FireHOL Level 1"
download_list "https://rules.emergingthreats.net/blockrules/compromised-ips.txt" "et_compromised.txt" "Emerging Threats"
download_list "https://www.binarydefense.com/banlist.txt" "binary_defense.txt" "Binary Defense"

# Crea la Master List unica
cat "$DATA_DIR"/*.txt | sort -u > "$DATA_DIR/master_blacklist.txt"

echo "[$(date +'%Y-%m-%d %H:%M:%S')] Aggiornamento completato. Master list: $(wc -l < $DATA_DIR/master_blacklist.txt) IP." >> "$LOG_FILE"
