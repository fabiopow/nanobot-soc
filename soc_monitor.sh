#!/bin/bash
[ -f /opt/nanobot/config/secrets.env ] && source /opt/nanobot/config/secrets.env
# /opt/nanobot/soc_monitor.sh (v6 - Local Network Aware)

# --- CONFIGURAZIONE ---
TOKEN="${TELEGRAM_BOT_TOKEN}"
CHAT_ID="1672595624"
LOG_FILE="/opt/nanobot/soc_health.log"
DEBIAN_GW="192.168.1.195" # Sostituisci con l'IP locale corretto del server Debian

# --- RACCOLTA DATI ---
# 1. Verifica raggiungibilità Gateway Debian
if ping -c 1 -W 2 "$DEBIAN_GW" > /dev/null 2>&1; then
    GW_STATUS="REACHABLE (Online)"
else
    GW_STATUS="UNREACHABLE (Offline)"
fi

# 2. Risorse Locali
DISK_USAGE=$(df / | awk 'NR==2 {print $5}' | sed 's/%//')
CPU_LOAD=$(uptime | awk -F'load average:' '{ print $2 }' | cut -d, -f1 | xargs)
FREE_RAM=$(free -m | awk '/^Mem:/{print $7}')

# --- LOGGING ---
echo "--- CHECK $(date '+%H:%M:%S') ---" >> $LOG_FILE
echo "🌐 Debian GW ($DEBIAN_GW): $GW_STATUS" >> $LOG_FILE
echo "💾 Disk Usage: ${DISK_USAGE}%" >> $LOG_FILE
echo "💻 CPU Load (1m): $CPU_LOAD" >> $LOG_FILE
echo "🧠 RAM Available: ${FREE_RAM}MB" >> $LOG_FILE

# --- ALERT ---
send_tg() {
    curl -s -X POST "https://api.telegram.org/bot$TOKEN/sendMessage" \
        -d chat_id="$CHAT_ID" -d text="🚨 SOC ALERT: $1" > /dev/null
}

if [ "$GW_STATUS" == "UNREACHABLE (Offline)" ]; then
    send_tg "Il Nanobot non raggiunge il Gateway Debian ($DEBIAN_GW)!"
fi

echo "✅ Check completato." >> $LOG_FILE
echo "------------------------------" >> $LOG_FILE
