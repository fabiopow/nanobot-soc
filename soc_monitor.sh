#!/bin/bash
# Script di monitoraggio compatibile con container minimali

TIMESTAMP=$(date +"%H:%M:%S")
GW_IP="192.168.1.254"

echo "--- CHECK ${TIMESTAMP} ---"

# 1. Gateway Ping
if ping -c 1 -W 1 $GW_IP > /dev/null 2>&1; then
    echo "🌐 Debian GW ($GW_IP): REACHABLE (Online)"
else
    echo "🌐 Debian GW ($GW_IP): UNREACHABLE"
fi

# 2. Disk Usage (comando base df)
DISK=$(df / | tail -1 | awk '{print $5}' | sed 's/%//')
echo "💾 Disk Usage: ${DISK}%"

# 3. CPU Load (lettura diretta da /proc/loadavg)
if [ -f /proc/loadavg ]; then
    LOAD=$(cat /proc/loadavg | awk '{print $1}')
    echo "💻 CPU Load (1m): ${LOAD}"
else
    echo "💻 CPU Load (1m): N/A"
fi

# 4. RAM Available (lettura diretta da /proc/meminfo)
if [ -f /proc/meminfo ]; then
    AVAIL_KB=$(grep MemAvailable /proc/meminfo | awk '{print $2}')
    AVAIL_MB=$((AVAIL_KB / 1024))
    echo "🧠 RAM Available: ${AVAIL_MB}MB"
else
    echo "🧠 RAM Available: N/A"
fi

echo "✅ Check completato."
echo "------------------------------"
