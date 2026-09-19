#!/bin/bash
# Wrapper per systemd - loop continuo con logging

LOG_FILE="/var/log/nanobot-detection.log"

echo "[$(date -u +"%Y-%m-%dT%H:%M:%SZ")] Detection watcher started" >> "$LOG_FILE"

while true; do
    /opt/nanobot/scripts/update_detection_status.sh >> "$LOG_FILE" 2>&1
    sleep 300
done
