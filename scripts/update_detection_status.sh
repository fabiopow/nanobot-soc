#!/bin/bash
# Script che gira sull'HOST (non nel container)
# Aggiorna status file che il container può leggere via volume mount

OUTPUT_FILE="/opt/nanobot/data/detection_status.json"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# 1. Falco status
FALCO_STATUS="inactive"
if pgrep -f "falco" > /dev/null 2>&1; then
    FALCO_STATUS="active"
fi

# 2. Wazuh agent status
WAZUH_STATUS="inactive"
if systemctl is-active --quiet wazuh-agent 2>/dev/null; then
    WAZUH_STATUS="active"
fi

# 3. Suricata (conta alert ultime 24h)
SURICATA_ALERTS=0
SURICATA_STATUS="inactive"
if [ -f "/var/log/suricata/eve.json" ]; then
    SURICATA_STATUS="active"
    YESTERDAY=$(date -u -d "24 hours ago" +"%Y-%m-%dT%H:%M:%S" 2>/dev/null || date -u -v-24H +"%Y-%m-%dT%H:%M:%S" 2>/dev/null)
    if [ -n "$YESTERDAY" ]; then
        SURICATA_ALERTS=$(grep '"event_type":"alert"' /var/log/suricata/eve.json 2>/dev/null | \
            python3 -c "import sys,json; from datetime import datetime,timedelta; \
            yesterday=datetime.utcnow()-timedelta(hours=24); \
            count=sum(1 for line in sys.stdin if json.loads(line).get('timestamp','')[:19] > yesterday.isoformat()[:19]); \
            print(count)" 2>/dev/null || echo "0")
    fi
fi

# 4. Top 5 Suricata signatures (ultime 24h)
TOP_SIGS=$(python3 << 'PYEOF' 2>/dev/null
import json
from datetime import datetime, timedelta
from collections import Counter

yesterday = datetime.utcnow() - timedelta(hours=24)
signatures = Counter()

try:
    with open('/var/log/suricata/eve.json', 'r') as f:
        for line in f:
            try:
                event = json.loads(line)
                if event.get('event_type') == 'alert':
                    ts = event.get('timestamp', '')
                    if ts:
                        event_time = datetime.fromisoformat(ts.replace('Z', '').split('+')[0])
                        if event_time > yesterday:
                            sig = event.get('alert', {}).get('signature', 'Unknown')
                            signatures[sig] += 1
            except:
                continue
    
    top = signatures.most_common(5)
    result = [{"name": s, "count": c} for s, c in top]
    print(json.dumps(result))
except:
    print("[]")
PYEOF
)

# 5. Scrivi JSON
cat > "$OUTPUT_FILE" << JSONEOF
{
    "timestamp": "$TIMESTAMP",
    "suricata": {
        "status": "$SURICATA_STATUS",
        "alerts_24h": $SURICATA_ALERTS,
        "top_signatures": $TOP_SIGS
    },
    "falco": {
        "status": "$FALCO_STATUS",
        "events_24h": 0
    },
    "wazuh": {
        "status": "$WAZUH_STATUS",
        "alerts_24h": 0
    }
}
JSONEOF

echo "Detection status updated at $TIMESTAMP"
