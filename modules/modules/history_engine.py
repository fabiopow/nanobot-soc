import json
import os
from datetime import datetime

HISTORY_FILE = "/opt/nanobot/data/host_history.json"

def update_host_history(ip, current_metrics):
    """Salva lo snapshot attuale e mantiene solo gli ultimi 50 rilievi per IP."""
    if not os.path.exists(HISTORY_FILE):
        data = {}
    else:
        with open(HISTORY_FILE, 'r') as f:
            data = json.load(f)

    if ip not in data:
        data[ip] = []

    snapshot = {
        "timestamp": datetime.now().isoformat(),
        "dns_count": current_metrics.get('dns_count', 0),
        "tls_count": current_metrics.get('tls_count', 0),
        "avg_e": current_metrics.get('avg_e', 0)
    }

    data[ip].append(snapshot)
    # Mantieni solo gli ultimi 50 record per non pesare sul disco
    data[ip] = data[ip][-50:]

    with open(HISTORY_FILE, 'w') as f:
        json.dump(data, f, indent=4)

def get_host_baseline(ip):
    """Calcola la media storica per un IP."""
    if not os.path.exists(HISTORY_FILE):
        return None
    
    with open(HISTORY_FILE, 'r') as f:
        data = json.load(f)
    
    if ip not in data or len(data[ip]) < 2:
        return None

    history = data[ip]
    avg_dns = sum(h['dns_count'] for h in history) / len(history)
    avg_e = sum(h['avg_e'] for h in history) / len(history)
    
    return {"avg_dns": avg_dns, "avg_e": avg_e}
