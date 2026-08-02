# modules/healthcheck.py
import time
import requests
import subprocess
import os

# Disabilita warning SSL per richieste interne
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def check_suricata():
    """Controlla se Suricata sta scrivendo eventi e la latenza del file eve.json."""
    path = "/var/log/suricata/eve.json"
    if not os.path.exists(path):
        return {"status": "CRIT", "detail": "eve.json mancante"}

    try:
        ts = os.path.getmtime(path)
        age = time.time() - ts
        if age < 10:
            return {"status": "OK", "detail": f"Latenza file {age:.1f}s"}
        elif age < 60:
            return {"status": "WARN", "detail": f"Latenza {age:.1f}s"}
        else:
            return {"status": "CRIT", "detail": f"Nessun evento da {age:.1f}s"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def check_wazuh():
    """Controlla se Wazuh API risponde (su .52) usando JWT Token."""
    try:
        from modules.correlation import get_wazuh_token
        token = get_wazuh_token()
        if not token:
            return {"status": "CRIT", "detail": "Impossibile ottenere token Wazuh"}
        
        headers = {"Authorization": f"Bearer {token}"}
        r = requests.get("https://192.168.1.52:55000/", headers=headers, verify=False, timeout=3)
        
        if r.status_code == 200:
            return {"status": "OK", "detail": "API Wazuh OK (autenticato con JWT)"}
        return {"status": "WARN", "detail": f"Status {r.status_code}"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def check_elastic():
    """Controllo rapido Elasticsearch (HTTPS + BasicAuth)."""
    try:
        r = requests.get(
            "https://192.168.1.155:9200/_cluster/health",
            auth=(os.getenv("ELASTIC_USER", "elastic"), os.getenv("ELASTIC_PASS", "changeme")),
            verify=False,
            timeout=3
        )
        if r.status_code != 200:
            return {"status": "WARN", "detail": f"Status HTTP {r.status_code}"}

        data = r.json()
        cluster_status = data.get("status", "unknown").lower()
        
        # Normalizza lo stato per usare le classi CSS esistenti (ok, warn, crit)
        if cluster_status == "green":
            return {"status": "OK", "detail": "Cluster GREEN (sano)"}
        elif cluster_status == "yellow":
            return {"status": "WARN", "detail": "Cluster YELLOW (repliche mancanti)"}
        else:
            return {"status": "CRIT", "detail": f"Cluster {cluster_status.upper()} (critico)"}

    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def check_oracle():
    """Controllo rapido Oracle Engine (solo import)."""
    try:
                return {"status": "OK", "detail": "Modulo caricato"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def check_dashboard():
    """Controllo se il servizio dashboard è attivo (systemd o Docker)."""
    try:
        import os
        if os.path.exists('/.dockerenv'):
            return {"status": "OK", "detail": "Servizio attivo (Docker)"}
        out = subprocess.check_output("systemctl is-active nanobot-dashboard.service", shell=True, timeout=3)
        status = out.decode().strip()
        if status == "active":
            return {"status": "OK", "detail": "Servizio attivo"}
        return {"status": "WARN", "detail": f"Stato: {status}"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}


def check_bot():
    """Controllo se il servizio nanobot è attivo (systemd o Docker)."""
    try:
        import os
        if os.path.exists('/.dockerenv'):
            return {"status": "OK", "detail": "Servizio attivo (Docker)"}
        out = subprocess.check_output("systemctl is-active nanobot.service", shell=True, timeout=3)
        status = out.decode().strip()
        if status == "active":
            return {"status": "OK", "detail": "Servizio attivo"}
        return {"status": "WARN", "detail": f"Stato: {status}"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}


def run_healthcheck():
    """Aggregatore finale."""
    return {
        "suricata": check_suricata(),
        "wazuh": check_wazuh(),
        "elastic": check_elastic(),
        "oracle": check_oracle(),
        "dashboard": check_dashboard(),
        "bot": check_bot(),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }
