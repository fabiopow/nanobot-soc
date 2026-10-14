from modules import actor_intelligence
"""
Threat Logger - Centralizzato per Threat Actor Map
Scrive eventi di minaccia in formato JSONL (JSON Lines) per evitare corruzioni.
"""
import json
import os
import fcntl
from datetime import datetime
from pathlib import Path

THREAT_LOG_FILE = "/opt/nanobot/data/threat_actor_events.jsonl"

def log_threat_event(event_data: dict) -> bool:
    """
    Registra un evento di minaccia nel file JSONL.
    
    Args:
        event_data: Dizionario con chiavi: ip, type, risk, severity, details, user (opzionale)
    
    Returns:
        True se scritto con successo, False altrimenti
    """
    try:
        # Arricchimento automatico con timestamp
        if "timestamp" not in event_data:
            event_data["timestamp"] = datetime.now().isoformat()
        
        # Validazione campi obbligatori
        required_fields = ["ip", "type", "risk"]
        for field in required_fields:
            if field not in event_data:
                print(f"[THREAT_LOGGER] Errore: campo obbligatorio '{field}' mancante")
                return False
        
        # Normalizzazione severity
        if "severity" not in event_data:
            risk = event_data.get("risk", 0)
            if risk >= 80:
                event_data["severity"] = "CRITICAL"
            elif risk >= 60:
                event_data["severity"] = "HIGH"
            elif risk >= 40:
                event_data["severity"] = "MEDIUM"
            else:
                event_data["severity"] = "LOW"
        
        # Arricchimento GeoIP (se disponibile)
        try:
            import geoip2.database
            reader = geoip2.database.Reader('/opt/nanobot/data/GeoLite2-City.mmdb')
            ip = event_data.get("ip", "")
            
            # Solo per IP pubblici
            if not ip.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "127.")):
                response = reader.city(ip)
                event_data["geo"] = response.country.iso_code or "N/A"
                event_data["lat"] = response.location.latitude
                event_data["lon"] = response.location.longitude
                
                # ASN (se disponibile)
                try:
                    asn_reader = geoip2.database.Reader('/opt/nanobot/data/GeoLite2-ASN.mmdb')
                    asn_response = asn_reader.asn(ip)
                    event_data["asn"] = f"AS{asn_response.autonomous_system_number}"
                    asn_reader.close()
                except:
                    event_data["asn"] = "N/A"
            else:
                event_data["geo"] = "LOCAL"
                event_data["lat"] = 0
                event_data["lon"] = 0
                event_data["asn"] = "N/A"
            
            reader.close()
        except Exception as e:
            # Se GeoIP fallisce, usiamo valori di default
            event_data.setdefault("geo", "N/A")
            event_data.setdefault("lat", 0)
            event_data.setdefault("lon", 0)
            event_data.setdefault("asn", "N/A")
        
        # 🛰️ FASE 7.1: Arricchimento Intelligence (MITRE + Actor Naming)
        event_data = actor_intelligence.enrich_event_with_intelligence(event_data)

        # Scrittura JSONL con file locking
        with open(THREAT_LOG_FILE, 'a') as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            f.write(json.dumps(event_data) + '\n')
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        
        return True
        
    except Exception as e:
        print(f"[THREAT_LOGGER] Errore scrittura evento: {e}")
        return False


def get_recent_threats(limit=100) -> list:
    """
    Legge gli ultimi N eventi DIRETTAMENTE da Elasticsearch (Suricata/Wazuh).
    Risolve il problema del file locale vuoto.
    """
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    try:
        query = {
            "size": limit,
            "query": {
                "range": {
                    "@timestamp": {"gte": "now-24h"}
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}]
        }
        
        # Indici dove risiedono gli alert reali
        indices = ".ds-logs-suricata.eve-*,wazuh-alerts-4.x-*,wazuh-manager-alerts-*"
        url = f"https://127.0.0.1:9200/{indices}/_search"
        
        response = requests.post(
            url,
            json=query,
            auth=("elastic", os.environ.get("ELASTIC_PASS", "changeme")),
            verify=False,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            events = []
            for hit in data['hits']['hits']:
                src = hit['_source']
                # Normalizza il formato per il resto del motore di correlazione
                event = {
                    "timestamp": src.get('@timestamp', ''),
                    "ip": src.get('src_ip') or src.get('source', {}).get('ip') or src.get('agent', {}).get('ip', 'N/A'),
                    "severity": "HIGH" if src.get('rule', {}).get('level', 0) >= 10 or src.get('alert', {}).get('severity', '') in ['ERROR', 'CRITICAL'] else "MEDIUM",
                    "description": src.get('alert', {}).get('signature') or src.get('rule', {}).get('description') or src.get('event_type', 'Unknown Activity'),
                    "type": "Suricata" if 'alert' in src or 'event_type' in src else "Wazuh"
                }
                events.append(event)
            return events
        return []
    except Exception as e:
        print(f"[threat_logger] Errore query ES: {e}")
        return []

