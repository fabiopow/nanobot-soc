import sys
sys.path.insert(0, "/opt/nanobot")
from modules.ja3_alert_engine import should_alert, trigger_ja3_alert
# modules/ja3_enricher.py
import subprocess
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
import json
import os
import requests
from datetime import datetime
from elasticsearch import Elasticsearch

EVE_PATH = "/var/log/suricata/eve.json"
INTEL_PATH = "/opt/nanobot/data/ja3_threat_intel.json"
CACHE_PATH = "/opt/nanobot/data/ja3_api_cache.json"
ES_INDEX = "nanobot-ja3-enriched"

# Connessione a Elasticsearch (usa le stesse credenziali del sistema)
es = Elasticsearch(
    "https://192.168.1.155:9200",
    basic_auth=("elastic", "Power_000"),
    verify_certs=False
)

def load_ja3_intel():
    try:
        if os.path.exists(INTEL_PATH):
            with open(INTEL_PATH, 'r') as f:
                return json.load(f)
    except Exception:
        pass
    return {"known_malware": {}, "known_tor": {}, "known_benign": {}}

def load_cache():
    try:
        if os.path.exists(CACHE_PATH):
            with open(CACHE_PATH, 'r') as f:
                return json.load(f)
    except Exception:
        pass
    return {}

def save_cache(cache_data):
    try:
        with open(CACHE_PATH, 'w') as f:
            json.dump(cache_data, f, indent=2)
    except Exception:
        pass

def lookup_ja3_api(ja3_hash, cache):
    if ja3_hash in cache:
        return cache[ja3_hash]
    
    try:
        response = requests.get(f"https://ja3er.com/search/{ja3_hash}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if isinstance(data, list) and len(data) > 0:
                tags = data[0].get("tags", [])
                count = data[0].get("count", 0)
                result = {
                    "status": "WARN",
                    "name": f"API: {', '.join(tags) if tags else 'Known Fingerprint'}",
                    "type": "api_lookup",
                    "api_count": count,
                    "tags": tags
                }
            else:
                result = {"status": "UNKNOWN", "name": "Unknown", "type": "unknown", "api_count": 0, "tags": []}
        else:
            result = {"status": "UNKNOWN", "name": "API Error", "type": "unknown", "api_count": 0, "tags": []}
    except Exception:
        result = {"status": "UNKNOWN", "name": "API Unreachable", "type": "unknown", "api_count": 0, "tags": []}
    
    cache[ja3_hash] = result
    save_cache(cache)
    return result

def check_ja3(ja3, ja3s, intel, cache):
    # 1. Controllo locale (priorità massima)
    for j in [ja3, ja3s]:
        if not j: continue
        if j in intel.get("known_malware", {}):
            return {"status": "CRIT", "name": intel["known_malware"][j], "type": "malware", "api_count": 0, "tags": ["malware", "c2"]}
        if j in intel.get("known_tor", {}):
            return {"status": "WARN", "name": intel["known_tor"][j], "type": "tor", "api_count": 0, "tags": ["tor", "anonymizer"]}
        if j in intel.get("known_benign", {}):
            return {"status": "OK", "name": intel["known_benign"][j], "type": "benign", "api_count": 0, "tags": ["benign", "browser"]}

    # 2. Lookup API se sconosciuto
    if ja3:
        return lookup_ja3_api(ja3, cache)
    return {"status": "UNKNOWN", "name": "No JA3 Hash", "type": "unknown", "api_count": 0, "tags": []}

def tail_eve(lines=100):
    if not os.path.exists(EVE_PATH):
        return []
    try:
        out = subprocess.check_output(['tail', '-n', str(lines), EVE_PATH], text=True, timeout=5)
        return [json.loads(x) for x in out.strip().split('\n') if x.strip()]
    except Exception:
        return []

def process_and_enrich():
    """Legge gli ultimi eventi, arricchisce e invia a Elastic SOLO se rilevante"""
    events = tail_eve(100)
    intel = load_ja3_intel()
    cache = load_cache()
    enriched_count = 0

    for ev in events:
        if ev.get("event_type") == "tls":
            ja3 = ev.get("ja3")
            ja3s = ev.get("ja3s")
            if ja3 or ja3s:
                threat = check_ja3(ja3, ja3s, intel, cache)
                
                # Invia a Elastic TUTTI gli eventi TLS con JA3, o solo quelli WARN/CRIT? 
                # Per un SIEM completo, inviamo tutti, ma con il tag di threat level chiaro.
                doc = {
                    "@timestamp": ev.get("timestamp", datetime.now().isoformat()),
                    "source": {"ip": ev.get("src_ip"), "port": ev.get("src_port")},
                    "destination": {"ip": ev.get("dest_ip"), "port": ev.get("dest_port")},
                    "ja3": ja3,
                    "ja3s": ja3s,
                    "tls": {
                        "sni": ev.get("tls", {}).get("sni"),
                        "version": ev.get("tls", {}).get("version")
                    },
                    "ja3_status": threat["status"],
                    "ja3_threat_level": threat["status"], # CRIT, WARN, OK, UNKNOWN
                    "ja3_family": threat["type"],
                    "ja3_tags": threat["tags"],
                    "ja3_api_count": threat.get("api_count", 0),
                    "ja3_description": threat["name"],
                    "nanobot_enriched": True
                }
                
                try:
                    # Usa l'ID del flusso come ID del documento per evitare duplicati
                    doc_id = f"ja3-{ev.get('flow_id')}"
                    es.index(index=ES_INDEX, id=doc_id, document=doc)
                    enriched_count += 1
                    
                    # 🔥 JA3 ALERT ENGINE: Controlla se generare un allarme
                    if should_alert(doc):
                        trigger_ja3_alert(doc)
                        
                except Exception as e:
                    print(f"[JA3 ENRICHER] Errore invio a Elastic: {e}")
                    
    return enriched_count

if __name__ == "__main__":
    print("[JA3 ENRICHER] Avvio worker di arricchimento...")
    count = process_and_enrich()
    print(f"[JA3 ENRICHER] Elaborati e inviati a Elastic: {count} eventi")
