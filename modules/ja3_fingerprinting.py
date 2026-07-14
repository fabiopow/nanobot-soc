# modules/ja3_fingerprinting.py
import subprocess
import json
import os
import requests
from datetime import datetime

EVE_PATH = "/var/log/suricata/eve.json"
INTEL_PATH = "/opt/nanobot/data/ja3_threat_intel.json"
CACHE_PATH = "/opt/nanobot/data/ja3_api_cache.json"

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
    """Interroga ja3er.com solo se l'hash non è in cache"""
    if ja3_hash in cache:
        return cache[ja3_hash]
    
    try:
        # Timeout breve per non bloccare la dashboard
        response = requests.get(f"https://ja3er.com/search/{ja3_hash}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if isinstance(data, list) and len(data) > 0:
                # Trovato nell'API esterna
                tags = data[0].get("tags", [])
                count = data[0].get("count", 0)
                result = {
                    "status": "WARN",
                    "name": f"API: {', '.join(tags) if tags else 'Known Fingerprint'} (Seen: {count}x)",
                    "type": "api_lookup",
                    "timestamp": datetime.now().isoformat()
                }
            else:
                # Non trovato nemmeno nell'API
                result = {
                    "status": "UNKNOWN",
                    "name": "Unknown (Not in ja3er.com)",
                    "type": "unknown",
                    "timestamp": datetime.now().isoformat()
                }
        else:
            result = {"status": "UNKNOWN", "name": "API Error", "type": "unknown", "timestamp": datetime.now().isoformat()}
    except Exception:
        result = {"status": "UNKNOWN", "name": "API Unreachable", "type": "unknown", "timestamp": datetime.now().isoformat()}
    
    # Salva in cache per evitare future chiamate per lo stesso hash
    cache[ja3_hash] = result
    save_cache(cache)
    return result

def check_ja3(ja3, ja3s, intel, cache):
    # 1. Controllo locale (priorità massima)
    if ja3 and ja3 in intel.get("known_malware", {}):
        return {"status": "CRIT", "name": intel["known_malware"][ja3], "type": "malware"}
    if ja3 and ja3 in intel.get("known_tor", {}):
        return {"status": "WARN", "name": intel["known_tor"][ja3], "type": "tor"}
    if ja3 and ja3 in intel.get("known_benign", {}):
        return {"status": "OK", "name": intel["known_benign"][ja3], "type": "benign"}
        
    if ja3s and ja3s in intel.get("known_malware", {}):
        return {"status": "CRIT", "name": intel["known_malware"][ja3s], "type": "malware"}

    # 2. Se è sconosciuto localmente, interroga l'API (con cache)
    if ja3 and ja3 not in ["", None]:
        return lookup_ja3_api(ja3, cache)
        
    return {"status": "UNKNOWN", "name": "No JA3 Hash", "type": "unknown"}

def tail_eve(lines=500):
    if not os.path.exists(EVE_PATH):
        return []
    try:
        out = subprocess.check_output(['tail', '-n', str(lines), EVE_PATH], text=True, timeout=5)
        return [json.loads(x) for x in out.strip().split('\n') if x.strip()]
    except Exception:
        return []

def extract_ja3_events(lines=500):
    events = tail_eve(lines)
    intel = load_ja3_intel()
    cache = load_cache()
    out = []
    
    for ev in events:
        if ev.get("event_type") == "tls":
            ja3 = ev.get("ja3")
            ja3s = ev.get("ja3s")
            if ja3 or ja3s:
                threat = check_ja3(ja3, ja3s, intel, cache)
                out.append({
                    "src_ip": ev.get("src_ip", ""),
                    "src_port": ev.get("src_port", ""),
                    "dest_ip": ev.get("dest_ip", ""),
                    "dest_port": ev.get("dest_port", ""),
                    "ja3": ja3,
                    "ja3s": ja3s,
                    "sni": ev.get("tls", {}).get("sni", ""),
                    "version": ev.get("tls", {}).get("version", ""),
                    "timestamp": ev.get("timestamp", ""),
                    "threat": threat
                })
    
    # Ordinamento: CRIT -> WARN (incluso API lookup) -> OK -> UNKNOWN
    priority = {"CRIT": 0, "WARN": 1, "OK": 2, "UNKNOWN": 3}
    out.sort(key=lambda x: priority.get(x["threat"]["status"], 4))
    return out
