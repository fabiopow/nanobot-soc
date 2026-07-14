# modules/ja3_fingerprinting.py
import subprocess
import json
import os

EVE_PATH = "/var/log/suricata/eve.json"
INTEL_PATH = "/opt/nanobot/data/ja3_threat_intel.json"

def load_ja3_intel():
    """Carica il database di threat intelligence JA3"""
    try:
        if os.path.exists(INTEL_PATH):
            with open(INTEL_PATH, 'r') as f:
                return json.load(f)
    except Exception:
        pass
    return {"known_malware": {}, "known_tor": {}, "known_benign": {}}

def check_ja3(ja3, ja3s, intel):
    """Confronta gli hash JA3/JA3S con il database di minacce"""
    # Controlla JA3 (Client)
    if ja3 and ja3 in intel.get("known_malware", {}):
        return {"status": "CRIT", "name": intel["known_malware"][ja3], "type": "malware"}
    if ja3 and ja3 in intel.get("known_tor", {}):
        return {"status": "WARN", "name": intel["known_tor"][ja3], "type": "tor"}
    if ja3 and ja3 in intel.get("known_benign", {}):
        return {"status": "OK", "name": intel["known_benign"][ja3], "type": "benign"}
    
    # Controlla JA3S (Server)
    if ja3s and ja3s in intel.get("known_malware", {}):
        return {"status": "CRIT", "name": intel["known_malware"][ja3s], "type": "malware"}
    if ja3s and ja3s in intel.get("known_tor", {}):
        return {"status": "WARN", "name": intel["known_tor"][ja3s], "type": "tor"}
    if ja3s and ja3s in intel.get("known_benign", {}):
        return {"status": "OK", "name": intel["known_benign"][ja3s], "type": "benign"}
        
    return {"status": "UNKNOWN", "name": "Unknown", "type": "unknown"}

def tail_eve(lines=500):
    """Legge le ultime N righe di eve.json in modo efficiente"""
    if not os.path.exists(EVE_PATH):
        return []
    try:
        out = subprocess.check_output(['tail', '-n', str(lines), EVE_PATH], text=True, timeout=5)
        return [json.loads(x) for x in out.strip().split('\n') if x.strip()]
    except Exception:
        return []

def extract_ja3_events(lines=500):
    """Estrae eventi TLS con fingerprint JA3/JA3S e arricchimento Threat Intel"""
    events = tail_eve(lines)
    intel = load_ja3_intel()
    out = []
    for ev in events:
        if ev.get("event_type") == "tls":
            ja3 = ev.get("ja3")
            ja3s = ev.get("ja3s")
            if ja3 or ja3s:
                threat = check_ja3(ja3, ja3s, intel)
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
    # Ordina per minaccia (CRIT prima, poi WARN, poi UNKNOWN)
    priority = {"CRIT": 0, "WARN": 1, "OK": 2, "UNKNOWN": 3}
    out.sort(key=lambda x: priority.get(x["threat"]["status"], 4))
    return out
