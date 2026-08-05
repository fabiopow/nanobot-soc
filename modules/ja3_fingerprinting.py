# modules/ja3_fingerprinting.py
import subprocess
import json
import os
import requests
from datetime import datetime
from modules.ja3_utils import load_ja3_intel, load_cache, save_cache, lookup_ja3_api, check_ja3

EVE_PATH = "/var/log/suricata/eve.json"
INTEL_PATH = "/opt/nanobot/data/ja3_threat_intel.json"
CACHE_PATH = "/opt/nanobot/data/ja3_api_cache.json"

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
