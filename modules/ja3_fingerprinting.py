# modules/ja3_fingerprinting.py
import subprocess
import json
import os

EVE_PATH = "/var/log/suricata/eve.json"

def tail_eve(lines=500):
    """Legge le ultime N righe di eve.json in modo efficiente (senza caricare tutto in RAM)"""
    if not os.path.exists(EVE_PATH):
        return []
    try:
        out = subprocess.check_output(['tail', '-n', str(lines), EVE_PATH], text=True, timeout=5)
        return [json.loads(x) for x in out.strip().split('\n') if x.strip()]
    except Exception:
        return []

def extract_ja3_events(lines=500):
    """Estrae eventi TLS con fingerprint JA3/JA3S"""
    events = tail_eve(lines)
    out = []
    for ev in events:
        if ev.get("event_type") == "tls":
            ja3 = ev.get("ja3")
            ja3s = ev.get("ja3s")
            if ja3 or ja3s:
                out.append({
                    "src_ip": ev.get("src_ip", ""),
                    "src_port": ev.get("src_port", ""),
                    "dest_ip": ev.get("dest_ip", ""),
                    "dest_port": ev.get("dest_port", ""),
                    "ja3": ja3,
                    "ja3s": ja3s,
                    "sni": ev.get("tls", {}).get("sni", ""),
                    "version": ev.get("tls", {}).get("version", ""),
                    "timestamp": ev.get("timestamp", "")
                })
    return out
