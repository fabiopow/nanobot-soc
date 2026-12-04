# modules/persona_drift_engine.py
# Persona Drift Engine v1.0 — Trend & Behavioral Drift Analyzer

import json
import os
from datetime import datetime, timedelta

DRIFT_PATH = "/opt/nanobot/data/persona_drift.json"
DELTA_PATH = "/opt/nanobot/data/persona_delta.json"

def _load_json(path):
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r") as f:
            return json.load(f)
    except:
        return {}

def _save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

def _parse_ts(ts_str):
    try:
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except:
        return None

def calculate_drift_for_ip(ip, hours=24):
    """
    Calcola la deriva comportamentale per un IP
    usando i delta registrati nelle ultime `hours` ore.
    """
    delta_data = _load_json(DELTA_PATH)
    entries = delta_data.get(ip, [])
    if not entries:
        return {
            "ip": ip,
            "window_hours": hours,
            "samples": 0,
            "avg_dns_ratio_delta": 0.0,
            "max_dns_ratio_delta": 0.0,
            "direction": "STABLE",
            "instability_score": 0.0
        }

    cutoff = datetime.now() - timedelta(hours=hours)
    dns_deltas = []

    for e in entries:
        ts = _parse_ts(e.get("ts", ""))
        if not ts or ts < cutoff:
            continue
        d = e.get("delta", {})
        dns_delta = float(d.get("dns_ratio_delta", 0.0))
        dns_deltas.append(dns_delta)

    if not dns_deltas:
        return {
            "ip": ip,
            "window_hours": hours,
            "samples": 0,
            "avg_dns_ratio_delta": 0.0,
            "max_dns_ratio_delta": 0.0,
            "direction": "STABLE",
            "instability_score": 0.0
        }

    avg_delta = sum(dns_deltas) / len(dns_deltas)
    max_delta = max(abs(x) for x in dns_deltas)

    # Direzione della deriva
    if avg_delta > 0.05:
        direction = "UPWARD"
    elif avg_delta < -0.05:
        direction = "DOWNWARD"
    else:
        direction = "STABLE"

    # Instability score (0–100)
    instability = min(100.0, max_delta * 100.0)

    drift = {
        "ip": ip,
        "window_hours": hours,
        "samples": len(dns_deltas),
        "avg_dns_ratio_delta": round(avg_delta, 3),
        "max_dns_ratio_delta": round(max_delta, 3),
        "direction": direction,
        "instability_score": round(instability, 1)
    }

    # Salva drift aggregato
    drift_data = _load_json(DRIFT_PATH)
    if ip not in drift_data:
        drift_data[ip] = []
    drift_entry = drift.copy()
    drift_entry["ts"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    drift_data[ip].append(drift_entry)
    _save_json(DRIFT_PATH, drift_data)

    return drift

def get_latest_drift(ip):
    """Restituisce l'ultimo drift calcolato per un IP."""
    drift_data = _load_json(DRIFT_PATH)
    entries = drift_data.get(ip, [])
    if not entries:
        return None
    return entries[-1]
