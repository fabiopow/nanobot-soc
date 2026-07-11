# modules/persona_stability.py
# Persona Stability Index v1.0 — Behavioral Stability Scoring

import json
import os
from statistics import variance
from datetime import datetime, timedelta

DELTA_PATH = "/opt/nanobot/data/persona_delta.json"
DRIFT_PATH = "/opt/nanobot/data/persona_drift.json"
STABILITY_PATH = "/opt/nanobot/data/persona_stability.json"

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

def calculate_stability(ip, hours=24):
    delta_data = _load_json(DELTA_PATH)
    drift_data = _load_json(DRIFT_PATH)

    deltas = delta_data.get(ip, [])
    drifts = drift_data.get(ip, [])

    cutoff = datetime.now() - timedelta(hours=hours)

    dns_deltas = []
    for d in deltas:
        ts = d.get("ts")
        try:
            ts = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        except:
            continue
        if ts >= cutoff:
            dns_deltas.append(float(d["delta"].get("dns_ratio_delta", 0)))

    if not dns_deltas:
        psi = 100.0
        stability = "HIGHLY_STABLE"
    else:
        try:
            var = variance(dns_deltas)
        except:
            var = 0.0

        latest_drift = drifts[-1] if drifts else None
        instability = latest_drift.get("instability_score", 0) if latest_drift else 0

        psi_raw = max(0.0, 100.0 - (var * 100.0) - instability)
        psi = round(min(100.0, psi_raw), 1)

        if psi >= 80:
            stability = "HIGHLY_STABLE"
        elif psi >= 50:
            stability = "STABLE"
        elif psi >= 20:
            stability = "UNSTABLE"
        else:
            stability = "HIGHLY_UNSTABLE"

    entry = {
        "ip": ip,
        "psi": psi,
        "stability": stability,
        "samples": len(dns_deltas),
        "window_hours": hours,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    stability_data = _load_json(STABILITY_PATH)
    if ip not in stability_data:
        stability_data[ip] = []
    stability_data[ip].append(entry)
    _save_json(STABILITY_PATH, stability_data)

    return entry

def get_latest_stability(ip):
    data = _load_json(STABILITY_PATH)
    entries = data.get(ip, [])
    if not entries:
        return None
    return entries[-1]
