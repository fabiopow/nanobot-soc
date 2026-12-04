# modules/persona_risk_projection.py
# Persona Risk Projection v1.1 — Predictive Behavioral Risk Engine (Dashboard‑Compatible)

import json
import os
from datetime import datetime

DELTA_PATH = "/opt/nanobot/data/persona_delta.json"
DRIFT_PATH = "/opt/nanobot/data/persona_drift.json"
STABILITY_PATH = "/opt/nanobot/data/persona_stability.json"
RISK_PATH = "/opt/nanobot/data/persona_risk.json"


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


def calculate_risk(ip):
    # --- LOAD DATA ---
    delta_data = _load_json(DELTA_PATH)
    drift_data = _load_json(DRIFT_PATH)
    stability_data = _load_json(STABILITY_PATH)

    deltas = delta_data.get(ip, [])
    drifts = drift_data.get(ip, [])
    stability_entries = stability_data.get(ip, [])

    latest_drift = drifts[-1] if drifts else None
    latest_stability = stability_entries[-1] if stability_entries else None

    # --- SIGNALS ---
    instability = latest_drift.get("instability_score", 0) if latest_drift else 0
    avg_delta = latest_drift.get("avg_dns_ratio_delta", 0) if latest_drift else 0
    psi = latest_stability.get("psi", 100) if latest_stability else 100

    # --- RISK MODEL ---
    risk_raw = (
        (instability * 0.4) +
        (abs(avg_delta) * 100 * 0.3) +
        ((100 - psi) * 0.3)
    )

    risk_score = round(min(100.0, risk_raw), 1)

    if risk_score >= 80:
        level = "CRITICAL"
    elif risk_score >= 60:
        level = "HIGH"
    elif risk_score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    # --- ENTRY (DASHBOARD‑COMPATIBLE) ---
    entry = {
        "ip": ip,
        "risk_score": risk_score,
        "risk_level": level,
        "instability": instability,
        "avg_delta": avg_delta,
        "psi": psi,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    # --- SAVE ---
    risk_data = _load_json(RISK_PATH)
    if ip not in risk_data:
        risk_data[ip] = []

    risk_data[ip].append(entry)
    _save_json(RISK_PATH, risk_data)

    return entry


def get_latest_risk(ip):
    data = _load_json(RISK_PATH)
    entries = data.get(ip, [])
    if not entries:
        return None
    return entries[-1]
