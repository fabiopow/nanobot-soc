# modules/persona_engine_delta.py
# Behavioral Delta Engine v1.0 — Micro‑Variation Detector

import json
import os
from datetime import datetime

DELTA_PATH = "/opt/nanobot/data/persona_delta.json"

def load_delta():
    if not os.path.exists(DELTA_PATH):
        return {}
    try:
        with open(DELTA_PATH, "r") as f:
            return json.load(f)
    except:
        return {}

def save_delta(data):
    with open(DELTA_PATH, "w") as f:
        json.dump(data, f, indent=2)

def compute_delta(prev, curr):
    delta = {}

    # DNS Ratio
    try:
        pr = float(prev.get("dns_ratio", 0))
        cr = float(curr.get("dns_ratio", 0))
        delta["dns_ratio_delta"] = round(cr - pr, 3)
    except:
        delta["dns_ratio_delta"] = 0

    # TLS Entropy
    try:
        pe = float(prev.get("tls_entropy", 0))
        ce = float(curr.get("tls_entropy", 0))
        delta["tls_entropy_delta"] = round(ce - pe, 3)
    except:
        delta["tls_entropy_delta"] = 0

    # Unique Domains
    try:
        pd = int(prev.get("unique_domains", 0))
        cd = int(curr.get("unique_domains", 0))
        delta["unique_domains_delta"] = cd - pd
    except:
        delta["unique_domains_delta"] = 0

    # Protocol Mix
    try:
        pm = prev.get("protocol_mix", {})
        cm = curr.get("protocol_mix", {})
        delta["protocol_mix_delta"] = {
            k: round(cm.get(k, 0) - pm.get(k, 0), 3)
            for k in set(pm.keys()).union(cm.keys())
        }
    except:
        delta["protocol_mix_delta"] = {}

    # JA3 Fingerprint Change
    delta["ja3_changed"] = prev.get("ja3") != curr.get("ja3")
    delta["ja3s_changed"] = prev.get("ja3s") != curr.get("ja3s")

    # Behavioral Tags
    prev_tags = set(prev.get("tags", []))
    curr_tags = set(curr.get("tags", []))
    delta["tags_added"] = list(curr_tags - prev_tags)
    delta["tags_removed"] = list(prev_tags - curr_tags)

    return delta

def record_delta(ip, prev, curr):
    data = load_delta()
    delta = compute_delta(prev, curr)

    entry = {
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "delta": delta
    }

    if ip not in data:
        data[ip] = []

    data[ip].append(entry)
    save_delta(data)

    return delta
