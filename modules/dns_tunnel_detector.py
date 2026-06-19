# ============================================================
#  Nanobot SOC — DNS Tunneling Detector v3.0 (Enterprise Grade)
#  Analisi avanzata DNS: entropia, struttura, payload, frequenza.
# ============================================================

import math
import re
from statistics import mean, stdev
from modules.intelligence_v2 import calculate_shannon_entropy

# 1. Whitelist dinamica
WHITELIST = {
    "nextcloud.powerhouse.ddns.net",
    "powerhouse.ddns.net",
    "microsoft.com",
    "office.net",
    "office365.com",
    "google.com",
    "gstatic.com",
    "cloudflare.com",
    "fastly.net",
    "githubusercontent.com",
    "telegram.org",
    "googleapis.com",
    "windowsupdate.com",
    "mediaset.net",
    "msf.cdn.mediaset.net",
}

def is_whitelisted(domain: str) -> bool:
    if not domain:
        return False
    domain = domain.lower().strip(".")
    return any(domain.endswith(w) for w in WHITELIST)

# 2. Pattern Recognition
BASE64_REGEX = re.compile(r"^[A-Za-z0-9+/=]+$")
HEX_REGEX = re.compile(r"^[A-Fa-f0-9]+$")

def looks_encoded(label: str) -> bool:
    return (len(label) > 15 and (BASE64_REGEX.match(label) or HEX_REGEX.match(label)))

# 3. Analisi Struttura
def domain_structure_score(domain: str) -> float:
    labels = domain.split(".")
    if len(labels) < 2:
        return 0.0
    score = 0.0
    for label in labels:
        if len(label) > 20: score += 0.5
        if looks_encoded(label): score += 1.0
        if label.isdigit(): score += 0.3
    return min(score, 5.0)

# 4. Analisi Frequenza
def frequency_score(timestamps: list) -> float:
    if not timestamps or len(timestamps) < 3:
        return 0.0
    diffs = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
    if mean(diffs) == 0:
        return 2.0
    cv = stdev(diffs) / mean(diffs)
    if cv < 0.3: return 2.0
    if cv < 1.0: return 1.0
    return 0.0

# 5. Analisi Payload
def payload_score(query: str) -> float:
    length = len(query)
    if length < 50: return 0.0
    if length < 100: return 0.5
    if length < 200: return 1.0
    return 2.0

# 6. FUNZIONE PRINCIPALE
def dns_tunnel_score(query: str, domain: str, timestamps: list = None) -> dict:
    q_clean = str(query).lower().strip(".")
    d_clean = str(domain).lower().strip(".")

    if is_whitelisted(d_clean) or is_whitelisted(q_clean):
        return {
            "score": 0, "verdict": "🟢 WHITELISTED", "entropy": 0,
            "structure": "Trusted", "payload": "Safe", "frequency": "N/A"
        }

    ent = calculate_shannon_entropy(q_clean)
    struct_val = domain_structure_score(d_clean)
    freq_val = frequency_score(timestamps or [])
    pay_val = payload_score(q_clean)

    raw = (ent * 2) + (struct_val * 5) + (freq_val * 10) + (pay_val * 10)
    score = min(int(raw), 100)

    if score < 30:
        verdict = "🟢 NOMINALE"
    elif score < 65:
        verdict = "🟠 SOSPETTO"
    else:
        verdict = "🔴 TUNNELING"

    if struct_val > 2.5:
        struct_label = "Deep-Nested"
    elif struct_val > 1.0:
        struct_label = "Multi-Level"
    else:
        struct_label = "Normal"

    return {
        "score": score,
        "verdict": verdict,
        "entropy": round(ent, 2),
        "structure": struct_label,
        "payload": "Large" if pay_val >= 1.0 else "Small",
        "frequency": "Beaconing" if freq_val > 0 else "Random",
    }
