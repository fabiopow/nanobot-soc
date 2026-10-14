# modules/persona_stability_v2.py

import math
from statistics import mean

# ================================
#   Persona Stability v2 (PSI v2)
# ================================
# Componenti:
# 1. Weighted Event Stability (WES)
# 2. Temporal Stability Window (TSW)
# 3. Behavioral Jitter Detection (BJD)
# 4. Persona Drift Influence (PDI)
# 5. Risk‑Weighted Stability (RWS)
# 6. Exponential Smoothing (EMA)
# 7. Stability Classification v2
# ================================

EVENT_WEIGHTS = {
    "dns": 1,
    "tls": 2,
    "ja3": 3,
    "process": 4,
    "alert": 5
}

def weighted_event_stability(events):
    """Calcola stabilità pesata degli eventi."""
    if not events:
        return 50  # fallback neutro

    weighted_scores = []
    weights = []

    for e in events:
        etype = e.get("type", "dns")
        w = EVENT_WEIGHTS.get(etype, 1)
        score = e.get("score", 50)

        weighted_scores.append(score * w)
        weights.append(w)

    return sum(weighted_scores) / sum(weights)


def temporal_window(events):
    """Finestra temporale dinamica."""
    n = len(events)
    if n >= 200:
        return events[-60:]   # host molto attivo → finestra corta
    if n >= 100:
        return events[-80:]
    if n >= 50:
        return events[-100:]
    return events[-150:]      # host poco attivo → finestra lunga


def behavioral_jitter(events):
    """Rileva oscillazioni comportamentali."""
    if len(events) < 5:
        return 0

    ratios = [e.get("ratio", 0) for e in events]
    diffs = [abs(ratios[i] - ratios[i-1]) for i in range(1, len(ratios))]
    jitter = mean(diffs)

    return min(jitter * 2, 30)  # max penalità 30


def drift_influence(drift_score):
    """Influenza del drift sul PSI."""
    if drift_score > 0:
        return -min(drift_score * 0.4, 25)
    return min(abs(drift_score) * 0.3, 20)


def risk_weight(risk_score):
    """Influenza del rischio sul PSI."""
    return -min(risk_score * 0.3, 30)


def exponential_smoothing(new, old, alpha=0.35):
    """EMA smoothing."""
    return alpha * new + (1 - alpha) * old


def classify_psi(psi):
    """Classificazione avanzata."""
    if psi >= 85:
        return "HIGH_STABILITY"
    if psi >= 60:
        return "MEDIUM_STABILITY"
    if psi >= 40:
        return "LOW_STABILITY"
    return "CRITICAL_INSTABILITY"


def calculate_persona_stability_v2(events, drift_score=0, risk_score=0, previous_psi=50):
    """Calcolo completo PSI v2."""
    # 1. Finestra dinamica
    window = temporal_window(events)

    # 2. Stabilità pesata
    wes = weighted_event_stability(window)

    # 3. Jitter
    jitter_penalty = behavioral_jitter(window)

    # 4. Drift
    drift_adj = drift_influence(drift_score)

    # 5. Rischio
    risk_adj = risk_weight(risk_score)

    # 6. Composizione
    psi_raw = wes - jitter_penalty + drift_adj + risk_adj
    psi_raw = max(0, min(100, psi_raw))

    # 7. Smoothing
    psi_final = exponential_smoothing(psi_raw, previous_psi)

    # 8. Classificazione
    stability_class = classify_psi(psi_final)

    return {
        "psi": round(psi_final, 2),
        "psi_raw": round(psi_raw, 2),
        "wes": round(wes, 2),
        "jitter_penalty": round(jitter_penalty, 2),
        "drift_adj": round(drift_adj, 2),
        "risk_adj": round(risk_adj, 2),
        "class": stability_class
    }
