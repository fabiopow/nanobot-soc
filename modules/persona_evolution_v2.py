# modules/persona_evolution_v2.py

from statistics import mean
from modules.persona_evolution import load_persona_history
from modules.persona_trend_v2 import persona_trend_v2

# ============================================
#   Persona Evolution v2 — Behavioral Shift Engine
# ============================================
# Rileva:
# - Shift comportamentali
# - Transizioni di stato
# - PSI shift (major/minor)
# - Accelerazione
# - Flip pattern
# - Escalation rischio
# - Drift influence
# - Previsione breve termine
# ============================================

def detect_status_shift(prev, curr):
    if prev != curr:
        return f"{prev} → {curr}"
    return "NO_SHIFT"


def detect_psi_shift(prev, curr):
    delta = curr - prev
    if abs(delta) >= 10:
        severity = "MAJOR_SHIFT"
    elif abs(delta) >= 5:
        severity = "MINOR_SHIFT"
    else:
        severity = "STABLE"
    return delta, severity


def detect_acceleration(psi_values):
    if len(psi_values) < 3:
        return 0
    return round((psi_values[-1] - psi_values[-2]) - (psi_values[-2] - psi_values[-3]), 2)


def detect_flips(psi_values):
    flips = 0
    for i in range(2, len(psi_values)):
        if (psi_values[i] - psi_values[i-1]) * (psi_values[i-1] - psi_values[i-2]) < 0:
            flips += 1
    return flips


def detect_risk_escalation(prev_score, curr_score):
    if curr_score > prev_score:
        return f"{prev_score} → {curr_score}"
    return "NO_ESCALATION"


def short_term_projection(prev, curr):
    return round(curr + (curr - prev) * 0.6, 2)


def persona_evolution_v2(ip):
    history = load_persona_history(ip)
    if not history or len(history) < 2:
        return {"error": "Not enough history for Evolution v2"}

    # Ultimi due snapshot
    prev = history[-2]
    curr = history[-1]

    prev_status = prev.get("persona_status", "UNKNOWN")
    curr_status = curr.get("persona_status", "UNKNOWN")

    prev_psi = prev.get("psi_v2", 50)
    curr_psi = curr.get("psi_v2", 50)

    prev_score = prev.get("score", 10)
    curr_score = curr.get("score", 10)

    # Trend v2 (per accelerazione, flips, projection)
    trend = persona_trend_v2(ip)
    psi_values = trend.get("psi_values", [])

    # Componenti Evolution v2
    status_shift = detect_status_shift(prev_status, curr_status)
    psi_delta, psi_severity = detect_psi_shift(prev_psi, curr_psi)
    acceleration = detect_acceleration(psi_values)
    flips = detect_flips(psi_values)
    risk_escalation = detect_risk_escalation(prev_score, curr_score)
    projection = short_term_projection(prev_psi, curr_psi)

    return {
        "ip": ip,
        "prev_status": prev_status,
        "curr_status": curr_status,
        "status_shift": status_shift,

        "prev_psi": round(prev_psi, 2),
        "curr_psi": round(curr_psi, 2),
        "psi_delta": round(psi_delta, 2),
        "psi_severity": psi_severity,

        "acceleration": acceleration,
        "flips": flips,

        "prev_risk": prev_score,
        "curr_risk": curr_score,
        "risk_escalation": risk_escalation,

        "projection": projection,
        "timeline": psi_values[-10:],  # ultimi 10 valori PSI
    }
