# modules/persona_trend_v2.py

import math
from statistics import mean
from modules.persona_stability_v2 import calculate_persona_stability_v2
from modules.persona_evolution import load_persona_history

# ============================================
#   Persona Trend v2
# ============================================
# Analisi avanzata della direzione comportamentale:
# - Trend direction (UP / DOWN / FLAT)
# - Trend strength (0–100)
# - Stability trend (HIGH / MEDIUM / LOW)
# - Acceleration (quanto cambia velocemente)
# - Flip detection (inversioni di comportamento)
# - Short-term projection (previsione)
# ============================================

def compute_direction(values):
    """Determina la direzione del trend."""
    if len(values) < 3:
        return "FLAT"

    slope = values[-1] - values[-3]

    if slope > 5:
        return "UP"
    if slope < -5:
        return "DOWN"
    return "FLAT"


def compute_strength(values):
    """Forza del trend."""
    if len(values) < 5:
        return 20

    diffs = [values[i] - values[i-1] for i in range(1, len(values))]
    strength = mean([abs(d) for d in diffs])

    return min(100, strength * 3)


def compute_acceleration(values):
    """Accelerazione del trend."""
    if len(values) < 4:
        return 0

    accel = (values[-1] - values[-2]) - (values[-2] - values[-3])
    return round(accel, 2)


def detect_flips(values):
    """Rileva inversioni di comportamento."""
    flips = 0
    for i in range(2, len(values)):
        if (values[i] - values[i-1]) * (values[i-1] - values[i-2]) < 0:
            flips += 1
    return flips


def short_term_projection(values):
    """Previsione a breve termine."""
    if len(values) < 3:
        return values[-1]

    last = values[-1]
    delta = values[-1] - values[-2]

    projection = last + (delta * 0.6)
    return max(0, min(100, projection))


def persona_trend_v2(ip):
    """Analisi completa del trend comportamentale."""
    history = load_persona_history(ip)
    if not history:
        return {"error": "No history available"}

    psi_values = [entry.get("psi_v2", entry.get("psi", 50)) for entry in history]

    # Direzione
    direction = compute_direction(psi_values)

    # Forza
    strength = compute_strength(psi_values)

    # Accelerazione
    acceleration = compute_acceleration(psi_values)

    # Flip detection
    flips = detect_flips(psi_values)

    # Previsione
    projection = short_term_projection(psi_values)

    # Stato finale
    final_psi = psi_values[-1]
    if final_psi >= 85:
        stability = "HIGH_STABILITY"
    elif final_psi >= 60:
        stability = "MEDIUM_STABILITY"
    elif final_psi >= 40:
        stability = "LOW_STABILITY"
    else:
        stability = "CRITICAL_INSTABILITY"

    return {
        "ip": ip,
        "psi_values": psi_values[-20:],  # ultimi 20 per dashboard
        "direction": direction,
        "strength": round(strength, 2),
        "acceleration": acceleration,
        "flips": flips,
        "projection": round(projection, 2),
        "final_psi": round(final_psi, 2),
        "stability": stability
    }
