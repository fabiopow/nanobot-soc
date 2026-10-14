# modules/threat_score.py

def calculate_threat_score(suri, mitre, file, tls, timeline):
    """
    Calcola un punteggio 0–100 basato sui livelli di severità.
    """

    weights = {
        "suri": {"low": 0, "medium": 20, "high": 40},
        "mitre": {"low": 0, "medium": 25, "high": 40},
        "file": {"low": 0, "medium": 15, "high": 25},
        "tls": {"low": 0, "medium": 15, "high": 25},
        "timeline": {"low": 0, "medium": 10, "high": 20},
    }

    score = (
        weights["suri"][suri] +
        weights["mitre"][mitre] +
        weights["file"][file] +
        weights["tls"][tls] +
        weights["timeline"][timeline]
    )

    # Normalizza a 100
    score = min(score, 100)

    if score >= 75:
        label = "High"
    elif score >= 40:
        label = "Medium"
    else:
        label = "Low"

    return score, label
