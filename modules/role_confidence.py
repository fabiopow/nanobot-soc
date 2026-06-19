# modules/role_confidence.py
# Calcolo avanzato della confidence del ruolo host

def calculate_role_confidence(sent, recv):
    """
    Calcola la confidence del ruolo host usando:
    - sbilanciamento del traffico
    - normalizzazione
    - smoothing per evitare valori estremi
    """

    total = sent + recv
    if total == 0:
        return 0.0

    imbalance = abs(sent - recv) / total

    # smoothing per evitare valori troppo estremi
    confidence = (imbalance * 0.85) + 0.15

    return round(confidence, 2)
