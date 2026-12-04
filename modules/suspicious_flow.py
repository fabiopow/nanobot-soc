# modules/suspicious_flow.py
# Scoring avanzato dei flussi (0–100)

def score_flow(src, dst, count, reverse_count, mitre, ja3, ja3s, extracted_files, timeline_len):
    """
    Calcola uno score di sospetto per un flusso.
    Punteggio basato su:
    - volume
    - sbilanciamento
    - MITRE
    - TLS JA3/JA3S
    - file estratti
    - densità timeline
    """

    score = 0

    # Volume
    if count + reverse_count > 1000:
        score += 30
    elif count + reverse_count > 300:
        score += 20
    elif count + reverse_count > 100:
        score += 10

    # Sbilanciamento
    if reverse_count > 0:
        ratio = max(count, reverse_count) / min(count, reverse_count)
        if ratio > 10:
            score += 20
        elif ratio > 5:
            score += 10

    # MITRE
    if mitre:
        score += 20

    # TLS
    if src in ja3 or dst in ja3:
        score += 10
    if src in ja3s or dst in ja3s:
        score += 10

    # File estratti
    if extracted_files:
        score += 10

    # Timeline densa
    if timeline_len > 5000:
        score += 20
    elif timeline_len > 2000:
        score += 10

    return min(score, 100)
