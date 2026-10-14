# /opt/nanobot/modules/intel/dns_analyzer.py

import logging
from modules.intelligence_v2 import calculate_shannon_entropy

logger = logging.getLogger("nanobot.dns_analyzer")

def analyze_dns_query(query):
    """
    Analisi DNS per Nanobot v14.
    - Entropia (Shannon)
    - DGA Detection (soglie dinamiche)
    - Beaconing Score (placeholder)
    - Status (clean / suspicious / malicious)
    """

    if not query or not isinstance(query, str):
        return {
            "query": query,
            "entropy": 0.0,
            "is_dga": False,
            "status": "invalid",
            "beaconing_score": 0.0
        }

    # 1. Calcolo entropia (centralizzato)
    entropy = calculate_shannon_entropy(query)

    # 2. DGA Detection (v14: soglie dinamiche)
    is_dga = False

    # Soglia primaria
    if entropy > 3.9:
        is_dga = True

    # Soglia secondaria (domini lunghi)
    elif len(query) > 35 and entropy > 3.6:
        is_dga = True

    # 3. Status finale
    if is_dga:
        status = "malicious"
    elif entropy > 3.4:
        status = "suspicious"
    else:
        status = "clean"

    # 4. Risposta normalizzata per il Fusion Engine
    return {
        "query": query,
        "entropy": entropy,
        "is_dga": is_dga,
        "status": status,
        "beaconing_score": 0.0  # Popolato dal modulo timeline
    }
