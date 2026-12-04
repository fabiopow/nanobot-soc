"""
UBA Risk Engine v1.0
Calcola il punteggio di rischio complessivo (0-100) e il livello di severità
basandosi sui pesi delle anomalie rilevate.
"""

def calculate_risk_level(total_weight: int) -> dict:
    """
    Converte il peso cumulativo delle anomalie in un Risk Score e un livello leggibile.
    """
    score = min(total_weight, 100) # Cap a 100
    
    if score >= 80:
        return {"score": score, "level": "CRITICAL", "color": "#f85149", "icon": "🚨"}
    elif score >= 60:
        return {"score": score, "level": "HIGH", "color": "#f85149", "icon": "🔴"}
    elif score >= 40:
        return {"score": score, "level": "MEDIUM", "color": "#d29922", "icon": "🟠"}
    elif score >= 20:
        return {"score": score, "level": "LOW", "color": "#58a6ff", "icon": "🔵"}
    else:
        return {"score": score, "level": "INFO", "color": "#8b949e", "icon": "⚪"}
