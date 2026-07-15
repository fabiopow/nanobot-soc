"""
UBA Correlation Engine v1.0
Arricchisce gli alert UBA con dati provenienti da altri motori del SOC
(Persona Engine, JA3, GeoIP, External Risk).
"""
import os
import json

def enrich_alert_context(ip: str, username: str) -> dict:
    """
    Cerca dati di correlazione per l'IP e l'utente forniti.
    """
    context = {
        "persona_risk": "N/A",
        "ja3_status": "N/A",
        "geo_info": "N/A"
    }
    
    # Se l'IP non è localhost, proviamo a correlare con la Persona Engine
    if ip and ip != "localhost":
        # Esempio: lettura semplificata dai dati della persona (se disponibili in formato JSON)
        # In un'architettura completa, questo farebbe una chiamata API o leggerebbe un DB condiviso
        persona_risk_file = "/opt/nanobot/data/persona_risk.json"
        if os.path.exists(persona_risk_file):
            try:
                with open(persona_risk_file, 'r') as f:
                    persona_data = json.load(f)
                    # Cerca l'IP nei dati della persona
                    if isinstance(persona_data, dict) and ip in persona_data:
                        ip_data = persona_data[ip]
                        if isinstance(ip_data, list) and len(ip_data) > 0:
                            latest = ip_data[-1]
                            context["persona_risk"] = f"{latest.get('risk_score', 'N/A')} ({latest.get('risk_level', 'N/A')})"
            except Exception:
                pass # Silenzioso in caso di errore di lettura
        
        context["geo_info"] = "External IP (Check OSINT)"
        context["ja3_status"] = "To be correlated"
    else:
        context["geo_info"] = "Localhost / Internal"
        
    return context
