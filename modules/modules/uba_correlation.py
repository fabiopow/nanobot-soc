"""
UBA Correlation Engine v2.0
Arricchisce gli alert UBA con dati provenienti dalla Persona Engine (Stability/PSI).
"""
import os
import json

PERSONA_STABILITY_FILE = "/opt/nanobot/data/persona_stability.json"

def enrich_alert_context(ip: str, username: str) -> dict:
    """
    Cerca dati di correlazione per l'IP fornito, interrogando la Persona Engine.
    """
    context = {
        "persona_stability": "N/A",
        "persona_psi": None,
        "geo_info": "Localhost / Internal"
    }
    
    # Se l'IP non è localhost, cerchiamo il PSI nella Persona Engine
    if ip and ip != "localhost":
        context["geo_info"] = "External IP"
        
        if os.path.exists(PERSONA_STABILITY_FILE):
            try:
                with open(PERSONA_STABILITY_FILE, 'r') as f:
                    stability_data = json.load(f)
                
                # Cerca l'IP nei dati di stabilità (cerca l'entry più recente)
                if isinstance(stability_data, list):
                    # Trova tutte le entry per questo IP
                    ip_entries = [entry for entry in stability_data if entry.get("ip") == ip]
                    
                    if ip_entries:
                        # Prendi l'entry più recente (ordinata per timestamp)
                        latest = max(ip_entries, key=lambda x: x.get("ts", ""))
                        psi = latest.get("psi", 100)
                        stability_label = latest.get("stability", "UNKNOWN")
                        
                        context["persona_psi"] = psi
                        context["persona_stability"] = f"{psi} ({stability_label})"
                        
                        # Se il PSI è basso, l'IP è instabile/sospetto
                        if psi < 70:
                            context["geo_info"] = "External IP (INSTABLE - Suspicious)"
                        elif psi < 90:
                            context["geo_info"] = "External IP (Moderate Stability)"
                            
            except Exception as e:
                pass # Silenzioso in caso di errore di lettura
    
    return context
