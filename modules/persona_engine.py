"""
Persona Engine v14.10 - Behavioral Profile Manager
Gestisce il caricamento e la generazione dei profili Persona per ogni IP.
"""

import os
import json
import logging
from datetime import datetime
from modules.correlation import correlate_ip

logger = logging.getLogger("nanobot")

CACHE_DIR = "/opt/nanobot/cache"

def load_persona_cache(ip):
    """
    Carica il profilo Persona completo per un IP.
    Combina dati dalla cache locale con analisi live di correlate_ip().
    """
    try:
        # 1. Carica dati grezzi dalla cache
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        raw_data = {}
        
        if os.path.exists(cache_file):
            with open(cache_file, 'r') as f:
                raw_data = json.load(f)
        
        # 2. Ottieni profilo comportamentale live da correlate_ip
        try:
            correlation_data = correlate_ip(ip)
            persona_status = correlation_data.get("persona_status", "UNKNOWN")
            dns_ratio = correlation_data.get("dns_ratio")
            asset_label = correlation_data.get("asset_label", "Unknown Asset")
        except Exception as e:
            logger.warning(f"[PERSONA_ENGINE] Errore correlate_ip per {ip}: {e}")
            persona_status = "UNKNOWN"
            dns_ratio = None
            asset_label = "Unknown Asset"
        
        # 3. Calcola score e reasons
        score = 0
        reasons = []
        
        if "STEALTH" in persona_status:
            score = 85
            reasons.append("🚨 Assenza totale di DNS → comunicazioni dirette")
        elif "LOW_COVERAGE" in persona_status:
            score = 45
            reasons.append("⚠️ Copertura DNS insufficiente")
        else:
            score = 10
            reasons.append("✅ Traffico coerente con risoluzione DNS standard")
        
        # 4. Costruisci profilo completo
        profile = {
            "ip": ip,
            "persona": persona_status,
            "persona_status": persona_status,
            "score": score,
            "dns_ratio": dns_ratio,
            "asset_label": asset_label,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "reasons": reasons,
            "persona_reasons": reasons,
            # Dati grezzi dalla cache
            "dns_count": raw_data.get("dns_count", 0),
            "bytes_out": raw_data.get("bytes_out", 0),
            "ports": raw_data.get("ports", []),
            "baseline_z": raw_data.get("baseline_z", 0)
        }
        
        return profile
        
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore caricamento profilo per {ip}: {e}")
        return None

def save_persona_cache(ip, data):
    """Salva dati grezzi nella cache (usato da /profile)."""
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        with open(cache_file, 'w') as f:
            json.dump(data, f)
        return True
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore salvataggio cache per {ip}: {e}")
        return False

def get_all_personas():
    """Restituisce tutti i profili Persona salvati."""
    personas = {}
    try:
        if not os.path.exists(CACHE_DIR):
            return personas
        
        for filename in os.listdir(CACHE_DIR):
            if filename.startswith("last_profile_") and filename.endswith(".json"):
                ip = filename.replace("last_profile_", "").replace(".json", "")
                profile = load_persona_cache(ip)
                if profile:
                    personas[ip] = profile
        
        return personas
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore caricamento tutte le personas: {e}")
        return personas

def reset_persona(ip):
    """Resetta il profilo Persona per un IP."""
    try:
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        if os.path.exists(cache_file):
            os.remove(cache_file)
            logger.info(f"[PERSONA_ENGINE] Reset profilo per {ip}")
            return True
        return False
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore reset profilo per {ip}: {e}")
        return False
