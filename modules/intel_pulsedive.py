# /opt/nanobot/modules/intel_pulsedive.py
"""
Pulsedive OSINT Integration
API: https://pulsedive.com/api
Richiede: API key (gratuita)
"""

import requests
import time
import base64
from modules.secret_loader import get_secret
from logger import log_debug, log_error

# ============================
# API CONFIGURATION
# ============================

PULSEDIVE_API_KEY = get_secret("PULSEDIVE")
PULSEDIVE_BASE_URL = "https://pulsedive.com/api"
TIMEOUT = 5

# ============================
# CACHE SYSTEM (15 min)
# ============================

CACHE = {}
CACHE_TTL = 900

def cache_get(indicator):
    item = CACHE.get(indicator)
    if not item or (time.time() - item[0] > CACHE_TTL):
        return None
    return item[1]

def cache_set(indicator, data):
    CACHE[indicator] = (time.time(), data)

# ============================
# PULSEDIVE API FUNCTIONS
# ============================

def ti_pulsedive(indicator: str) -> dict:
    """
    Query Pulsedive per un indicatore (IP, dominio, URL, hash)
    """
    if not PULSEDIVE_API_KEY:
        return {"ok": False, "error": "No API key"}
    
    cached = cache_get(indicator)
    if cached:
        return cached
    
    try:
        indicator_b64 = base64.b64encode(indicator.encode()).decode()
        
        url = f"{PULSEDIVE_BASE_URL}/indicator.php"
        params = {
            "key": PULSEDIVE_API_KEY,
            "indicator": indicator_b64
        }
        
        r = requests.get(url, params=params, timeout=TIMEOUT)
        
        if r.status_code == 404:
            # Indicatore non trovato nel database (risultato valido)
            return {"ok": True, "risk": "unknown", "found": False}
        elif r.status_code != 200:
            return {"ok": False, "error": f"HTTP {r.status_code}"}
        
        data = r.json()
        
        result = {
            "ok": True,
            "indicator": indicator,
            "iid": data.get("iid"),
            "type": data.get("type"),
            "risk": data.get("risk"),
            "risk_color": data.get("riskcolor"),
            "retstamp": data.get("retstamp"),
            "source": data.get("source"),
            "threats": [],
            "feeds": [],
            "attributes": data.get("attributes", {})
        }
        
        if "threats" in data and data["threats"]:
            result["threats"] = [t.get("name") for t in data["threats"] if t.get("name")]
        
        if "feeds" in data and data["feeds"]:
            result["feeds"] = [f.get("name") for f in data["feeds"] if f.get("name")]
        
        cache_set(indicator, result)
        log_debug(f"[PULSEDIVE] Query OK per {indicator}: risk={result.get('risk')}")
        return result
        
    except requests.exceptions.Timeout:
        log_error(f"[PULSEDIVE] Timeout per {indicator}")
        return {"ok": False, "error": "Timeout"}
    except Exception as e:
        log_error(f"[PULSEDIVE] Errore per {indicator}: {e}")
        return {"ok": False, "error": str(e)}

def ti_pulsedive_risk(indicator: str) -> dict:
    """
    Versione semplificata che restituisce solo il risk score
    """
    result = ti_pulsedive(indicator)
    
    if not result.get("ok"):
        return {"ok": False, "risk": "unknown"}
    
    if not result.get("found", True):
        return {"ok": True, "risk": "unknown", "score": 0, "found": False}
    
    risk = result.get("risk", "unknown")
    
    risk_scores = {
        "critical": 100,
        "high": 75,
        "medium": 50,
        "low": 25,
        "info": 10,
        "unknown": 0
    }
    
    return {
        "ok": True,
        "risk": risk,
        "score": risk_scores.get(risk.lower(), 0),
        "threats": result.get("threats", []),
        "feeds": result.get("feeds", [])
    }

def ti_pulsedive_scan(indicator: str) -> dict:
    """
    Esegue una scansione on-demand (non salva nel database Pulsedive)
    """
    if not PULSEDIVE_API_KEY:
        return {"ok": False, "error": "No API key"}
    
    try:
        indicator_b64 = base64.b64encode(indicator.encode()).decode()
        
        url = f"{PULSEDIVE_BASE_URL}/analyze.php"
        params = {
            "key": PULSEDIVE_API_KEY,
            "indicator": indicator_b64
        }
        
        r = requests.get(url, params=params, timeout=TIMEOUT)
        
        if r.status_code == 404:
            # Indicatore non trovato nel database (risultato valido)
            return {"ok": True, "risk": "unknown", "found": False}
        elif r.status_code != 200:
            return {"ok": False, "error": f"HTTP {r.status_code}"}
        
        data = r.json()
        
        return {
            "ok": True,
            "indicator": indicator,
            "status": data.get("status"),
            "results": data.get("results", {})
        }
        
    except Exception as e:
        log_error(f"[PULSEDIVE] Errore scan per {indicator}: {e}")
        return {"ok": False, "error": str(e)}
