# /opt/nanobot/modules/intel_urlhaus.py
"""
URLhaus OSINT Integration
API: https://urlhaus-api.abuse.ch/
Richiede: Nessuna API key (gratuito)
"""

import requests
import time
from logger import log_debug, log_error
from modules.secret_loader import get_secret

# ============================
# API CONFIGURATION
# ============================

URLHAUS_AUTH_KEY = get_secret("URLHAUS_AUTH_KEY")
URLHAUS_BASE_URL = "https://urlhaus-api.abuse.ch/v1"
TIMEOUT = 5

# ============================
# CACHE SYSTEM (10 min)
# ============================

CACHE = {}
CACHE_TTL = 600

def cache_get(indicator):
    item = CACHE.get(indicator)
    if not item or (time.time() - item[0] > CACHE_TTL):
        return None
    return item[1]

def cache_set(indicator, data):
    CACHE[indicator] = (time.time(), data)

# ============================
# URLHAUS API FUNCTIONS
# ============================

def ti_urlhaus_host(host: str) -> dict:
    """
    Query URLhaus per un host (dominio o IP)
    """
    # Verifica Auth-Key
    if not URLHAUS_AUTH_KEY or URLHAUS_AUTH_KEY == 'la_tua_auth_key_urlhaus':
        return {"ok": False, "error": "Auth-Key non configurata", "malicious": False}
    
    cached = cache_get(f"host:{host}")
    if cached:
        return cached
    
    try:
        url = f"{URLHAUS_BASE_URL}/host/"
        data = {"host": host}
        
        headers = {'User-Agent': 'Nanobot-SOC/1.0'}
        if URLHAUS_AUTH_KEY and URLHAUS_AUTH_KEY != 'la_tua_auth_key_urlhaus':
            headers['Auth-Key'] = URLHAUS_AUTH_KEY
        r = requests.post(url, data=data, headers=headers, timeout=TIMEOUT)
        
        if r.status_code != 200:
            return {"ok": False, "error": f"HTTP {r.status_code}"}
        
        result_data = r.json()
        query_status = result_data.get("query_status")
        
        result = {
            "ok": True,
            "host": host,
            "query_status": query_status,
            "urls": [],
            "blacklists": result_data.get("blacklists", {}),
            "urlhaus_reference": result_data.get("urlhaus_reference")
        }
        
        if query_status in ["no_results", "unknown"]:
            result["malicious"] = False
        elif query_status == "ok":
            result["malicious"] = True
            urls = result_data.get("urls", [])
            result["urls"] = [u.get("url") for u in urls[:10] if u.get("url")]
        
        cache_set(f"host:{host}", result)
        log_debug(f"[URLHAUS] Query OK per {host}: status={query_status}")
        return result
        
    except requests.exceptions.Timeout:
        log_error(f"[URLHAUS] Timeout per {host}")
        return {"ok": False, "error": "Timeout"}
    except Exception as e:
        log_error(f"[URLHAUS] Errore per {host}: {e}")
        return {"ok": False, "error": str(e)}

def ti_urlhaus_url(url_to_check: str) -> dict:
    """
    Query URLhaus per un URL specifico
    """
    cached = cache_get(f"url:{url_to_check}")
    if cached:
        return cached
    
    try:
        url = f"{URLHAUS_BASE_URL}/url/"
        data = {"url": url_to_check}
        
        headers = {'User-Agent': 'Nanobot-SOC/1.0'}
        if URLHAUS_AUTH_KEY and URLHAUS_AUTH_KEY != 'la_tua_auth_key_urlhaus':
            headers['Auth-Key'] = URLHAUS_AUTH_KEY
        r = requests.post(url, data=data, headers=headers, timeout=TIMEOUT)
        
        if r.status_code != 200:
            return {"ok": False, "error": f"HTTP {r.status_code}"}
        
        result_data = r.json()
        query_status = result_data.get("query_status")
        
        result = {
            "ok": True,
            "url": url_to_check,
            "query_status": query_status,
            "malicious": False,
            "threat": None,
            "tags": [],
            "url_status": None,
            "date_added": None,
            "urlhaus_link": result_data.get("urlhaus_link")
        }
        
        if query_status == "ok":
            result["malicious"] = True
            result["threat"] = result_data.get("threat")
            result["tags"] = result_data.get("tags", [])
            result["url_status"] = result_data.get("url_status")
            result["date_added"] = result_data.get("date_added")
        
        cache_set(f"url:{url_to_check}", result)
        log_debug(f"[URLHAUS] Query OK per URL: status={query_status}")
        return result
        
    except requests.exceptions.Timeout:
        log_error(f"[URLHAUS] Timeout per URL")
        return {"ok": False, "error": "Timeout"}
    except Exception as e:
        log_error(f"[URLHAUS] Errore per URL: {e}")
        return {"ok": False, "error": str(e)}

def ti_urlhaus_payload(signature: str) -> dict:
    """
    Query URLhaus per payload con una specifica signature (malware family)
    """
    try:
        url = f"{URLHAUS_BASE_URL}/payload/"
        data = {"signature": signature}
        
        headers = {'User-Agent': 'Nanobot-SOC/1.0'}
        if URLHAUS_AUTH_KEY and URLHAUS_AUTH_KEY != 'la_tua_auth_key_urlhaus':
            headers['Auth-Key'] = URLHAUS_AUTH_KEY
        r = requests.post(url, data=data, headers=headers, timeout=TIMEOUT)
        
        if r.status_code != 200:
            return {"ok": False, "error": f"HTTP {r.status_code}"}
        
        result_data = r.json()
        
        return {
            "ok": True,
            "signature": signature,
            "query_status": result_data.get("query_status"),
            "payloads": result_data.get("payloads", [])
        }
        
    except Exception as e:
        log_error(f"[URLHAUS] Errore payload per {signature}: {e}")
        return {"ok": False, "error": str(e)}
