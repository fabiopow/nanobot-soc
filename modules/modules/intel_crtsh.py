# /opt/nanobot/modules/intel_crtsh.py
"""
CRT.sh OSINT Integration
API: https://crt.sh/
Richiede: Nessuna API key (gratuito)
Utilità: Certificate transparency, subdomain discovery
"""

import requests
import time
from logger import log_debug, log_error

# ============================
# API CONFIGURATION
# ============================

CRTSH_BASE_URL = "https://crt.sh"
TIMEOUT = 60

# ============================
# CACHE SYSTEM (30 min)
# ============================

CACHE = {}
CACHE_TTL = 1800

def cache_get(domain):
    item = CACHE.get(domain)
    if not item or (time.time() - item[0] > CACHE_TTL):
        return None
    return item[1]

def cache_set(domain, data):
    CACHE[domain] = (time.time(), data)

# ============================
# CRT.SH API FUNCTIONS
# ============================

def ti_crtsh_certificates(domain: str) -> dict:
    """
    Query CRT.sh per certificati di un dominio
    """
    cached = cache_get(f"certs:{domain}")
    if cached:
        return cached
    
    try:
        url = CRTSH_BASE_URL
        params = {"q": domain, "output": "json"}
        headers = {
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0',
            'Accept': 'application/json'
        }
        
        r = requests.get(url, params=params, headers=headers, timeout=TIMEOUT)
        
        if r.status_code != 200:
            return {"ok": False, "error": f"HTTP {r.status_code}"}
        
        certs = r.json()
        
        result = {
            "ok": True,
            "domain": domain,
            "count": len(certs),
            "certificates": []
        }
        
        for cert in certs[:50]:
            cert_info = {
                "id": cert.get("id"),
                "name_value": cert.get("name_value"),
                "issuer_ca_id": cert.get("issuer_ca_id"),
                "issuer_name": cert.get("issuer_name"),
                "not_before": cert.get("not_before"),
                "not_after": cert.get("not_after"),
                "serial_number": cert.get("serial_number")
            }
            result["certificates"].append(cert_info)
        
        cache_set(f"certs:{domain}", result)
        log_debug(f"[CRT.SH] Query OK per {domain}: {len(certs)} certificati")
        return result
        
    except requests.exceptions.Timeout:
        log_error(f"[CRT.SH] Timeout per {domain}")
        return {"ok": False, "error": "Timeout"}
    except Exception as e:
        log_error(f"[CRT.SH] Errore per {domain}: {e}")
        return {"ok": False, "error": str(e)}

def ti_crtsh_subdomains(domain: str) -> dict:
    """
    Estrae tutti i subdomini unici dai certificati
    """
    certs_result = ti_crtsh_certificates(domain)
    
    if not certs_result.get("ok"):
        return certs_result
    
    subdomains = set()
    
    for cert in certs_result.get("certificates", []):
        name_value = cert.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower()
            if name and name.endswith(domain):
                subdomains.add(name)
    
    result = {
        "ok": True,
        "domain": domain,
        "count": len(subdomains),
        "subdomains": sorted(list(subdomains))
    }
    
    log_debug(f"[CRT.SH] Trovati {len(subdomains)} subdomini per {domain}")
    return result

def ti_crtsh_expired(domain: str) -> dict:
    """
    Trova certificati scaduti per un dominio
    """
    certs_result = ti_crtsh_certificates(domain)
    
    if not certs_result.get("ok"):
        return certs_result
    
    expired = []
    now = time.time()
    
    for cert in certs_result.get("certificates", []):
        not_after = cert.get("not_after")
        if not_after:
            try:
                expiry_time = time.mktime(time.strptime(not_after, "%Y-%m-%dT%H:%M:%S"))
                if expiry_time < now:
                    expired.append(cert)
            except:
                pass
    
    result = {
        "ok": True,
        "domain": domain,
        "count": len(expired),
        "expired_certificates": expired
    }
    
    log_debug(f"[CRT.SH] Trovati {len(expired)} certificati scaduti per {domain}")
    return result

def ti_crtsh_recent(domain: str, days: int = 30) -> dict:
    """
    Trova certificati emessi recentemente
    """
    certs_result = ti_crtsh_certificates(domain)
    
    if not certs_result.get("ok"):
        return certs_result
    
    recent = []
    now = time.time()
    cutoff = now - (days * 86400)
    
    for cert in certs_result.get("certificates", []):
        entry_timestamp = cert.get("entry_timestamp")
        if entry_timestamp:
            try:
                cert_time = time.mktime(time.strptime(entry_timestamp, "%Y-%m-%dT%H:%M:%S"))
                if cert_time >= cutoff:
                    recent.append(cert)
            except:
                pass
    
    result = {
        "ok": True,
        "domain": domain,
        "days": days,
        "count": len(recent),
        "recent_certificates": recent
    }
    
    log_debug(f"[CRT.SH] Trovati {len(recent)} certificati recenti per {domain}")
    return result
