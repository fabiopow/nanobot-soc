import geoip2.database
import os
from logger import log_error

# --- CONFIGURAZIONE PATH (Sincronizzati con /opt/nanobot/data) ---
GEO_CITY_DB = '/opt/nanobot/data/GeoLite2-City.mmdb'
GEO_ASN_DB = '/opt/nanobot/data/GeoLite2-ASN.mmdb'

# Inizializzazione Reader Persistenti (Zero-IO Overhead durante il loop)
try:
    reader_city = geoip2.database.Reader(GEO_CITY_DB) if os.path.exists(GEO_CITY_DB) else None
    reader_asn = geoip2.database.Reader(GEO_ASN_DB) if os.path.exists(GEO_ASN_DB) else None
except Exception:
    log_error("[GEOIP] Errore critico inizializzazione database DB mancante o corrotto")
    reader_city = None
    reader_asn = None

def get_params(ip):
    """Estrae dati geografici e infrastrutturali completi."""
    data = {
        "city": "Unknown",
        "region": "N/A",
        "country": "Unknown",
        "code": "UN",
        "isp": "Unknown",
        "lat": 0.0,
        "lon": 0.0,
        "timezone": "UTC",
        "flag": "🏳️",
        "maps_url": None
    }

    # Gestione IP privati e loopback
    if not ip or ip.startswith(("127.", "192.168.", "10.", "172.16.", "169.254.")):
        data["city"] = "Local Network"
        data["isp"] = "Internal Interface"
        data["region"] = "LAN"
        return data

    try:
        # 1. LOOKUP CITY (Usando il reader persistente)
        if reader_city:
            try:
                res = reader_city.city(ip)
                data["city"] = res.city.names.get('en', res.city.name or "Unknown")
                data["country"] = res.country.names.get('en', res.country.name or "Unknown")
                data["code"] = res.country.iso_code or "UN"
                if res.subdivisions:
                    data["region"] = res.subdivisions.most_specific.names.get('en', "N/A")
                data["lat"] = res.location.latitude or 0.0
                data["lon"] = res.location.longitude or 0.0
                data["flag"] = _get_flag(data["code"])
            except:
                pass

        # 2. LOOKUP ASN
        if reader_asn:
            try:
                res_asn = reader_asn.asn(ip)
                data["isp"] = res_asn.autonomous_system_organization or "Unknown"
            except:
                pass

    except Exception:
        # Silenzioso per evitare log massivi durante gli scan
        pass

    return data

def _get_flag(code):
    """Converte codice ISO in emoji bandiera"""
    if not code or code == "UN": return "🏳️"
    try:
        return "".join(chr(ord(c) + 127397) for c in code.upper())
    except:
        return "🏳️"

def geoip_lookup(ip):
    """
    Wrapper sicuro per geolocalizzazione.
    Restituisce None immediatamente se l'input non è un IP pubblico valido.
    Evita eccezioni costose da get_params per IP privati/domini.
    """
    import ipaddress
    
    # 1. Controllo tipo base
    if not isinstance(ip, str):
        return None
        
    # 2. Rimuovi spazi bianchi inutili
    ip_clean = ip.strip()
    
    # 3. Se contiene caratteri tipici dei domini/URL e non sembra un IP numerico puro
    # (Nota: Questa è una euristica veloce. Il check successivo con ipaddress è definitivo)
    if any(c.isalpha() for c in ip_clean) and ':' not in ip_clean:
        # Potrebbe essere un dominio come google.com -> Non è un IP
        # Ma attenzione: IPv6 ha lettere. Dobbiamo distinguere.
        pass 

    try:
        # 4. Validazione rigorosa con modulo standard python
        obj = ipaddress.ip_address(ip_clean)
        
        # 5. Ignora silenziosamente IP Privati, Loopback, Multicast, Riservati
        if not obj.is_global:
            return None
            
    except ValueError:
        # Non è un indirizzo IP valido (es. è un dominio o stringa spazzatura)
        return None

    # Solo se siamo qui, l'IP è valido E PUBBLICO. Chiamiamo la logica pesante.
    try:
        params = get_params(ip_clean)
        return params
    except Exception as e:
        # Logga solo errori veri e propri (non previsti), non i normali miss
        print(f"[GEOIP ERROR] Unexpected error for public IP {ip_clean}: {e}")
        return None


