# ---------------------------------------------------------
# ASN LOOKUP LOCAL-FIRST (V4.2 - SOC Integrated)
# ---------------------------------------------------------
import geoip2.database
import os
from logger import log_error, log_debug
from modules.geoip import get_params

# Cache in memoria per evitare letture disco ripetitive
ASN_CACHE = {}

# UNIFICAZIONE PATH: Puntiamo alla cartella dati del Nanobot per coerenza con asn_engine
ASN_DB_PATH = '/opt/nanobot/data/GeoLite2-ASN.mmdb'

# Liste di classificazione espanse
CLOUD_PROVIDERS = ["GOOGLE", "AMAZON", "AWS", "MICROSOFT", "AZURE", "DIGITALOCEAN", "LINODE", "ORACLE", "OCI"]
CDN_PROVIDERS = ["CLOUDFLARE", "AKAMAI", "FASTLY", "CLOUDFLARENET", "EDGIO", "BUNNY"]
HOSTING_PROVIDERS = ["OVH", "HETZNER", "CONTABO", "IONOS", "ARUBA", "GODADDY", "LEASEWEB"]
VPN_PROVIDERS = ["MULLVAD", "NORDVPN", "PROTONVPN", "SURFSHARK", "EXPRESSVPN", "TAILSCALE", "WARP"]
TIER1_PROVIDERS = ["COGENT", "NTT", "TELIA", "LEVEL3", "LUMEN", "GTT"]

# Inizializzazione Reader Persistente (Aperto una volta sola all'avvio del modulo)
try:
    if os.path.exists(ASN_DB_PATH):
        reader_persistent = geoip2.database.Reader(ASN_DB_PATH)
    else:
        reader_persistent = None
        log_error(f"[ASN] Database non trovato in {ASN_DB_PATH}")
except Exception as e:
    reader_persistent = None
    log_error(f"[ASN] Errore inizializzazione Reader: {e}")

def get_registry_by_country(country_code):
    """Mappa il codice ISO al relativo RIR (Regional Internet Registry)"""
    mapping = {
        "US": "ARIN", "CA": "ARIN",
        "GB": "RIPE", "IT": "RIPE", "FR": "RIPE", "DE": "RIPE", "ES": "RIPE",
        "CN": "APNIC", "JP": "APNIC", "AU": "APNIC", "IN": "APNIC",
        "BR": "LACNIC", "MX": "LACNIC", "AR": "LACNIC",
        "ZA": "AFRINIC", "EG": "AFRINIC", "NG": "AFRINIC"
    }
    return mapping.get(country_code, "RIPE") # Default RIPE se non in lista

def classify_infrastructure(org):
    """Classifica il tipo di infrastruttura in base all'organizzazione"""
    if not org: return "ISP / CONSUMER"
    org_u = org.upper()
    if any(x in org_u for x in VPN_PROVIDERS): return "VPN / ANON"
    if any(x in org_u for x in CDN_PROVIDERS): return "CDN"
    if any(x in org_u for x in CLOUD_PROVIDERS): return "CLOUD"
    if any(x in org_u for x in HOSTING_PROVIDERS): return "HOSTING"
    if any(x in org_u for x in TIER1_PROVIDERS): return "TIER-1 BACKBONE"
    return "ISP / CONSUMER"

def _build_narrative(asn, infra, org):
    """Genera una descrizione testuale del profilo ASN"""
    if infra == "CLOUD":
        return "Infrastruttura cloud multi-tenant. Traffico dinamico e automatizzato."
    if infra == "CDN":
        return "Content Delivery Network. Traffico distribuito tramite edge nodes."
    if infra == "HOSTING":
        return "Provider Hosting/VPS. Possibile origine di scanner o botnet."
    if infra == "VPN / ANON":
        return "Servizio di anonimizzazione. Traffico evasivo ad alta criticità."
    return f"ASN gestito da {org}. Traffico utente finale o aziendale standard."

def _build_infra_indicators(infra):
    """Restituisce indicatori tecnici basati sull'infrastruttura"""
    indicators = []
    if infra == "CLOUD": indicators.append("Workload dinamici / API")
    elif infra == "HOSTING": indicators.append("VPS / Scanner Risk")
    elif infra == "VPN / ANON": indicators.append("Evasive Traffic")
    else: indicators.append("Standard User Pattern")
    return indicators

# ---------------------------------------------------------
# CORE ENGINE: LOCAL LOOKUP
# ---------------------------------------------------------
def asn_lookup(ip):
    """Esegue il lookup ASN completo con arricchimento SOC"""
    # 1. Check IP Privati
    if ip.startswith(("192.168.", "10.", "172.16.", "127.", "169.254.")):
        return {
            "asn": "INTERNAL",
            "org": "Private Network",
            "infrastructure": "LOCAL",
            "prefix": "RFC1918",
            "country_asn": "LOCAL",
            "registry": "INTERNAL",
            "narrative": "Traffico interno alla rete locale.",
            "infra_indicators": ["Local Interface"]
        }

    # 2. Check Cache
    if ip in ASN_CACHE:
        return ASN_CACHE[ip]

    # 3. Ottieni parametri geografici per arricchimento
    geo = get_params(ip)

    data = {
        "asn": "N/D",
        "org": geo.get("isp", "Unknown"),
        "prefix": None,
        "country_asn": geo.get("code", "UN"),
        "registry": get_registry_by_country(geo.get("code")),
        "source": "Local-DB"
    }

    # 4. Lookup su Database Locale (MaxMind ASN) usando Reader Persistente
    if reader_persistent:
        try:
            response = reader_persistent.asn(ip)
            data["asn"] = str(response.autonomous_system_number)
            data["org"] = response.autonomous_system_organization
            data["prefix"] = str(response.network)
        except Exception as e:
            # Non logghiamo ogni IP mancante per evitare spam, basta il debug
            log_debug(f"[ASN] IP {ip} non trovato nel DB locale.")

    # 5. Arricchimento SOC-Grade
    infra = classify_infrastructure(data["org"])
    data["infrastructure"] = infra
    data["narrative"] = _build_narrative(data["asn"], infra, data["org"])
    data["infra_indicators"] = _build_infra_indicators(infra)

    # Salvataggio in cache
    ASN_CACHE[ip] = data
    return data
