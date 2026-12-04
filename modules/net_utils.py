# ============================================================
#  Nanobot SOC — Network Utilities (v3.5 MaxMind-Aware)
#  - LRU Caching per performance SOC
#  - CIDR dinamici (LAN, VPN, CGNAT, Router)
#  - ASN-aware Risk Weighting (Cloud, CDN, ISP, VPN)
#  - Integrazione MaxMind GeoLite2 ASN
# ============================================================
import ipaddress
import atexit
from functools import lru_cache
# ------------------------------------------------------------
# 0. Configurazione Reti e CIDR
# ------------------------------------------------------------

INTERNAL_CIDRS = ["192.168.1.0/24", "192.168.0.0/24", "10.0.0.0/8", "172.16.0.0/12"]
ROUTER_IPS = {"192.168.1.254", "192.168.1.1", "192.168.0.1", "fe80::a691:b1ff:feb4:ff48"}
ROUTER_CIDRS = []
VPN_CIDRS = ["10.8.0.0/24", "10.9.0.0/24"]
CGNAT_CIDRS = ["100.64.0.0/10"]

# Asset conosciuti con profili di rischio specifici (0.0 - 1.0)
KNOWN_ASSETS_WEIGHTS = {
    "192.168.1.54": 0.05,  # Kodi Media Center (Traffico DNS/UDP alto ma lecito)
    "192.168.1.254": 0.0,  # Gateway (Safe)
    "192.168.1.1": 0.0,    # Router (Safe)
}

INTERNAL_NETWORKS = [ipaddress.ip_network(c) for c in INTERNAL_CIDRS]
ROUTER_NETWORKS   = [ipaddress.ip_network(c) for c in ROUTER_CIDRS]
VPN_NETWORKS      = [ipaddress.ip_network(c) for c in VPN_CIDRS]
CGNAT_NETWORKS    = [ipaddress.ip_network(c) for c in CGNAT_CIDRS]

# ------------------------------------------------------------
# 1. Utility di Base & Normalizzazione
# ------------------------------------------------------------
def normalize_ip(ip: str) -> str:
    if not ip: return ""
    clean_ip = str(ip).replace("[", "").replace("]", "").strip()
    if ":" in clean_ip and "." in clean_ip:
        clean_ip = clean_ip.split(":")[0]
    return clean_ip

@lru_cache(maxsize=4096)
def _parse_ip(ip: str):
    ip_n = normalize_ip(ip)
    if not ip_n: return None
    try:
        return ipaddress.ip_address(ip_n)
    except ValueError:
        return None

@lru_cache(maxsize=8192)
def check_ip_in_list(ip_str: str, list_name: str) -> bool:
    ip_obj = _parse_ip(ip_str)
    if ip_obj is None: return False
    
    mapping = {"INTERNAL": INTERNAL_NETWORKS, "VPN": VPN_NETWORKS, 
               "CGNAT": CGNAT_NETWORKS, "ROUTER": ROUTER_NETWORKS}
    networks = mapping.get(list_name, [])
    
    for net in networks:
        if ip_obj in net: return True
    return False

# ------------------------------------------------------------
# 2. Riconoscimento IP (Core)
# ------------------------------------------------------------
def is_internal_traffic(ip: str) -> bool:
    ip_obj = _parse_ip(ip)
    if ip_obj is None: return False
    if any([ip_obj.is_private, ip_obj.is_loopback, ip_obj.is_link_local, ip_obj.is_multicast]):
        return True
    return check_ip_in_list(ip, "INTERNAL")

def is_external_traffic(ip: str) -> bool:
    return not is_internal_traffic(ip) if ip else False

def is_self_traffic(src: str, dst: str) -> bool:
    src_n, dst_n = normalize_ip(src), normalize_ip(dst)
    return src_n == dst_n or dst_n in ("127.0.0.1", "::1")

def is_router(ip: str) -> bool:
    ip_n = normalize_ip(ip)
    return True if ip_n in ROUTER_IPS else check_ip_in_list(ip_n, "ROUTER")

def is_broadcast(ip: str) -> bool:
    ip_obj = _parse_ip(ip)
    if ip_obj is None: return False
    return any([ip_obj.is_multicast, ip_obj.is_reserved, normalize_ip(ip).endswith(".255")])

def is_vpn_ip(ip: str) -> bool: return check_ip_in_list(ip, "VPN")
def is_cgnat_ip(ip: str) -> bool: return check_ip_in_list(ip, "CGNAT")

# ------------------------------------------------------------
# 3. ASN Intelligence & MaxMind
# ------------------------------------------------------------
VPN_KEYWORDS = ["VPN", "NORDVPN", "SURFSHARK", "MULLVAD", "PRIVADO", "PROTONVPN"]
CLOUD_KEYWORDS = ["AMAZON", "AWS", "GOOGLE", "GCP", "MICROSOFT", "AZURE", "DIGITALOCEAN", "LINODE", "OVH", "HETZNER"]
CDN_KEYWORDS = ["CLOUDFLARE", "AKAMAI", "FASTLY", "CDN"]
ISP_KEYWORDS = ["TELECOM", "TIM", "VODAFONE", "WIND", "ILIAD", "FASTWEB", "COMCAST", "VERIZON"]

@lru_cache(maxsize=4096)
def classify_asn_org(asn_org: str | None) -> str:
    if not asn_org: return "UNKNOWN"
    org_u = asn_org.upper()
    if any(k in org_u for k in VPN_KEYWORDS): return "VPN"
    if any(k in org_u for k in CDN_KEYWORDS): return "CDN"
    if any(k in org_u for k in CLOUD_KEYWORDS): return "CLOUD"
    if any(k in org_u for k in ISP_KEYWORDS): return "ISP"
    return "UNKNOWN"

try:
    from geoip2.database import Reader
    ASN_DB = Reader("/usr/share/GeoIP/GeoLite2-ASN.mmdb")
    atexit.register(ASN_DB.close)
except Exception:
    ASN_DB = None

@lru_cache(maxsize=8192)
def get_asn_info(ip: str) -> dict:
    if ASN_DB is None: return {"asn": None, "org": None}
    ip_n = normalize_ip(ip)
    try:
        resp = ASN_DB.asn(ip_n)
        return {"asn": resp.autonomous_system_number, "org": resp.autonomous_system_organization}
    except Exception:
        return {"asn": None, "org": None}

# ------------------------------------------------------------
# 4. Risk Weighting & Final Classification
# ------------------------------------------------------------
def risk_weight_for_ip(ip: str, asn_org: str | None = None) -> float:
    ip_n = normalize_ip(ip)
    
    # 1. Controllo immediato Whitelist Asset (Priorità Massima)
    if ip_n in KNOWN_ASSETS_WEIGHTS:
        return float(KNOWN_ASSETS_WEIGHTS[ip_n])

    # 2. Infrastruttura critica e Self-Traffic
    if is_router(ip_n) or ip_n == "127.0.0.1": 
        return 0.0
    if is_broadcast(ip_n): 
        return 0.0

    # 3. Base Score per categoria
    if is_vpn_ip(ip_n): 
        base = 0.3
    elif is_cgnat_ip(ip_n): 
        base = 0.5
    elif is_internal_traffic(ip_n): 
        # Traffico interno generico non in whitelist
        base = 0.15 
    else: 
        base = 1.0

    # 4. ASN Enrichment (Solo per traffico esterno o sospetto)
    if base >= 0.8: 
        if asn_org is None:
            asn_org = get_asn_info(ip_n).get("org")

        asn_class = classify_asn_org(asn_org)
        if asn_class == "VPN": base = 1.0
        elif asn_class == "CDN": base = 0.4  # Abbassato: CDN sono generalmente sicure
        elif asn_class == "CLOUD": base = 0.9 # Critico (VPS, etc)
        elif asn_class == "ISP": base = 0.6   # Residenziale standard
    
    return round(float(base), 2)

def classify_ip(ip: str, asn_org: str | None = None) -> str:
    ip_n = normalize_ip(ip)
    if is_self_traffic(ip_n, ip_n): return "SELF"
    if is_router(ip_n): return "ROUTER"
    if is_broadcast(ip_n): return "BROADCAST"
    if is_vpn_ip(ip_n): return "VPN_INTERNAL"
    if is_cgnat_ip(ip_n): return "CGNAT"
    if is_internal_traffic(ip_n): return "INTERNAL"

    if asn_org is None:
        asn_org = get_asn_info(ip_n).get("org")
    
    asn_class = classify_asn_org(asn_org)
    return f"EXTERNAL_{asn_class}" if asn_class != "UNKNOWN" else "EXTERNAL"


# --- FUNZIONI CONDIVISE DI VALIDAZIONE IP ---
import ipaddress

# --- FUNZIONI CONDIVISE DI VALIDAZIONE IP (Aggiunte per fix refactor) ---
import ipaddress

def is_private_ip(ip_str: str) -> bool:
    """
    Verifica se un indirizzo IP è privato/interno (RFC 1918, loopback, link-local).
    Implementazione canonica e sicura basata sul modulo standard ipaddress.
    """
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
        return ip.is_private
    except ValueError:
        return False

# Alias per retrocompatibilità con il codice che usa il vecchio nome
is_internal_ip = is_private_ip
