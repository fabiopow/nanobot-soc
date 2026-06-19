# modules/traffic_filter.py
"""
Enterprise Traffic Filter v1.0
- Loopback / self-traffic
- LAN-to-LAN
- Docker / container internal
- Multicast / broadcast
- Benign infra (CDN/DNS not suspicious)
- ASN-aware + whitelist
"""

import ipaddress
from typing import Optional, Tuple, Dict, Any

# --- CONFIGURAZIONE FILTRI SOC (dinamica tramite whitelist_manager) ---
from modules.whitelist_manager import load_whitelist

def get_whitelist():
    """
    Carica la whitelist SOC dal manager.
    Fallback sicuro se il file è mancante o corrotto.
    """
    data = load_whitelist("soc")
    return data or {"trusted_ips": [], "noise_signatures": []}


def is_alert_noise(ip: str, signature: str, severity: int) -> bool:
    """
    Filtra gli alert basandosi su:
    - Firme di basso valore (rumore)
    - IP di fiducia solo se l'alert non è critico
    """

    wl = get_whitelist()

    sig = (signature or "").lower()
    ip = (ip or "").lower()

    # 1. Filtra sempre le firme di rumore
    if any(s in sig for s in wl.get("noise_signatures", [])):
        return True

    # 2. Se l'alert è CRITICO (severity 1), NON ignorarlo mai
    if severity <= 1:
        return False

    # 3. Se l'alert NON è critico, ignora gli IP trusted
    if ip in wl.get("trusted_ips", []):
        return True

    return False


# Whitelist IP/ASN/infrastructure (puoi espanderla)
BENIGN_ASN_HINTS = [
    "GOOGLE", "CLOUDFLARE", "FASTWEB", "MICROSOFT", "AKAMAI", "AMAZON",
]

BENIGN_INFRA_TAGS = [
    "CDN", "DNS", "CACHE", "HEALTHCHECK", "MONITORING",
]

# Range tipici Docker / container / infra interna
INTERNAL_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
]

MULTICAST_NETS = [
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
]

BROADCAST_IPV4 = "255.255.255.255"


def _is_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_internal_ip(ip: Optional[str]) -> bool:
    if not _is_ip(ip):
        return False
    obj = ipaddress.ip_address(ip)
    if obj.is_loopback or obj.is_link_local:
        return True
    for net in INTERNAL_NETS:
        if obj in net:
            return True
    return False


def is_multicast_or_broadcast(ip: Optional[str]) -> bool:
    if not _is_ip(ip):
        return False
    obj = ipaddress.ip_address(ip)
    if isinstance(obj, ipaddress.IPv4Address) and str(obj) == BROADCAST_IPV4:
        return True
    for net in MULTICAST_NETS:
        if obj in net:
            return True
    return False


def is_self_traffic(src_ip: Optional[str], dest_ip: Optional[str]) -> bool:
    if not src_ip or not dest_ip:
        return False
    return src_ip == dest_ip


def is_lan_to_lan(src_ip: Optional[str], dest_ip: Optional[str]) -> bool:
    if not src_ip or not dest_ip:
        return False
    return is_internal_ip(src_ip) and is_internal_ip(dest_ip)


def is_docker_like(ip: Optional[str]) -> bool:
    if not _is_ip(ip):
        return False
    obj = ipaddress.ip_address(ip)
    docker_nets = [
        ipaddress.ip_network("172.17.0.0/16"),
        ipaddress.ip_network("172.18.0.0/16"),
        ipaddress.ip_network("172.19.0.0/16"),
    ]
    for net in docker_nets:
        if obj in net:
            return True
    return False


def is_benign_infra(asn_name: Optional[str], tags: Optional[list] = None) -> bool:
    if asn_name:
        up = asn_name.upper()
        if any(h in up for h in BENIGN_ASN_HINTS):
            return True

    if tags:
        up_tags = [str(t).upper() for t in tags]
        for t in up_tags:
            if any(h in t for h in BENIGN_INFRA_TAGS):
                return True

    return False


def classify_flow(src_ip: Optional[str],
                  dest_ip: Optional[str],
                  meta: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:

    meta = meta or {}
    asn_name = meta.get("asn")
    tags = meta.get("tags") or []
    proto = (meta.get("proto") or "").upper()
    app_proto = (meta.get("app_proto") or "").upper()

    if is_self_traffic(src_ip, dest_ip):
        return True, "SELF-TRAFFIC"

    if is_multicast_or_broadcast(src_ip) or is_multicast_or_broadcast(dest_ip):
        return True, "MULTICAST/BROADCAST"

    if is_lan_to_lan(src_ip, dest_ip):
        if app_proto in ["DNS"] or proto in ["ICMP"]:
            return True, "LAN-TO-LAN-BENIGN"
        if is_docker_like(src_ip) or is_docker_like(dest_ip):
            return True, "DOCKER-INTERNAL"
        return False, "LAN-TO-LAN"

    if is_benign_infra(asn_name, tags):
        if app_proto in ["DNS", "TLS", "HTTPS", "HTTP2", "QUIC"]:
            return True, "BENIGN-INFRA"

    return False, "NORMAL"
