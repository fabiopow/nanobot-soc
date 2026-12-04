from pathlib import Path
"""
Threat Intelligence Unified Lookup - Fase 6a
Interfaccia unificata per lookup su tutti i feed TI.
"""
import logging
from typing import Dict, List
from urllib.parse import urlparse

from .ti_feeds import (
    fetch_urlhaus, fetch_phishtank, fetch_spamhaus_drop,
    fetch_emergingthreats, fetch_abuseipdb, fetch_otx_indicators
)
from .ti_cache import get_cached, set_cached

logger = logging.getLogger(__name__)


def lookup_ip(ip: str) -> Dict:
    """
    Lookup IP su tutti i feed TI.
    
    Args:
        ip: indirizzo IP da verificare
    
    Returns:
        Dict con risultati da tutti i feed
    """
    cache_key = f"ip:{ip}"
    cached = get_cached("ip_lookup", cache_key)
    
    if cached:
        logger.debug(f"[TI-Lookup] Cache hit for IP {ip}")
        return cached["data"]
    
    results = {
        "ip": ip,
        "hits": [],
        "feeds_checked": [],
        "timestamp": None
    }
    
    # Check EmergingThreats
    et_data = get_cached("emergingthreats")
    if not et_data:
        et_data = {"data": fetch_emergingthreats()}
        set_cached("emergingthreats", et_data["data"], ttl_hours=24)
    
    if ip in et_data["data"].get("ips", []):
        results["hits"].append({
            "feed": "emergingthreats",
            "type": "compromised_ip",
            "confidence": "HIGH"
        })
    results["feeds_checked"].append("emergingthreats")
    
    # Check Spamhaus DROP (networks)
    spamhaus_data = get_cached("spamhaus_drop")
    if not spamhaus_data:
        spamhaus_data = {"data": fetch_spamhaus_drop()}
        set_cached("spamhaus_drop", spamhaus_data["data"], ttl_hours=24)
    
    # Verifica se IP è in una delle reti Spamhaus
    import ipaddress
    try:
        ip_obj = ipaddress.ip_address(ip)
        for network in spamhaus_data["data"].get("networks", []):
            try:
                net = ipaddress.ip_network(network, strict=False)
                if ip_obj in net:
                    results["hits"].append({
                        "feed": "spamhaus_drop",
                        "type": "malicious_network",
                        "network": network,
                        "confidence": "HIGH"
                    })
                    break
            except:
                continue
    except:
        pass
    results["feeds_checked"].append("spamhaus_drop")
    
    # Check AbuseIPDB (se configurato)
    abuseipdb_data = get_cached("abuseipdb", cache_key)
    if not abuseipdb_data:
        abuseipdb_result = fetch_abuseipdb(ip)
        if "error" not in abuseipdb_result:
            abuseipdb_data = {"data": abuseipdb_result}
            set_cached("abuseipdb", abuseipdb_data["data"], ttl_hours=24, cache_key=cache_key)  # AbuseIPDB medio, cache 24h
    
    if abuseipdb_data and "error" not in abuseipdb_data["data"]:
        abuse_data = abuseipdb_data["data"].get("data", {})
        if abuse_data.get("abuseConfidenceScore", 0) > 50:
            results["hits"].append({
                "feed": "abuseipdb",
                "type": "abusive_ip",
                "score": abuse_data.get("abuseConfidenceScore"),
                "reports": abuse_data.get("totalReports"),
                "confidence": "HIGH"
            })
        results["feeds_checked"].append("abuseipdb")
    
    # Check OTX (se configurato)
    otx_data = get_cached("otx", cache_key)
    if not otx_data:
        otx_result = fetch_otx_indicators("IPv4", ip)
        if "error" not in otx_result:
            otx_data = {"data": otx_result}
            set_cached("otx", otx_data["data"], ttl_hours=48, cache_key=cache_key)  # OTX lento, cache 48h
    
    if otx_data and "error" not in otx_data["data"]:
        otx_info = otx_data["data"].get("data", {})
        if otx_info.get("pulse_info", {}).get("count", 0) > 0:
            results["hits"].append({
                "feed": "otx",
                "type": "threat_indicator",
                "pulses": otx_info.get("pulse_info", {}).get("count"),
                "confidence": "MEDIUM"
            })
        results["feeds_checked"].append("otx")
    
    # Salva in cache
    from datetime import datetime
    results["timestamp"] = datetime.now().isoformat()
    set_cached("ip_lookup", results, ttl_hours=24, cache_key=cache_key)
    
    return results


def lookup_domain(domain: str) -> Dict:
    """
    Lookup dominio su tutti i feed TI.
    
    Args:
        domain: dominio da verificare
    
    Returns:
        Dict con risultati da tutti i feed
    """
    cache_key = f"domain:{domain}"
    cached = get_cached("domain_lookup", cache_key)
    
    if cached:
        logger.debug(f"[TI-Lookup] Cache hit for domain {domain}")
        return cached["data"]
    
    results = {
        "domain": domain,
        "hits": [],
        "feeds_checked": [],
        "timestamp": None
    }
    
    # Check URLHaus
    urlhaus_data = get_cached("urlhaus")
    if not urlhaus_data:
        urlhaus_data = {"data": fetch_urlhaus()}
        set_cached("urlhaus", urlhaus_data["data"], ttl_hours=24)
    
    # Verifica se dominio è in URLHaus
    for url_entry in urlhaus_data["data"].get("urls", []):
        url = url_entry.get("url", "")
        try:
            parsed = urlparse(url)
            if domain in parsed.netloc:
                results["hits"].append({
                    "feed": "urlhaus",
                    "type": "malicious_url",
                    "url": url,
                    "threat": url_entry.get("threat"),
                    "confidence": "HIGH"
                })
                break
        except:
            continue
    results["feeds_checked"].append("urlhaus")
    
    # Check PhishTank
    phishtank_data = get_cached("phishtank")
    if not phishtank_data:
        phishtank_data = {"data": fetch_phishtank()}
        set_cached("phishtank", phishtank_data["data"], ttl_hours=24)
    
    # Verifica se dominio è in PhishTank
    for url_entry in phishtank_data["data"].get("urls", []):
        url = url_entry.get("url", "")
        try:
            parsed = urlparse(url)
            if domain in parsed.netloc:
                results["hits"].append({
                    "feed": "phishtank",
                    "type": "phishing_url",
                    "url": url,
                    "confidence": "HIGH"
                })
                break
        except:
            continue
    results["feeds_checked"].append("phishtank")
    
    # Salva in cache
    from datetime import datetime
    results["timestamp"] = datetime.now().isoformat()
    set_cached("domain_lookup", results, ttl_hours=48, cache_key=cache_key)  # Domains cache 48h
    
    return results


def lookup_ja3(ja3_hash: str) -> Dict:
    """
    Lookup JA3 fingerprint su feed TI.
    
    Usa blacklist locale + Abuse.ch SSLBL per massima copertura.

    Args:
        ja3_hash: hash JA3 da verificare

    Returns:
        Dict con risultati da tutti i feed
    """
    cache_key = f"ja3:{ja3_hash}"
    cached = get_cached("ja3_lookup", cache_key)

    if cached:
        logger.debug(f"[TI-Lookup] Cache hit for JA3 {ja3_hash}")
        return cached["data"]

    results = {
        "ja3": ja3_hash,
        "hits": [],
        "feeds_checked": [],
        "timestamp": None
    }

    # 1. Controlla blacklist locale (molto veloce)
    try:
        import json
        blacklist_path = "/opt/nanobot/data/ja3_blacklist.json"
        if Path(blacklist_path).exists():
            with open(blacklist_path, 'r') as f:
                data = json.load(f)
            
            fingerprints = data.get("fingerprints", {})
            if ja3_hash in fingerprints:
                results["hits"].append({
                    "feed": "abuse.ch_sslbl_local",
                    "type": "malware_ja3",
                    "malware_family": "blacklisted",
                    "confidence": "HIGH",
                    "first_seen": fingerprints[ja3_hash]
                })
                results["feeds_checked"].append("abuse.ch_sslbl_local")
    except Exception as e:
        logger.debug(f"[TI-Lookup] Local JA3 blacklist error: {e}")

    # 2. Controlla tramite intel_ja3 (feed online)
    try:
        from modules.intel import intel_ja3
        reputation = intel_ja3.check_ja3_reputation(ja3_hash)
        
        if reputation and reputation[0] != "unknown":
            results["hits"].append({
                "feed": "abuse.ch_sslbl",
                "type": "malware_ja3",
                "malware_family": reputation[0],
                "confidence": "HIGH"
            })
            results["feeds_checked"].append("abuse.ch_sslbl")
    except Exception as e:
        logger.debug(f"[TI-Lookup] intel_ja3 error: {e}")

    from datetime import datetime
    results["timestamp"] = datetime.now().isoformat()
    set_cached("ja3_lookup", results, ttl_hours=48, cache_key=cache_key)

    return results



def lookup_asn(asn: str) -> Dict:
    """
    Lookup ASN su feed TI.
    
    Usa lista hardcoded ASN high-risk + asn_engine per enrichment.

    Args:
        asn: ASN da verificare (es. 'AS12345' o '12345')

    Returns:
        Dict con risultati da tutti i feed
    """
    # Normalizza ASN (rimuovi prefisso AS se presente)
    asn_clean = asn.upper().replace("AS", "").strip()
    asn_full = f"AS{asn_clean}"
    
    cache_key = f"asn:{asn_full}"
    cached = get_cached("asn_lookup", cache_key)

    if cached:
        logger.debug(f"[TI-Lookup] Cache hit for ASN {asn_full}")
        return cached["data"]

    results = {
        "asn": asn_full,
        "hits": [],
        "feeds_checked": [],
        "timestamp": None
    }

    # Lista ASN high-risk pubblici (aggiornata)
    high_risk_asns = {
        # Bulletproof hosting (critici)
        "AS20473": {"provider": "Choopa/Vultr", "risk": "bulletproof", "usage": "C2, botnet, malware hosting", "category": "bulletproof"},
        "AS49981": {"provider": "WorldStream", "risk": "bulletproof", "usage": "bulletproof hosting", "category": "bulletproof"},
        "AS202425": {"provider": "IP Volume", "risk": "bulletproof", "usage": "malware hosting", "category": "bulletproof"},
        "AS9009": {"provider": "M247", "risk": "high", "usage": "botnet, C2, malware", "category": "high_risk"},
        "AS205100": {"provider": "F3 Netze", "risk": "high", "usage": "Tor exit nodes", "category": "anonymizer"},
        
        # Cloud providers spesso abusati (medio rischio)
        "AS14061": {"provider": "DigitalOcean", "risk": "medium", "usage": "scanner, botnet, C2", "category": "cloud_abused"},
        "AS16276": {"provider": "OVH", "risk": "medium", "usage": "scanner, botnet", "category": "cloud_abused"},
        "AS16509": {"provider": "AWS", "risk": "medium", "usage": "C2, RAT, botnet", "category": "cloud_abused"},
        "AS8100": {"provider": "QuadraNet", "risk": "high", "usage": "C2, RAT", "category": "high_risk"},
        
        # Tor/Anonymizer
        "AS6939": {"provider": "Hurricane Electric", "risk": "medium", "usage": "Tor exits", "category": "anonymizer"},
        "AS174": {"provider": "Cogent", "risk": "low", "usage": "spesso abusato", "category": "abused"}
    }

    if asn_full in high_risk_asns:
        info = high_risk_asns[asn_full]
        results["hits"].append({
            "feed": "high_risk_asn_list",
            "type": f"{info['risk']}_asn",
            "provider": info["provider"],
            "usage": info["usage"],
            "category": info["category"],
            "confidence": "HIGH" if info["risk"] in ["bulletproof", "high"] else "MEDIUM"
        })
        results["feeds_checked"].append("high_risk_asn_list")

    from datetime import datetime
    results["timestamp"] = datetime.now().isoformat()
    set_cached("asn_lookup", results, ttl_hours=48, cache_key=cache_key)

    return results



def get_ti_stats() -> Dict:
    """Statistiche sui feed TI"""
    from .ti_cache import get_cache_stats
    
    stats = get_cache_stats()
    
    # Aggiungi info sui feed configurati
    from .ti_feeds import _load_config
    config = _load_config()
    
    stats["configured_feeds"] = {
        "abuseipdb": bool(config.get("abuseipdb_api_key")),
        "otx": bool(config.get("otx_api_key")),
        "misp": bool(config.get("misp_url") and config.get("misp_api_key")),
        "opencti": bool(config.get("opencti_url") and config.get("opencti_api_key"))
    }
    
    return stats
