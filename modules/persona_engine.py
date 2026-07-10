"""
Persona Engine v2.0 - Centralized Behavioral Profile Manager
Fonte unica di verità per il calcolo del Persona Status.
Usato da: /profile, /hunt, /correlate_ip, /persona_*, /incident
"""

import os
import json
import logging
from datetime import datetime
from collections import defaultdict

logger = logging.getLogger("nanobot")

CACHE_DIR = "/opt/nanobot/cache"

# Whitelist DNS trusted hubs (vendor noti)
TRUSTED_DNS_HUBS = [
    "akamai", "skycdn", "microsoft", "office", "google", "github",
    "windowsupdate", "live.com", "powerhouse", "ddns.net", "amazonaws",
    "cloudfront", "digicert", "sectigo", "cloudflare", "apple", "mozilla"
]

def is_private_ip(ip):
    """Check if IP is private (RFC 1918)."""
    if not ip:
        return True
    return (ip.startswith("192.168.") or 
            ip.startswith("10.") or 
            ip.startswith("172.") or
            ip.startswith("127.") or
            ip.startswith("169.254.") or
            ip == "::1" or ip.startswith("fe80:"))

def calculate_persona_status(events, ip_filter=None):
    """
    [PERSONA ENGINE v2.0] Calcolo unificato del Persona Status.
    
    Logica:
    1. Conta DNS, payload (TLS/HTTP/QUIC), destinazioni WAN uniche
    2. Se unique_wan_dest > 3 E dns_count == 0 → 🔴 STEALTH_C2
    3. Se dns_ratio < 0.1 E payload > 50 → 🟠 LOW_COVERAGE
    4. Altrimenti → 🟢 NOMINALE
    
    Args:
        events: Lista di eventi (dict) da load_events()
        ip_filter: IP da filtrare (opzionale, per coerenza)
    
    Returns:
        tuple: (dns_ratio, persona_status, reasons)
            - dns_ratio: float (0.0-1.0)
            - persona_status: str ("🟢 NOMINALE", "🟠 LOW_COVERAGE", "🔴 STEALTH_C2")
            - reasons: list di flag (es. ["DIRECT_IP_COMMUNICATION"])
    """
    if not events:
        return 0.0, "🟢 NOMINALE", ["NO_DATA"]
    
    dns_count = 0
    payload_count = 0
    unique_wan_dest = set()
    reasons = []
    
    for e in events:
        if not isinstance(e, dict):
            continue
        
        src_ip = e.get("src_ip") or ""
        dst_ip = e.get("dest_ip") or ""
        event_type = str(e.get("event_type") or "").lower()
        app_proto = str(e.get("app_proto") or "").lower()
        
        # Filtra eventi per IP se specificato
        if ip_filter and src_ip != ip_filter and dst_ip != ip_filter:
            continue
        
        # Conta DNS (escludendo rumore locale)
        if event_type == "dns" or app_proto == "dns" or e.get("dest_port") == 53:
            # Verifica che non sia rumore locale
            dns_data = e.get("dns")
            if dns_data:
                d_obj = dns_data[0] if isinstance(dns_data, list) and dns_data else dns_data
                if isinstance(d_obj, dict):
                    query = str(d_obj.get('rrname') or d_obj.get('query') or "").lower()
                    # Escludi query locali
                    if any(x in query for x in ["in-addr.arpa", ".local", ".lan", ".home"]):
                        continue
                    # Escludi whitelist trusted
                    if any(trusted in query for trusted in TRUSTED_DNS_HUBS):
                        continue
            dns_count += 1
        
        # Conta payload (TLS, HTTP, QUIC, SSH, FTP, RDP, SMB)
        elif app_proto in ["tls", "http", "quic", "http3", "ssh", "ftp", "rdp", "smb"]:
            payload_count += 1
            
            # Traccia destinazioni WAN uniche (escludi LAN)
            if dst_ip and not is_private_ip(dst_ip):
                unique_wan_dest.add(dst_ip)
    
    # Calcola ratio DNS
    total = dns_count + payload_count
    if total < 10:
        return 0.0, "🟢 NOMINALE", ["LOW_VOLUME"]
    
    dns_ratio = round(dns_count / max(total, 1), 2)
    
    # Logica Persona
    # Caso A: STEALTH_C2 - Molte destinazioni WAN ma ZERO DNS
    if len(unique_wan_dest) > 3 and dns_count == 0:
        return 0.0, "🔴 STEALTH_C2", ["DIRECT_IP_COMMUNICATION"]
    
    # Caso B: LOW_COVERAGE - Ratio DNS molto basso rispetto ai flussi
    if dns_ratio < 0.1 and payload_count > 50:
        return dns_ratio, "🟠 LOW_COVERAGE", ["LOW_DNS_TO_FLOW_COVERAGE"]
    
    # Caso C: NOMINALE
    return dns_ratio, "🟢 NOMINALE", []

def load_persona_cache(ip):
    """
    Carica il profilo Persona completo per un IP.
    Combina dati dalla cache locale con analisi live.
    """
    try:
        # 1. Carica dati grezzi dalla cache
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        raw_data = {}
        
        if os.path.exists(cache_file):
            with open(cache_file, 'r') as f:
                raw_data = json.load(f)
        
        # 2. Ottieni profilo comportamentale live
        from modules.intelligence import load_events
        events = load_events(ip_filter=ip, include_flows=True, hours=1)
        
        dns_ratio, persona_status, reasons = calculate_persona_status(events, ip_filter=ip)
        
        # 3. Ottieni asset label
        try:
            from modules.assets import get_asset_role
            asset_label = get_asset_role(ip) or "Standard Host"
        except:
            asset_label = "Standard Host"
        
        # 4. Calcola score
        score = 0
        if "STEALTH" in persona_status:
            score = 85
        elif "LOW_COVERAGE" in persona_status:
            score = 45
        else:
            score = 10
        
        # 5. Costruisci profilo completo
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
    """Salva dati grezzi nella cache."""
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
