import socket
import requests
import whois
import geoip2.database
import ipaddress
from functools import lru_cache
from logger import log_debug, log_error, log_info
from modules.narrative_engine import generate_narrative

# --- CONFIGURAZIONE PERCORSI ---
MAXMIND_DB = "/opt/nanobot/data/GeoLite2-City.mmdb"
ASN_DB = "/opt/nanobot/data/GeoLite2-ASN.mmdb"

# --- SINGLETON READERS (Performance Optimization) ---
# Carichiamo i database in memoria una sola volta all'avvio del modulo
_READERS = {'city': None, 'asn': None}

def _get_reader(db_type):
    path = MAXMIND_DB if db_type == 'city' else ASN_DB
    if _READERS[db_type] is None:
        try:
            _READERS[db_type] = geoip2.database.Reader(path)
            log_info(f"[Enrichment] Database MaxMind {db_type} caricato con successo.")
        except Exception as e:
            log_error(f"[Enrichment] Errore critico nel caricamento del DB {db_type}: {e}")
    return _READERS[db_type]

@lru_cache(maxsize=2048)
def is_private_ip(ip):
    """Verifica se l'IP appartiene a range privati (RFC1918, Loopback, ecc.)"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except:
        return False

def geoip_lookup(ip):
    """Lookup geografico con gestione IP privati e Singleton Reader."""
    if is_private_ip(ip):
        return {"country": "🏠 LAN", "city": "Local Network", "is_local": True}
        
    reader = _get_reader('city')
    if not reader: return {"error": "geoip_db_missing"}
    
    try:
        response = reader.city(ip)
        return {
            "country": response.country.name or "Unknown WAN",
            "country_code": response.country.iso_code,
            "city": response.city.name or "Unknown",
            "latitude": response.location.latitude,
            "longitude": response.location.longitude,
            "is_local": False
        }
    except Exception:
        return {"country": "Generic WAN", "city": "Unknown", "is_local": False}

def asn_lookup(ip):
    """Lookup ASN con gestione IP privati. Previene crash su traffico locale."""
    if is_private_ip(ip):
        return {"asn": "N/A", "asn_org": "Private/Internal"}

    reader = _get_reader('asn')
    if not reader: return {"error": "asn_db_missing"}

    try:
        response = reader.asn(ip)
        return {
            "asn": response.autonomous_system_number,
            "asn_org": response.autonomous_system_organization
        }
    except Exception:
        return {"asn": "Unknown", "asn_org": "Generic Public IP"}

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "no_rdns"

def rdap_lookup(ip):
    """Lookup RDAP via API (Proxy rdap.org)"""
    try:
        url = f"https://rdap.org/ip/{ip}"
        resp = requests.get(url, timeout=3) # Ridotto timeout per evitare blocchi
        resp.raise_for_status()
        data = resp.json()

        return {
            "handle": data.get("handle"),
            "name": data.get("name"),
            "country": data.get("country"),
            "entities": [e.get("handle") for e in data.get("entities", []) if isinstance(e, dict)]
        }
    except Exception:
        return {"error": "rdap_failed"}

def whois_lookup(ip):
    """Migliorato: RDAP con fallback su WHOIS classico."""
    if is_private_ip(ip):
        return {"org": "Private Network", "status": "Internal"}

    result = {}
    rdap_data = rdap_lookup(ip)
    if "error" not in rdap_data:
        result["rdap"] = rdap_data

    try:
        data = whois.whois(ip)
        if isinstance(data, dict):
            result["asn_registry"] = data.get("asn_registry")
            result["org"] = data.get("org")
            result["country"] = data.get("country")
        else:
            result["raw"] = str(data)
    except Exception:
        if not result: return {"error": "whois_failed"}

    return result

def combined_reputation(ip, abuse, greynoise, virustotal):
    """Calcola lo score reputazionale combinando diverse fonti OSINT."""
    score = 0
    reasons = []

    if isinstance(abuse, dict):
        abuse_score = abuse.get("abuseConfidenceScore", 0)
        score += abuse_score * 0.6
        if abuse_score >= 50: reasons.append("High AbuseIPDB score")

    if isinstance(greynoise, dict):
        if greynoise.get("classification") == "malicious":
            score += 25
            reasons.append("GreyNoise malicious")
        elif greynoise.get("classification") == "unknown":
            score += 5

    if isinstance(virustotal, dict):
        score += virustotal.get("malicious", 0) * 10
        score += virustotal.get("suspicious", 0) * 5

    return {
        "score": max(0, min(100, int(score))),
        "reasons": reasons
    }

def get_ip_triage_report(ip):
    """
    Orchestratore V4.1 - Collega Risk, Profile e Narrative Engine.
    Gestisce correttamente la distinzione tra IP LAN e WAN.
    """
    from modules.risk_score import calculate_risk
    from modules.intelligence import load_events

    try:
        log_debug(f"[Enrichment] Avvio triage per {ip}")

        # 1. Caricamento dati base
        raw_events = load_events(ip_filter=ip) or []
        
        # --- FIX: Gestione robusta dell'unpacking del narrative_engine ---
        narrative_result = generate_narrative(events=raw_events, target_ip=ip)
        
        if isinstance(narrative_result, (list, tuple)) and len(narrative_result) == 2:
            soc_assessment, ia_bonus = narrative_result
        else:
            # Fallback se il modulo torna formato errato o fallisce internamente
            soc_assessment = "⚠️ Analisi narrativa non disponibile."
            ia_bonus = 0
        # -----------------------------------------------------------------

        risk_data = calculate_risk(ip)

        # 2. Sincronizzazione Score e Livello
        final_score = min(100, risk_data.get('score', 0) + ia_bonus)

        levels = [(80, "CRITICO"), (60, "ALTO"), (30, "MEDIO"), (1, "BASSO")]
        final_level = "NESSUNO"
        for threshold, label in levels:
            if final_score >= threshold:
                final_level = label
                break

        # 3. Arricchimento Geografico e ASN
        geo = geoip_lookup(ip)
        asn = asn_lookup(ip)

        origin = f"{geo.get('country', 'Unknown')} ({asn.get('asn_org', 'N/A')})"
        emoji_map = {"CRITICO": "🔴", "ALTO": "🟠", "MEDIO": "🟡", "BASSO": "🔵", "NESSUNO": "🟢"}
        status_emoji = emoji_map.get(final_level, "⚪")

        # 4. Composizione Report
        report = [
            f"🔎 *TRIAGE REPORT: {ip}*",
            "━━━━━━━━━━━━━━━━━━━━",
            f"{status_emoji} *VERDETTO:* `{final_level}` ({final_score}/100)",
            f"🌍 *ORIGINE:* `{origin}`",
            "\n🛡️ *ANALISI IA & PROTOCOLLI:*",
            f"{soc_assessment}",
            "\n━━━━━━━━━━━━━━━━━━━━",
            f"🛠️ *Azioni:* `/profile {ip}` | `/ban {ip}`"
        ]

        return "\n".join(report)

    except Exception as e:
        log_error(f"[Enrichment] Errore critico nel triage di {ip}: {e}")
        return f"❌ Errore arricchimento: {e}"
