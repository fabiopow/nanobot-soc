import requests
import json
import base64
import urllib.parse
import logging
import ipaddress
import urllib3
from config import ES_HOST, ES_USER, ES_PASS

# Silenzia i warning SSL per certificati self-signed
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger("nanobot")

# Endpoint per Elasticsearch 8.x
NANOBOT_INDEX_URL = f"{ES_HOST}/.ds-logs-suricata.eve-*/_search"
WAZUH_PAM_URL = f"{ES_HOST}/wazuh-alerts-4.x-*/_search"

# Generazione Header di Autenticazione dinamica (usando le var di config.py)
auth_payload = f"{ES_USER}:{ES_PASS}"
encoded_auth = base64.b64encode(auth_payload.encode()).decode()
HEADERS = {
    "Content-Type": "application/json",
    "Authorization": f"Basic {encoded_auth}"
}

SAFE_DOMAINS = [
    "powerhouse.ddns.net", "fabiopow", "api.telegram.org", "telegram.org", "t.me",
    "api.crowdsec.net", "crowdsec.net", "identity.crowdsec.net",
    "ubuntu.com", "debian.org", "canonical.com", "microsoft.com", "windows.com",
    "windowsupdate.com", "s-microsoft.com", "delivery.mp.microsoft.com",
    "google.com", "gstatic.com", "googleapis.com", "googleusercontent.com",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net",
    "apple.com", "icloud.com", "mzstatic.com", "itunes.apple.com", "apple-cloudkit.com",
    "office.com", "live.com", "bing.com", "outlook.com",
    "amazon.com", "amazonaws.com", "cloudfront.net", "cloudflare.com", "akamai.net",
    "pool.ntp.org", "time.windows.com", "digicert.com", "sectigo.com", "globalsign.com",
    "adblockplus.org", "mywot.com", "appsflyer.com"
]

# --- UTILS ---

def format_ip(ip_str):
    """Rende leggibili gli IP, comprimendo gli IPv6 lunghi."""
    if not ip_str or ip_str == "unknown":
        return "?.?.?.?"
    try:
        return str(ipaddress.ip_address(ip_str))
    except Exception:
        return ip_str

def decode_payload(payload_b64):
    """Tenta di decodificare un payload da Base64 e URL-encoding."""
    if not payload_b64:
        return None
    try:
        raw_bytes = base64.b64decode(payload_b64)
        decoded = raw_bytes.decode('utf-8', errors='ignore')
        if "%" in decoded:
            decoded = urllib.parse.unquote(decoded)
        return decoded.strip()
    except Exception as e:
        logger.debug(f"Errore decodifica payload: {e}")
        return None

# --- BRIDGE DI COMPATIBILITÀ ---

def load_events(since_ts=None, limit=100, ip_filter=None):
    """
    Bridge di compatibilità per nanobot.py.
    Reindirizza le vecchie chiamate a load_events verso load_events_alert_es.
    """
    print(f"\n🔗 [BRIDGE] Reindirizzo load_events -> load_events_alert_es (Limit: {limit})", flush=True)
    return load_events_alert_es(since_ts, limit)

# --- ENGINE DI CARICAMENTO DATI ---

def get_best_ip(hit):
    """Estrae l'IP cercando in tutti i campi possibili di Elasticsearch."""
    source = hit.get('_source', {})
    ip = source.get('src_ip') or source.get('flow', {}).get('src_ip')
    if not ip:
        ip = source.get('data', {}).get('srcip') or source.get('rhost')
    if not ip:
        ips = source.get('host', {}).get('ip', [])
        if isinstance(ips, list) and len(ips) > 0:
            ip = next((i for i in ips if not i.startswith('127.')), ips[0])
    return format_ip(ip) if ip else "unknown"

# --- LOADERS (SURICATA & PAM) ---
def load_events_alert_es(since_ts=None, limit=100):
    query = {
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gt": since_ts if since_ts else "now-24h"}}},
                    {"term": {"event_type": "alert"}}
                ]
            }
        }
    }
    try:
        resp = requests.post(NANOBOT_INDEX_URL, headers=HEADERS, data=json.dumps(query), timeout=10, verify=False)

        if resp.status_code != 200:
            logger.error(f"Errore ES Suricata: {resp.status_code} - {resp.text}")
            return []
            
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits]
        
    except Exception as e:
        logger.error(f"Errore load_events_alert_es: {e}")
        return []

def load_pam_events(since_ts=None, limit=200):
    """Carica gli eventi di autenticazione PAM da Wazuh/Elastic."""
    query = {
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "range": {
                "@timestamp": {
                    "gt": since_ts if since_ts else "now-1h"
                }
            }
        }
    }
    try:
        resp = requests.post(
            WAZUH_PAM_URL,
            headers=HEADERS,
            data=json.dumps(query),
            timeout=10,
            verify=False
        )
        if resp.status_code != 200:
            return []
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits]
    except Exception as e:
        logger.error(f"Errore load_pam_events: {e}")
        return []

def load_events_tls_es(since_ts=None, limit=100):
    # ... (parte iniziale uguale)
    query = {
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"event_type": "tls"}},
                    {"range": {
                        "@timestamp": {
                            # CAMBIA DA now-1h A now-1h
                            "gt": since_ts if since_ts else "now-24h"
                        }
                    }}
                ]
            }
        }
    }
    try:
        resp = requests.post(
            NANOBOT_INDEX_URL,
            headers=HEADERS,
            data=json.dumps(query),
            timeout=10,
            verify=False
        )

        if resp.status_code != 200:
            return []

        hits = resp.json().get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits]

        if resp.status_code != 200:
            return []
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits]
    except Exception as e:
        logger.error(f"Errore load_events_tls_es: {e}")
        return []

def extract_suricata_alerts(events):
    alerts = []
    if not events:
        return []

    for event in events:
        # --- FIX ANTICRASH (Linea 212) ---
        if not isinstance(event, dict):
            continue  # Se non è un dizionario, saltalo (è sporcizia o testo)
            
        etype = event.get("event_type")

        # 1. Estrazione IP Silenziosa (Ultra-Robusta)
        # Usiamo .get() sicuri perché ora sappiamo che event è un dict
        src_ip = format_ip(
            event.get("src_ip") or 
            (event.get("source") if isinstance(event.get("source"), str) else event.get("source", {}).get("ip")) or
            event.get("flow", {}).get("src_ip")
        )
        dest_ip = format_ip(
            event.get("dest_ip") or 
            (event.get("destination") if isinstance(event.get("destination"), str) else event.get("destination", {}).get("ip")) or
            event.get("flow", {}).get("dest_ip")
        )

        # 2. Gestione ALERTS (Priorità Massima)
        if etype == "alert":
            alert_data = event.get("alert", {})
            sig = alert_data.get("signature") or alert_data.get("category") or "Unknown Alert"

            # Filtro unificato rumore
            noise_signatures = [
                "telegram", "quic failed decrypt", "suricata stream", 
                "packet out of window", "invalid ack", "et p2p", "kad"
            ]
            
            if any(ns in sig.lower() for ns in noise_signatures):
                continue

            # Rimosso il vecchio controllo QUIC (ora è gestito sopra)

            print(f"🚨 [ALERT] {sig} ({src_ip} -> {dest_ip})", flush=True)

            alerts.append({
                "timestamp": event.get("@timestamp") or event.get("timestamp"),
                "signature": sig,
                "category": alert_data.get("category", "General"),
                "severity": alert_data.get("severity", 1),
                "src_ip": src_ip,
                "dest_ip": dest_ip,
                "proto": event.get("proto"),
                "raw_event": event
            })

        # 3. Gestione DNS (Solo se NON è un dominio sicuro)
        elif etype == "dns":
            dns = event.get("dns", {})
            if not isinstance(dns, dict): continue # <--- AGGIUNGI QUESTO
            query_name = dns.get("rrname") or (dns.get("query", [{}])[0].get("name") if isinstance(dns.get("query"), list) and dns.get("query") else None)

            if query_name:
                is_safe = any(domain in query_name.lower() for domain in SAFE_DOMAINS)

                # Logghiamo solo se non è un dominio in whitelist
                if not is_safe:
                   # print(f"🔍 [DNS-QUERY] {query_name} da {src_ip}", flush=True)
                    alerts.append({
                        "timestamp": event.get("@timestamp"),
                        "signature": f"DNS: {query_name}",
                        "category": "DNS Query",
                        "severity": 2,
                        "src_ip": src_ip,
                        "dest_ip": dest_ip,
                        "proto": "DNS"
                    })

        # 4. Gestione TLS + FUSION (Filtrata e Intelligente)
        elif etype == "tls":
            sni = event.get("tls", {}).get("sni")
            if sni:
                # Se è un dominio sicuro, lo processiamo silenziosamente
                if any(domain in sni.lower() for domain in SAFE_DOMAINS):
                    continue

                from modules.fusion.fusion_core import fuse_event
                fusion_result = fuse_event(event)
                proc_info = fusion_result.get("process")

                # Definiamo la label in modo sicuro in ogni caso
                if proc_info:
                    label = f"🧬 [TLS FUSION] {proc_info.get('exe')} -> {sni}"
                else:
                    label = f"TLS: {sni}"

                alerts.append({
                    "timestamp": event.get("@timestamp"),
                    "signature": label,
                    "category": "HTTPS Traffic",
                    "severity": 1,
                    "src_ip": src_ip,
                    "dest_ip": dest_ip,
                    "proto": "TLS",
                    "process_data": proc_info
                })

    return alerts

def get_critical_alerts(events):
    all_alerts = extract_suricata_alerts(events)
    return [a for a in all_alerts if a.get('severity', 3) < 3]

def extract_pam_alerts(events):
    alerts = []
    whitelist_path = "/opt/nanobot/data/whitelist.json"
    try:
        with open(whitelist_path, "r") as f:
            trusted_ips = json.load(f)
    except Exception:
        trusted_ips = ["127.0.0.1", "::1"]

    for event in events:
        # Corretto l'uso delle virgolette interne per evitare SyntaxError
       # print(f"DEBUG-MAIN: Processo evento {event.get('event_type')} verso {event.get('dest_ip')}")
        
        full_log = event.get("full_log", "")
        src_ip = get_best_ip(event)

        # Logica di Whitelist per l'utente fabiopow
        if "pam_unix(sudo:session): session opened" in full_log:
            if "by fabiopow" in full_log:
                # Se l'IP è fidato o locale, saltiamo l'alert (non lo aggiungiamo alla lista)
                if isinstance(trusted_ips, list) and (src_ip in trusted_ips or src_ip == "unknown" or src_ip.startswith("192.168.")):
                    continue

        alerts.append({
            "timestamp": event.get("@timestamp"),
            "signature": f"PAM Auth: {full_log[:100]}...",
            "category": "System Access",
            "severity": event.get("rule", {}).get("level", 3),
            "src_ip": src_ip,
            "dest_ip": event.get("agent", {}).get("name", "local-host"),
            "proto": "OSSEC/PAM",
            "payload": None
        })
        
    return alerts

# --- COMPATIBILITY ---
def load_all_events(limit=5000):
    # Rimuoviamo il range temporale stretto per la mappa globale 
    # e carichiamo gli ultimi N eventi a prescindere dal tempo
    query = {
        "size": limit, 
        "sort": [{"@timestamp": {"order": "desc"}}], 
        "query": {"match_all": {}}
    }
    try:
        resp = requests.post(NANOBOT_INDEX_URL, headers=HEADERS, data=json.dumps(query), timeout=15, verify=False)
        if resp.status_code != 200:
            return []
        hits = resp.json().get("hits", {}).get("hits", [])
        
        # IMPACCHETTAMENTO: Mettiamo i documenti dentro una chiave 'raw' 
        # per renderli compatibili con correlate_ip.py
        sources = [h["_source"] for h in hits]
        return [{"raw": sources}] # Restituisce un singolo oggetto con tutta la lista raw
        
    except Exception as e:
        logger.error(f"Errore load_all_events: {e}")
        return []

def load_events_for_ip_es(ip, limit=500):
    """
    Query ottimizzata: usa 'match' per maggiore compatibilità, 
    timeout a 5s per prevenire deadlock del bot, e filtro temporale leggero.
    """
    query = {
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": [
            "@timestamp", "event_type", "src_ip", "dest_ip", "src_port", "dest_port",
            "proto", "app_proto", "alert.signature", "alert.severity", "alert.category",
            "dns.rrname", "dns.rrtype", "dns.type",
            "tls.subject", "tls.issuerdn", "tls.sni", "tls.version",
            "http.hostname", "http.url", "http.http_user_agent", "http.http_method"
        ],
        "query": {
            "bool": {
                "filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}],
                "should": [
                    {"match": {"src_ip": ip}}, 
                    {"match": {"dest_ip": ip}}
                ],
                "minimum_should_match": 1
            }
        }
    }
    try:
        # Timeout a 5 secondi per garantire che il bot non si congeli mai
        resp = requests.post(
            NANOBOT_INDEX_URL, 
            headers=HEADERS, 
            data=json.dumps(query), 
            timeout=5, 
            verify=False
        )
        
        if resp.status_code != 200:
            logger.error(f"Elastic Search Error {resp.status_code} su {ip}")
            return []
            
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h.get("_source", {}) for h in hits]
        
    except Exception as e:
        logger.error(f"Timeout o errore query IP {ip}: {e}")
        return []
