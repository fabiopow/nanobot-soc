import json
import time
import datetime
import os
import sys
import ipaddress
import logging
from modules.asn import asn_lookup
from collections import defaultdict
from typing import Any, Dict, List
from modules.net_utils import is_internal_traffic, is_broadcast
from modules.naming_engine import DOCKER_NETWORKS

# --- FIX IMPORT CIRCOLARE / CONFLITTO PROFILE ---
# Aggiungiamo la root del progetto al path per risolvere 'modules.profile' correttamente
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

try:
    # Tentativo primario: Import assoluto dalla root del progetto
    from modules.profile import generate_narrative
    logging.info("[ALERTING] Narrative Engine caricato correttamente via modules.profile.")
except (ModuleNotFoundError, ImportError):
    try:
        # Fallback 1: Import relativo (se il file è eseguito come parte di un package)
        from .profile import generate_narrative
        logging.info("[ALERTING] Narrative Engine caricato via import relativo.")
    except (ModuleNotFoundError, ImportError, ValueError):
        # Fallback 2: Definizione di una funzione dummy per evitare il crash del thread
        logging.warning("[ALERTING] ATTENZIONE: Impossibile caricare generate_narrative. Uso fallback dummy.")
        def generate_narrative(*args, **kwargs):
            return "⚠️ *Errore di Caricamento Modulo Narrative*\nIl report è stato generato ma la narrazione avanzata non è disponibile."

# --- CONFIGURAZIONE LOGGING INTERNO ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler("/var/log/nanobot/nanobot.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# --- 1. CONFIGURAZIONE PERCORSI ---
DATA_DIR = os.path.join(BASE_DIR, "data")
STATS_FILE = os.path.join(DATA_DIR, "geo_stats.json")

# --- 2. IMPORT MODULI LOCALI (Hardened) ---
from modules.incident_manager import incident_state
from modules.intelligence_alert_es import load_events_alert_es, load_pam_events
from modules.telegram_alert import send_alert

# Utilizzo dei tuoi moduli pronti all'uso
from modules.geoip import get_params as geo_lookup
from modules.asn_engine import lookup_asn

# Wrapper di compatibilità
def log_info(msg): logger.info(msg)
def log_error(msg): logger.error(msg)
def log_debug(msg): logger.debug(msg)

def _is_internal_ip(ip: str) -> bool:
    """Verifica se l'IP è privato (RFC 1918) o locale."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except:
        return False

# --- 3. GESTIONE GEOIP (Utilizza i tuoi moduli pronti) ---
def clean_html(text: str) -> str:
    """Sanificazione minima per messaggi Telegram HTML"""
    if not text: return ""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def should_suppress_alert(alert_msg, host_ip):
    """Filtro globale per firme STREAM (Kodi/IPTV)"""
    NOISY = [
        "STREAM ESTABLISHED packet out of window",
        "STREAM ESTABLISHED invalid ack",
        "STREAM SHUTDOWN RST invalid ack",
        "STREAM CLOSEWAIT FIN out of window"
    ]
    # Se il messaggio contiene una delle firme "rumorose"
    if any(sig in str(alert_msg) for sig in NOISY):
        # Se l'IP è quello di Kodi OPPURE se l'IP esterno sta parlando con Kodi
        # (Per sicurezza, se la firma è quella, silenziarla ovunque è accettabile in casa)
        return True
        
    return False

def _should_skip_event(event):
    """Filtro SOC v5.2 - Logica Inversa con Kill-Switch Streaming"""

    # 1. TRASFORMAZIONE GLOBALE
    # Trasformiamo l'intero evento in stringa per una scansione totale
    ev_full = json.dumps(event).lower()

    # 2. BLACKLIST MANDATORIA (IP, Servizi rumorosi e RUMORE STREAMING)
    kill_list = [
        "192.168.1.52", "127.0.0.1", "::1", # Traffico locale/bot
        "checksum", "quic", "failed decrypt",
        "google", "telegram", "github", "ntp.org", "akamai",
        # --- KILL-SWITCH KODI/IPTV ---
        "packet out of window", 
        "invalid ack", 
        "stream shutdown rst",
        "closewait fin out of window"
    ]

    if any(word in ev_full for word in kill_list):
        return True

    # 3. LOGICA INVERSA (La "Whitelist" di Sicurezza)
    # Passano solo eventi che contengono queste parole chiave
    security_keywords = [
        "pam", "ssh", "auth", "password", "login",
        "failed", "denied", "suricata", "alert", "attack", "invalid"
    ]

    if not any(key in ev_full for key in security_keywords):
        return True

    # Se arriviamo qui, l'evento è un potenziale allarme di sicurezza
    return False

# --- 3. FUNZIONI DI SUPPORTO (Utility, Geo e Filtri base) ---
def _get_country_flag(ip_str):
    """Estrae la bandiera GeoIP in modo sicuro (Fix v3.6)"""
    import geoip2.database
    
    # Check preliminari per evitare lookup inutili
    if not ip_str or ip_str == "unknown" or _is_internal_ip(ip_str):
        return "🏠"

    # Percorsi database (stessi di correlate_ip)
    db_paths = ["/usr/share/GeoIP/GeoLite2-Country.mmdb", "/var/lib/GeoIP/GeoLite2-Country.mmdb"]
    
    for path in db_paths:
        if os.path.exists(path):
            try:
                # Usiamo 'with' per garantire che il reader sia definito e chiuso
                with geoip2.database.Reader(path) as reader:
                    res = reader.country(ip_str)
                    iso = res.country.iso_code
                    if iso:
                        # Converte ISO in emoji flag
                        return "".join(chr(127397 + ord(c)) for c in iso.upper())
                    return "🌍"
            except Exception:
                continue # Prova il prossimo path se questo fallisce
                
    return "🏳️"

def _update_geo_stats(flag):
    """Aggiorna il conteggio delle nazioni in modo persistente."""
    if not flag: return
    try:
        stats = {}
        if os.path.exists(STATS_FILE):
            with open(STATS_FILE, "r") as f:
                stats = json.load(f)

        stats[flag] = stats.get(flag, 0) + 1

        with open(STATS_FILE, "w") as f:
            json.dump(stats, f, indent=4)
    except Exception as e:
        log_error(f"[STATS] Errore salvataggio geo_stats: {e}")

# Percorso dinamico per il Mute (interruttore)
MUTE_FILE = os.path.join(BASE_DIR, ".alert_mute")

class AlertState:
    """
    Stato interno per deduplicare alert, gestire finestre temporali ed evitare spam.
    """
    def __init__(self):
        self.last_ts: str | None = None
        self.last_alerts: Dict[str, float] = {}  # key → epoch last_sent
        self.window_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)


def _parse_ts(ts: str | None) -> float:
    """Converte i timestamp ISO di Suricata/ES in formato epoch float."""
    if not ts:
        return time.time()
    try:
        ts_clean = ts.replace("Z", "").split("+")[0]
        return datetime.datetime.fromisoformat(ts_clean).timestamp()
    except Exception:
        return time.time()


# --- 5. LOGICA DI CLASSIFICAZIONE MITRE ---

def _classify_mitre(msg, evs=None):
    """
    Mappa i messaggi sulle categorie MITRE ATT&CK reali.
    evs è opzionale per garantire compatibilità con chiamate legacy (Anti-Crash).
    """
    # Protezione contro NoneType o formati non stringa
    m_str = str(msg) if msg else ""
    m_lower = m_str.lower()

    # 1. Accesso alle Credenziali (PAM / SSH Brute Force)
    if any(x in m_lower for x in ["auth failure", "password failed", "invalid user", "failed password"]):
        return "Credential Access (T1110)"

    # 2. Discovery / Network Scanning (Suricata / Checksum / Privacy)
    # Mapping T1046: Network Service Scanning
    if any(x in m_lower for x in ["invalid checksum", "potential corporate privacy", "protocol command decode"]):
        return "Discovery (T1046)"

    # 3. Execution (Tentativi di esecuzione comandi via SSH/Web)
    if any(x in m_lower for x in ["shellcode", "command injection", "remote code execution"]):
        return "Execution (T1203)"

    # 4. Filtraggio Rumore di Sistema (CRON / Root Session)
    if "session opened for user root" in m_lower and "cron" in m_lower:
        return "System Maintenance (Noise)"

    # Fallback Generico
    return "Initial Access / General"

import re

def _bucket_key(ev: Dict[str, Any]) -> str:
    """
    Genera una chiave univoca basata su IP e Categoria MITRE.
    v5.5 Hardened: Aggiunto fallback Regex per log non strutturati (rhost/from).
    """
    # 1. Estrazione IP Sorgente (Layered JSON)
    src = (
        ev.get("src_ip") or
        ev.get("data", {}).get("srcip") or
        ev.get("source", {}).get("ip") or
        ev.get("flow", {}).get("src_ip") or
        ev.get("data", {}).get("src_ip") or
        "unknown"
    )
    
    if src == "unknown":
        logger.warning(f"[DEBUG-IP] Evento senza IP! Contenuto: {list(ev.keys())}")

    # 2. FALLBACK: Estrazione Disperata (Regex su full_log)
    # Se i campi strutturati falliscono, cerchiamo l'IP nel testo grezzo
    if src == "unknown" and ev.get("full_log"):
        # Cerca pattern classici: rhost=IP, from IP, o IP isolato
        match = re.search(r'(?:rhost=|from\s+|source\s+)([0-9]{1,3}(?:\.[0-9]{1,3}){3})', ev["full_log"])
        if match:
            src = match.group(1)

    # 3. Estrazione Firma / Descrizione Regola
    sig = (
        ev.get("signature") or
        ev.get("rule", {}).get("description") or   # Descrizione regola Wazuh
        (ev.get("alert") or {}).get("signature") or
        "unknown"
    )

    # 4. Classificazione MITRE
    mitre = _classify_mitre(sig)

    # 5. Rafforzamento Categorizzazione per PAM/SSH
    # Se il MITRE è generico ma il log parla di login, forziamo la categoria corretta
    ev_str = str(ev).lower()
    if mitre in ["General", "unknown"]:
        if "pam_unix" in ev_str or "authentication failure" in ev_str or "sshd" in ev_str:
            mitre = "Credential Access"

    return f"{src}|{mitre}"

def simplify_payload(text):
    """
    Sfoltisce i log chilometrici (Windows/Wazuh) estraendo solo l'essenziale.
    """
    if not text or not isinstance(text, str):
        return "Nessun dettaglio disponibile."
    
    # Rilevamento specifico Windows Event 4624 (Logon)
    if 'eventID":"4624"' in text or "ACCESSO ANONIMO" in text:
        user = "ANONYMOUS" if "ACCESSO ANONIMO" in text else "Utente Sconosciuto"
        ip = "Locale"
        
        # Estrazione rapida con regex per evitare crash su JSON malformati
        user_match = re.search(r'targetUserName":"(.*?)"', text)
        ip_match = re.search(r'ipAddress":"(.*?)"', text)
        
        if user_match: user = user_match.group(1)
        if ip_match: ip = ip_match.group(1)
        
        return f"🔐 Accesso Riuscito: {user} da {ip} (Win-4624)"

    # Se è un log generico troppo lungo (es. dump di pacchetti o errori shell), lo tagliamo
    return (text[:150] + "...") if len(text) > 150 else text

# --- 6. COSTRUZIONE MESSAGGIO (REPORTING) - v5.6.2 UPDATED ---
def _build_alert_message(key: str, events: List[Dict[str, Any]], narrative_summary: str = "") -> str:
    """
    Costruisce il messaggio finale per Telegram con Scoring degli indizi,
    Riconoscimento Geografico (GeoIP), Distinzione Internal/External
    e Identificazione Identità Amministrativa (v5.6.2).
    """
    parts = key.split("|", 1)
    src_ip = parts[0]
    mitre = parts[1] if len(parts) > 1 else "General"
    total = len(events)

    # 1. Estrazione e pesatura degli indizi (Signatures)
    sig_list = []
    is_admin_action = False  # Flag per riconoscimento Fabio
    
    for ev in events:
        # Priorità 1: Signature Suricata
        sig = ev.get("signature") or (ev.get("alert") or {}).get("signature")
        if sig:
            sig_list.append(sig)
            continue

        # Priorità 2: DNS Query
        dns = ev.get("dns", {})
        if isinstance(dns, dict):
            dns_name = (dns.get("query", {}).get("rrname") if isinstance(dns.get("query"), dict)
                        else dns.get("rrname") or dns.get("query"))
            if dns_name:
                sig_list.append(f"DNS: {dns_name}")
                continue

        # Priorità 3: TLS Sni
        tls = ev.get("tls", {})
        if isinstance(tls, dict) and tls.get("sni"):
            sig_list.append(f"TLS: {tls.get('sni')}")
            continue

        # Priorità 4: Log PAM / Windows Auth (v5.7 Fix - Anti-JSON Dump)
        # Identifichiamo se è un log Windows o un log PAM standard
        full_log_str = str(ev.get("full_log", ""))
        is_windows = 'eventID":"4624"' in full_log_str
        
        if ev.get("category") == "auth.pam" or "pam_unix" in full_log_str or is_windows:
            full_log = full_log_str
            raw_pam = ev.get("pam", {}).get("message") or full_log or "Access Attempt"

            # Applichiamo la pulizia qui per trasformare il JSON in riga singola
            pam_msg = simplify_payload(raw_pam)

            # --- LOGICA IDENTITÀ AMMINISTRATIVA (v5.6.2) ---
            if "fabiopow" in full_log.lower() and ("session opened" in full_log.lower() or "sudo" in full_log.lower()):
                is_admin_action = True

            sig_list.append(f"PAM Auth: {pam_msg}")
            continue

        # Priorità 5: Protocollo (Fallback)
        proto = ev.get("app_proto") or ev.get("network", {}).get("protocol")
        if proto and proto not in ["failed", "unknown"]:
            sig_list.append(f"Traffico {proto.upper()}")
            continue

        sig_list.append("Attività Generica")

    # 2. Logica di Scoring
    scored_sigs = {}
    for s in sig_list:
        if s.startswith("DNS:") or s.startswith("TLS:"):
            weight = 100
        elif "PAM Auth" in s:
            weight = 5000
        elif "SURICATA" in s:
            weight = 60
        elif s.startswith("Traffico"):
            weight = 20
        else:
            weight = 1

        if s not in scored_sigs:
            scored_sigs[s] = {'score': weight, 'count': 1}
        else:
            scored_sigs[s]['score'] += weight
            scored_sigs[s]['count'] += 1

    if scored_sigs:
        top_sig = max(scored_sigs.items(), key=lambda x: x[1]['score'])[0]
        top_cnt = scored_sigs[top_sig]['count']
    else:
        top_sig, top_cnt = "Traffico Indeterminato", 0

    # 3. Analisi Geografica e Identità Host
    is_internal = _is_internal_ip(src_ip)
    
    # Override Hostname per sistema locale
    display_ip = src_ip
    if is_admin_action:
        display_ip = "Local System (fabiopow)"
        origin_tag = "🛡️ [ADMIN-NODE]"
    elif is_internal:
        origin_tag = "🏠 [INTERNAL]"
    else:
        flag = _get_country_flag(src_ip)
        origin_tag = f"{flag} [EXTERNAL]" if flag else "🌐 [EXTERNAL]"
        if flag: _update_geo_stats(flag)

    # 4. Composizione Messaggio HTML
    first_ts = events[0].get("@timestamp") or events[0].get("timestamp")
    last_ts = events[-1].get("@timestamp") or events[-1].get("timestamp")

    # Filtro Anti-Spam AI (v3.2)
    if narrative_summary:
        narrative_lower = narrative_summary.lower()
        silence_triggers = ["non è stata rilevata alcuna minaccia", "non sono state rilevate minacce", "nessuna minaccia identificabile"]
        if any(phrase in narrative_lower for phrase in silence_triggers) and not is_admin_action:
            logger.info(f"[SOC-SILENCE] Scartato alert irrilevante per IP {src_ip}")
            return None

    lines = []
    lines.append("⚠️ <b>Alert di correlazione Nanobot</b>")
    
    # Badge Identità Amministrativa
    if is_admin_action:
        lines.append("👤 <b>Identità</b>: <code>✅ AUTHORIZED_ADMIN (Fabio)</code>")

    if narrative_summary:
        lines.append(f"\n{clean_html(narrative_summary)}")
        lines.append("---")

    lines.extend([
        f"📍 Sorgente: {origin_tag} <code>{clean_html(display_ip)}</code>",
        f"🎯 MITRE Category: <code>{clean_html(mitre)}</code>",
        f"📊 Eventi aggregati: <b>{total}</b>",
        f"🔍 Indizio principale: <code>{clean_html(top_sig)}</code>"
    ])

    if top_cnt > 1: lines[-1] += f" (×{top_cnt})"
    if first_ts and last_ts:
        lines.append(f"🕒 Finestra: <code>{clean_html(first_ts)}</code> → <code>{clean_html(last_ts)}</code>")

    lines.append("\n📝 <b>Sintesi Analitica MITRE</b>")
    
    # Mapping personalizzato per Fabio
    if is_admin_action:
        lines.append("Attività amministrativa verificata su host locale tramite PAM/Sudo.")
    else:
        mapping = {
            "Credential Access (T1110)": "Rilevati tentativi di accesso o brute force (PAM/SSH).",
            "Discovery (T1046)": "L'host sta cercando informazioni sulla rete interna.",
            "Initial Access / General": "Attività sospetta che richiede investigazione."
        }
        lines.append(mapping.get(mitre, "Analisi automatica: rilevati metadati di protocollo significativi."))

    return "\n".join(lines)

# --- 7. FILTRAGGIO INTELLIGENTE E RATE-LIMITING ---
def _should_emit(state: AlertState, key: str, now: float, min_interval_sec: int = 120) -> bool:
    """
    Gestisce il rate-limiting degli alert. 
    Evita di inviare lo stesso alert (stessa chiave IP|MITRE) più di una volta ogni 2 minuti.
    """
    last = state.last_alerts.get(key)
    if last is None or (now - last) > min_interval_sec:
        state.last_alerts[key] = now
        return True
    return False

# Lista di domini "Safe" per controlli rapidi (Fallback)
SAFE_DOMAINS = [
    "google", "gstatic", "googleapis", "microsoft", "live.com",
    "outlook", "amazon", "aws", "akamai", "cloudflare", "apple", "icloud",
    "telegram.org", "whatsapp.net", "facebook", "instagram"
]

def _is_big_tech(ip: str, message: str) -> bool:
    """
    Versione 6.0 - Hardened Intelligence Filter.
    Silenzia solo il rumore fisiologico, bloccando l'abuso di Cloud Provider.
    """
    m_lower = message.lower()

    # --- 1. ECCEZIONE DI SICUREZZA (NON SILENZIARE MAI) ---
    # Se la firma indica una minaccia reale (Exploit, Malware, CNC, Scan attivo)
    critical_patterns = ["exploit", "trojan", "malware", "cnc", "command_and_control", "attack"]
    if any(p in m_lower for p in critical_patterns):
        return False

    # --- 2. FILTRO INFRASTRUTTURA CORE (DNS/NTP) ---
    # Silenziamo solo se è un servizio di risoluzione noto e l'indizio è generico
    core_services = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
    if ip in core_services and "dns" in m_lower:
        return True

    # --- 3. INTELLIGENCE ASN (Filtraggio Granulare) ---
    try:
        asn_info = asn_lookup(ip)
        if asn_info and "org" in asn_info:
            org_name = asn_info["org"].lower()
            
            # Provider che spesso ospitano traffico "sicuro" ma anche "malevolo"
            cloud_providers = ["google", "amazon", "microsoft", "cloudflare", "akamai", "fastly"]

            if any(p in org_name for p in cloud_providers):
                # Silenziamo SOLO se è rumore di protocollo puro (Keep-alive, Handshake)
                # Se l'indizio contiene "Policy", "Privacy" o firme Suricata specifiche, NON silenziare.
                noise_only = ["traffico tcp", "traffico udp", "handshake", "tls: unknown"]
                if any(n in m_lower for n in noise_only):
                    log_debug(f"[FILTER] Silenziato rumore di protocollo da Cloud: {org_name} ({ip})")
                    return True
                
                # Se è un alert Suricata (es. "Potential Corporate Privacy Violation")
                # ma viene da Google, lo lasciamo passare per investigazione.
                return False

    except Exception as e:
        log_error(f"[FILTER] Errore lookup ASN per {ip}: {e}")

    return False



# --- 8. SISTEMA DI INVIO INTELLIGENTE (SMART SPLIT) ---
def _raw_telegram_send(text):
    """
    Collega lo splitter alla funzione REALE di invio del bot.
    """
    try:
        # Usiamo la funzione send_alert che hai importato in alto
        # dal modulo modules.telegram_alert
        return send_alert(text)
    except Exception as e:
        log_error(f"[SEND] Errore nell'invio reale: {e}")
        return False

def send_smart_alert(message):
    """
    Gestisce lo split automatico a 4000 caratteri con protezione anti-None.
    """
    # 1. Protezione fondamentale contro messaggi nulli o vuoti
    if message is None or not message:
        # Usiamo il wrapper log_debug se disponibile, altrimenti print
        try: log_debug("[SPLITTER] Ricevuto messaggio nullo o vuoto. Ignorato.")
        except: print("[SPLITTER] Ricevuto messaggio nullo o vuoto. Ignorato.")
        return False

    MAX_CH = 4000
    
    # 2. Caso semplice: il messaggio rientra nel limite
    if len(message) <= MAX_CH:
        return _raw_telegram_send(message)

    # 3. Caso complesso: splitting necessario
    log_info(f"[SPLITTER] Messaggio di {len(message)} caratteri. Divisione in corso...")

    chunks = []
    temp_msg = message
    while temp_msg:
        if len(temp_msg) <= MAX_CH:
            chunks.append(temp_msg)
            break

        # Cerca l'ultimo a capo per non tagliare le righe a metà
        split_point = temp_msg.rfind('\n', 0, MAX_CH)
        if split_point == -1:
            split_point = MAX_CH

        chunks.append(temp_msg[:split_point])
        temp_msg = temp_msg[split_point:].lstrip()

    # 4. Invio sequenziale dei segmenti
    success = True
    for i, chunk in enumerate(chunks):
        header = f"📑 [PARTE {i+1}/{len(chunks)}]\n" if len(chunks) > 1 else ""
        try:
            _raw_telegram_send(header + chunk)
            # Piccola pausa per evitare il flood limit di Telegram
            time.sleep(0.8) 
        except Exception as e:
            log_error(f"[SPLITTER] Errore invio chunk {i+1}: {e}")
            success = False
            
    return success

# --- CORE ENGINE ---
def alerting_loop():
    """
    Core Loop v5.4 Hardened - High Efficiency Filtering.
    Fix: Allineamento parametri generate_narrative (events, agent, alerts_wazuh).
    Fix: Indentazione globale e gestione cicli infiniti.
    """
    log_info("[ALERTING] Alerting Engine Hardened v5.4 avviato.")
    state = AlertState()
    # Inizializzazione TS per evitare buchi nei log (ultimi 30 min)
    state.last_ts = (datetime.datetime.utcnow() - datetime.timedelta(minutes=30)).isoformat()

    try:
        while True:
            try:
                log_debug(f"[ALERTING] Polling Elasticsearch... (Last TS: {state.last_ts})")

                # 1. Caricamento Eventi (Suricata + PAM)
                raw_events = load_events_alert_es(since_ts=state.last_ts, limit=200) or []
                raw_pam = load_pam_events(since_ts=state.last_ts, limit=200) or []

                # 2. Unione e Normalizzazione
                combined_events = []
                for ev in (raw_events + raw_pam):
                    # --- [FIX v5.3.1] ESTRAZIONE IP MULTI-SORGENTE HARDENED ---
                    src_ip = str(
                        ev.get('src_ip') or 
                        ev.get('data', {}).get('srcip') or 
                        ev.get('source', {}).get('ip') or 
                        ev.get('flow', {}).get('src_ip') or
                        ev.get('data', {}).get('src_ip') or
                        'unknown'
                    ).strip()

                    dest_ip = ev.get('dest_ip')
                    full_log = str(ev.get('full_log', ''))

                    # 1. Ignora traffico Discovery (Kodi/TV)
                    if dest_ip in ["239.255.255.250", "224.0.0.251", "224.0.0.252"]:
                        continue

                    # 2. Ignora sessioni sudo autorizzate di fabiopow
                    if "session opened for user root" in full_log and "by fabiopow" in full_log:
                        continue

                    # 3. Se non c'è IP sorgente (unknown) e non è un'emergenza, scarta
                    if not src_ip or src_ip == "unknown":
                        continue

                    # --- [NUOVO] FILTRO RADICE WAZUH & INFRASTRUTTURA ---
                    check_payload = {
                        "indizio": str(ev.get("alert", {}).get("signature", "")) or str(ev.get("full_log", "")),
                        "src_ip": src_ip
                    }

                    if _should_skip_event(check_payload):
                        continue

                    # Normalizzazione campi temporali e categoria
                    if "category" not in ev: # È un evento PAM
                        ev["timestamp"] = ev.get("@timestamp") or datetime.datetime.utcnow().isoformat()
                        ev["category"] = "auth.pam"

                    # Assicuriamoci che l'IP estratto sia iniettato nell'evento
                    if src_ip:
                        ev['src_ip'] = src_ip
                    
                    combined_events.append(ev)

                # --- GESTIONE INCIDENTI PRONTI (TIMELINE) ---
                ready_incidents = incident_state.get_ready_incidents()
                now = time.time()

                for ip, data in ready_incidents:
                    # --- [INIZIO FILTRO KODI] ---
                    # Recuperiamo la firma dell'alert dal primo log disponibile per l'IP
                    logs = data.get("logs", [])
                    first_alert = logs[0].get("alert", {}).get("signature", "") if logs else ""
                    
                    # Se la funzione should_suppress_alert (che hai incollato sopra) dà OK, saltiamo l'invio
                    if should_suppress_alert(first_alert, ip):
                        log_info(f"[FILTER] Alert streaming soppresso per {ip} (Kodi Noise)")
                        continue 
                    # --- [FINE FILTRO KODI] ---

                    if _should_emit(state, f"INCIDENT|{ip}", now):
                        log_info(f"[TIMELINE] Generazione report per incidente concluso dall'IP: {ip} ({len(data['logs'])} eventi)")

                        try:
                            # FIX: Ordine parametri (logs, agent, alerts_wazuh)
                            sintesi = generate_narrative(data["logs"], None, [])
                            msg = _build_alert_message(f"INCIDENT_REPORT|{ip}", data["logs"], narrative_summary=sintesi)

                            if not os.path.exists(MUTE_FILE) and msg:
                                send_smart_alert(msg)
                        except Exception as e:
                            log_error(f"[ALERTING] Errore durante generazione report timeline per {ip}: {e}") 

                # 3. Se non ci sono nuovi eventi, attendi e ricomincia
                if not combined_events:
                    time.sleep(10)
                    continue

                log_info(f"[ALERTING] Recuperati {len(combined_events)} nuovi eventi (al netto dei filtri).")

                # Ordinamento per timestamp
                combined_events.sort(key=lambda x: x.get("@timestamp") or x.get("timestamp") or "")
                buckets = defaultdict(list)

                for ev in combined_events:
                    ts = ev.get("@timestamp") or ev.get("timestamp")
                    if ts and (state.last_ts is None or ts > state.last_ts):
                        state.last_ts = ts

                    key = _bucket_key(ev)
                    buckets[key].append(ev)

                # 4. Elaborazione Buckets e Riempimento Buffer
                for key, evs in buckets.items():
                    count = len(evs)
                    parts = key.split("|")
                    src_ip = parts[0]
                    mitre_cat = parts[1] if len(parts) > 1 else "General"

                    # DETERMINAZIONE SOGLIA
                    if any(x in mitre_cat for x in ["Execution", "Credential", "Exploit"]) or "PAM" in mitre_cat:
                        threshold = 1
                    elif "Discovery" in mitre_cat:
                        threshold = 20
                    else:
                        threshold = 5

                    if count >= threshold:
                        log_info(f"[BUFFER] Accumulando {count} eventi per {src_ip} nel buffer Timeline.")
                        for ev in evs:
                            incident_state.add_event(src_ip, ev)

                        # Forzatura invio immediato se critico
                        data = incident_state.get_incident(src_ip)
                        if data:
                            total_score = data.get('score', 0)
                            is_critical = total_score > 1500

                            if is_critical or _should_emit(state, f"INCIDENT|{src_ip}", time.time()):
                                log_info(f"[FORCED] Invio immediato per {src_ip} (Score: {total_score})")

                                try:
                                    sintesi = generate_narrative(data["logs"], None, [])
                                    msg = _build_alert_message(f"INCIDENT_REPORT|{src_ip}", data["logs"], narrative_summary=sintesi)

                                    if not os.path.exists(MUTE_FILE) and msg:
                                        send_smart_alert(msg)
                                except Exception as e:
                                    log_error(f"[ALERTING] Errore durante invio immediato per {src_ip}: {e}")

            except Exception as e:
                log_error(f"[ALERTING] Errore critico nel ciclo interno: {e}")
                import traceback
                log_error(traceback.format_exc())
                time.sleep(30)

            # Pausa standard tra i cicli di polling
            time.sleep(5)

    except KeyboardInterrupt:
        log_info("Interruzione manuale rilevata. Spegnimento in corso...")
        import sys
        sys.exit(0)

if __name__ == "__main__":
    alerting_loop()
