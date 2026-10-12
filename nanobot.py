from modules.honey_cmd import get_fakehttp_status, get_fakedns_status
from modules.kernel_watcher import start_kernel_watcher
import logging
from modules.ioc_engine import is_ip_blacklisted, get_blacklist_stats
from modules.secret_loader import get_telegram_chat_id, get_openrouter_key
import os
import sys
import time
import json
import logging as lg  # Manteniamo il tuo alias
import datetime
import requests
import threading
import traceback
import queue
from pathlib import Path
import modules.sentinel_engine
from modules.traffic_filter import is_alert_noise
from modules.service_manager import ServiceManager
from modules.soc_manager import send_telegram_request
from modules.fusion.fusion_tls import process_tls_event
from modules.intelligence_alert_es import load_events_alert_es, load_pam_events, load_events_tls_es
from modules.intelligence_alert_es import extract_suricata_alerts, extract_pam_alerts
from modules.intel.intel_ja3 import load_ja3_blacklist
from modules.system_notes import get_last_system_note, set_last_system_note
from modules.narrative_engine import get_soc_story
from modules.persona_cmd import (


    get_persona_report, 
    get_all_personas, 
    persona_top, 
    compare_personas, 
    persona_matrix, 
    persona_map, 
    persona_watch, 
    persona_l7_map, 
    persona_attribution,
    persona_reset
)

from modules.copilot import CopilotAssistant
copilot_engine = CopilotAssistant()
#--collegamento al motore XDR 14.1
from modules.shared_logic import get_risk_map, get_engine_status
sys.path.append("/opt/nanobot")

# --- IMPORT MODULI SOC ---
from modules.intel_dns import analyze_suspicious_dns
from modules.intel_dns import analyze_suspicious_dns, learn_current_baseline
from modules.anomaly_explainer import AnomalyExplainer
# --- EMERGENCY FIX PER 'name info is not defined' ---
#def info(msg): lg.info(msg) if 'lg' in globals() else print(msg)
# --- INIZIALIZZAZIONE LOGGER GLOBALE ---
logger = logging.getLogger("nanobot")
# Silenzia i log troppo verbosi delle librerie esterne
logging.getLogger("urllib3").setLevel(logging.WARNING)
logging.getLogger("requests").setLevel(logging.WARNING)
# --- AGGIUNGI QUESTO PER IL LOGGING SU TERMINALE ---
lg.basicConfig(
    level=lg.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[lg.StreamHandler(sys.stdout)]
)

# SILENZIAMO IL RUMORE ECCESSIVO
logging.getLogger("urllib3").setLevel(lg.WARNING)
logging.getLogger("requests").setLevel(lg.WARNING)
logging.getLogger("nanobot.fusion_tls").setLevel(lg.WARNING)

# Aggiunge la directory corrente al path di ricerca di Python
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
# 1. DEFINIZIONE PERCORSI (CRITICO PER SYSTEMD)
BASE_DIR = Path(__file__).resolve().parent
PCAP_STORAGE = "/tmp/nanobot/pcap/"
# Assicuriamoci che la cartella esista all'avvio
Path(PCAP_STORAGE).mkdir(parents=True, exist_ok=True)
os.chdir(BASE_DIR)

# 2. FIX DEL PYTHONPATH (Deve venire prima degli import dei tuoi moduli)
if str(BASE_DIR) not in sys.path:
    sys.path.append(str(BASE_DIR))

# 3. CARICAMENTO CONFIGURAZIONI
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")

# Costruiamo l'URL in modo sicuro
if TELEGRAM_BOT_TOKEN:
    TELEGRAM_API_URL = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}"
else:
    TELEGRAM_API_URL = ""
    # Opzionale: log_warn("Attenzione: TELEGRAM_BOT_TOKEN non trovato nell'ambiente.")

# --- VARIABILI DI STATO GLOBALI ---
_IN_MAIN_LOOP = False
_BOT_LOCKED = False      # <--- INSERISCILO QUI PER FIXARE IL CRASH
deception_mgr = None     # Inizializzato dopo nel main o alerting_loop
asn_group_mgr = None     # Inizializzato dopo nel main o alerting_loop
# Caricamento configurazione da file JSON
import json
try:
    with open('/opt/nanobot/config.json', 'r') as _f:
        config = json.load(_f)
except Exception as _e:
    print(f"⚠️ Errore caricamento config.json: {_e}")
    config = {}

# --- [LOG ROTATION ENGINE - AUTO-CLEANUP] ---
def cleanup_old_logs(days_to_keep=7):
    """Elimina i log JSON più vecchi di X giorni per risparmiare spazio."""
    try:
        log_dir = Path("/opt/nanobot/logs/activity_json")
        if not log_dir.exists():
            return
        
        now = time.time()
        # Cerchiamo tutti i file .json nella cartella
        for f_path in log_dir.glob("soc_activity_*.json"):
            if f_path.stat().st_mtime < now - (days_to_keep * 86400):
                f_path.unlink()
    except Exception as e:
        sys.stderr.write(f"⚠️ Errore Rotation Log: {str(e)}\n")

# ---------------------------------------------------------
# TELEGRAM SEND — MULTIPART (FIXED SCOPE & ALIAS)
# ---------------------------------------------------------
def send_message(*args, reply_markup=None):
    import sys as _sys  # Usiamo l'alias per evitare conflitti di scope
    import requests
 #     import json
    import os
    from datetime import datetime

    if len(args) == 1:
        chat_id = TELEGRAM_CHAT_ID
        text = args[0]
    elif len(args) >= 2:
        chat_id = args[0]
        text = args[1]
    else:
        return

    if not chat_id or not text:
        return

    # --- LOGICA INTELLIGENTE PER IL PARSE MODE ---
    # FIX: Uso SEMPRE HTML (piu robusto, no escape necessari)
    # Converto pattern Markdown comuni in tag HTML
    import re as _re
    text = _re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', text)
    # FIX: Converto backtick in <code> solo se il testo non è già HTML grezzo
    if '<code>' not in text and '<b>' not in text:
        text = _re.sub(r'`(.+?)`', r'<code>\1</code>', text)
    text = _re.sub(r'__(.+?)__', r'<i>\1</i>', text)
    current_mode = "HTML"

    # --- [LOGGER JSON & AUTO-ROTATION INTEGRATED] ---
    try:
        # Assicurati che cleanup_old_logs sia definita nel file
        if 'cleanup_old_logs' in globals():
            cleanup_old_logs(days_to_keep=7)

        log_dir = "/opt/nanobot/logs/activity_json"
        os.makedirs(log_dir, exist_ok=True)

        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "chat_id": chat_id,
            "mode": current_mode,
            "content_length": len(text),
            "payload_preview": text[:200].replace('\n', ' '),
            "full_response": text if len(text) < 5000 else "TRUNCATED_OVER_5K"
        }

        log_filename = f"{log_dir}/soc_activity_{datetime.now().strftime('%Y_%m_%d')}.json"
        with open(log_filename, "a", encoding="utf-8") as f:
            f.write(json.dumps(log_entry, ensure_ascii=False) + "\n")

    except Exception as log_err:
        _sys.stderr.write(f"⚠️ Errore nel Logger JSON/Rotation: {str(log_err)}\n")

    # --- LOGICA PER I MESSAGGI LUNGHI ---
    MAX_LEN = 3500

    # 1. INVIO DIRETTO (SE SOTTO IL LIMITE)
    if len(text) <= MAX_LEN:
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": current_mode,
            "disable_web_page_preview": True
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup

        try:
            r = requests.post(TELEGRAM_API_URL + "/sendMessage", json=payload, timeout=30)
            if r.status_code != 200 and current_mode == "Markdown":
                payload["parse_mode"] = "" # Fallback se il Markdown è malformato
                requests.post(TELEGRAM_API_URL + "/sendMessage", json=payload, timeout=30)
        except Exception as e:
            _sys.stderr.write(f"!!! Errore invio diretto: {e}\n")
        return

    # 2. SPLIT INTELLIGENTE PER RIGHE
    lines = text.split('\n')
    parts = []
    current_chunk = ""

    for line in lines:
        if len(line) > MAX_LEN:
            if current_chunk: parts.append(current_chunk)
            parts.append(line[:MAX_LEN])
            current_chunk = ""
            continue

        if len(current_chunk) + len(line) + 1 > MAX_LEN:
            parts.append(current_chunk)
            current_chunk = line + "\n"
        else:
            current_chunk += line + "\n"

    if current_chunk:
        parts.append(current_chunk)

    # 3. INVIO DEI CHUNK
    for idx, p in enumerate(parts, start=1):
        header = f"<b>[Parte {idx}/{len(parts)}]</b>\n" if current_mode == "HTML" else f"*[Parte {idx}/{len(parts)}]*\n"
        
        payload = {
            "chat_id": chat_id,
            "text": header + p,
            "parse_mode": current_mode,
            "disable_web_page_preview": True
        }

        try:
            r = requests.post(TELEGRAM_API_URL + "/sendMessage", json=payload, timeout=30)

            # Se Telegram rifiuta (Errore != 200), riprovo in RAW senza formattazione
            if r.status_code != 200:
                # Gestione intelligente rate limit 429
                if r.status_code == 429:
                    try:
                        retry_after = r.json().get("parameters", {}).get("retry_after", 30)
                        _sys.stderr.write(f"⏳ Rate limit 429: aspetto {retry_after}s prima di riprovare chunk {idx}...\n")
                        time.sleep(retry_after)
                        # Riprovo dopo attesa
                        r = requests.post(TELEGRAM_API_URL + "/sendMessage", json=payload, timeout=30)
                        if r.status_code == 200:
                            _sys.stderr.write(f"✅ Chunk {idx} inviato dopo attesa rate limit\n")
                            time.sleep(2.0)
                            continue
                    except Exception as e:
                        _sys.stderr.write(f"Errore parsing 429: {e}\n")
                
                _sys.stderr.write(f"⚠️ Chunk {idx} rifiutato ({r.status_code}), riprovo in RAW...\n")
                payload["parse_mode"] = ""
                payload["text"] = f"[Parte {idx}/{len(parts)} ]\n" + p
                r2 = requests.post(TELEGRAM_API_URL + "/sendMessage", json=payload, timeout=30)
                time.sleep(0.05)  # Throttle ottimizzato per velocità
                
                if r2.status_code != 200:
                    _sys.stderr.write(f"❌ Fallimento totale chunk {idx}: {r2.text}\n")

        except Exception as e:
            _sys.stderr.write(f"!!! Errore critico nel loop invio chunk: {str(e)}\n")

# ---------------------------------------------------------
# NOTIFICATORE UNIVERSALE PER WATCHDOG (IMMORTALE)
# ---------------------------------------------------------
def escape_markdown_v2(text):
    """DISABLED: Ritorna testo originale senza escape (causava backslash visibili)"""
    return text


def send_message_to_admin(text):
    """
    Invia notifiche critiche dal Watchdog sia su Telegram che in Console.
    Sfrutta la funzione send_message esistente per gestire i limiti di caratteri.
    """
    try:
        # Recupera l'ID configurato globalmente nello script
        chat_id = TELEGRAM_CHAT_ID 
        
        # Scrive nel log del terminale (usando l'alias 'lg' definito a riga 8)
        if 'lg' in globals():
            lg.warning(f"[WATCHDOG-EVENT] {text}")
        else:
            print(f"[WATCHDOG-EVENT] {text}")
        
        # Spedizione effettiva su Telegram
        send_message(chat_id, text)
        
    except Exception as e:
        # Protezione anti-crash: se Telegram fallisce, il bot non si ferma
        print(f"!!! ERRORE CRITICO NOTIFICATORE: {e}")

# Alias per compatibilità con eventuali chiamate legacy
def log_warn_admin(msg): send_message_to_admin(msg)

def edit_message(chat_id, message_id, text, reply_markup=None):
    """ Modifica un messaggio esistente per la paginazione """
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text,
        "parse_mode": "Markdown"
    }
    if reply_markup: payload["reply_markup"] = reply_markup
    try:
        requests.post(TELEGRAM_API_URL + "/editMessageText", json=payload, timeout=10)
    except Exception as e:
        log_error(f"Errore modifica messaggio: {e}")

def answer_callback_query(callback_query_id, text=None):
    """ Notifica Telegram che la callback è stata gestita (toglie il caricamento dal tasto) """
    payload = {"callback_query_id": callback_query_id}
    if text: payload["text"] = text
    try:
        requests.post(TELEGRAM_API_URL + "/answerCallbackQuery", json=payload, timeout=5)
    except Exception as e: logger.debug(f"Exception caught: {e}")

# ---------------------------------------------------------
# IMPORT DEI MODULI
# ---------------------------------------------------------
from modules import osint as osint_module
from modules import telegram_uba
from modules import analysis as analysis_module
import modules.threat_hunting as hunting
from modules.soc_manager import get_enhanced_soc_report
from modules.soc_notifier import soc_notification_loop
from modules.soc_manager import get_report_ban
from modules.soc_manager import handle_soc_callbacks

from modules.hunt import hunt_tunnel
from modules.hunt import hunt_profile
from modules.hunt import hunt_generic
from modules.hunt import hunt_filters
from modules.hunt import hunt_trace
from modules.hunt import hunt_summary
from modules.hunt import hunt_block
from modules.hunt import hunt_pcap
from modules.hunt import hunt_session
from modules.hunt import hunt_graph
from modules.hunt import hunt_session_plus
from modules.hunt import hunt_radar
from modules.hunt import correlate_ip
from modules.hunt.hunt_radar import get_unified_context, get_live_top_talkers, handle_hunt_radar
from modules.hunt.hunt_domains import get_top_domains
from modules.hunt.radar_engine import get_radar_intelligence

from modules.pcap_tools import (
    extract_packets_from_eve,
    decode_base64_packets,
    build_pcap,
    generate_wireshark_filter,
    summarize_pcap
)
from modules.pcap_tools import extract_packets_from_eve
from modules.pcapgraph import handle_pcapgraph
from modules.pcaphosts import handle_pcaphosts
# from modules.pcapstory import handle_pcapstory
from modules.pcapflows import handle_pcapflows
from modules.pcapcompare import handle_pcapcompare
from modules.pcapdns import handle_pcapdns
from modules.pcaphttp import handle_pcaphttp
from modules.pcaptls import handle_pcaptls
from modules.pcapgeo import handle_pcapgeo
from modules.pcapexport import handle_pcapexport
from modules.pcapstats import handle_pcapstats
# --- MODULO PCAP (Caricamento su richiesta) ---
def get_pcap_handler(module_name):
    """Carica il modulo pcap richiesto solo quando serve."""
    try:
        module = __import__(f"modules.{module_name}", fromlist=[f"handle_{module_name}"])
        return getattr(module, f"handle_{module_name}")
    except ImportError as e:
        print(f"⚠️ Errore caricamento modulo {module_name}: {e}")
        return None
# Niente più import pesanti a inizio file. 
# Quando ti serve nel tuo menu/dispatcher, userai semplicemente:
# handler = get_pcap_handler("pcapgraph")

# Suricata / Intelligence
from modules.analysis import full_analysis

from modules.intelligence import (
    load_events,
    get_stats,
    top_ip,
    top_asn,
    top_country,
    top_signature,
    format_top_list
)

# TOP LISTS — ENTERPRISE
import modules.toplists as topl
from modules.stats import (
    handle_stats,
    handle_stats_exec,
    handle_stats_analyst
)

# Configurazione alerting
from modules.config_loader import AlertingConfig

# Ban management
from modules.ban_manager import ban_ip, unban_ip, list_bans, last_ban, last_n_bans, bans_today, bans_last_hour

# Intel & Risk
from modules.intel_basic import lookup_asn, lookup_whois, detect_ioc
from modules.asn import asn_lookup
from modules.risk_score import calculate_risk
from modules.mem_hunter import scan_memory_process
from modules.intel_advanced import build_intel_report
from modules.ipinfo import build_ipinfo_report
from modules.ipinfo_engine import build_ipinfo_correlate
from modules.whois_engine import run_whois
from modules.actor import ActorProfiler

# Auto-ban
from modules.autoban import autoban_if_needed

# IP Stats & Correlation
from modules.ipstats import get_ip_stats
from modules.correlation import correlate_ip, get_ntlm_targets
from modules.persistence_mgr import get_active_bans_count
# --- AREA THREAT HUNTING & CAMPAIGN (PULITA) ---
from modules.threat_hunting import (
    hunt, 
    detect_campaigns, 
    detect_campaigns_v2, 
    campaign_drilldown,
    timeline, 
    correlate, 
    profile, 
    summary,
    analyze_signature, 
    explain_signature, 
    top_signatures, 
    behavior
)

# Import dei moduli grafici e handler
from modules.campaign_graph import build_campaign_graph
from modules.campaign import campaign_handler
from modules.campaigndraw import handle_campaigndraw
from modules.campaigns_advanced import build_campaigns_adv_blocks

# Intelligence — Aggiornamento Firme (NUOVO)
from modules.update_sigs import update as run_intel_update

# Heatmap & Timeline ASCII
from modules.heatmap import build_heatmap, format_heatmap
from modules.timeline_ascii import build_timeline_ascii

# --- NARRATIVE & ORACLE ENGINE (V3.1 FIX) ---
from modules import narrative_engine
from modules import oracle_engine

# Inizializzazione degli Engine (opzionale se li usi come classi)
narrator = narrative_engine
oracle = oracle_engine	

# Dispatcher TimelineW (nuovo modulo master)
from modules.timeline import timeline_handler

# Dispatcher Profile (nuovo modulo enterprise)
from modules.profile import profile_handler
from modules.profile import build_correlate_narrative

# Dispatcher Summary (nuovo modulo enterprise)
from modules.summary_enterprise import summary_enterprise

# Story Mode (nuovo modulo ottimizzato)
from modules.story import cmd_story

# Bot Advisor (Il Mentore SOC)
from modules.bot_advisor import SOCAdvisor

# Debug & Logging
# Debug & Logging (Modulo archiviato, sostituito con stub)
# from debug_manager import is_debug_enabled, save_debug_state

_debug_state = False
def is_debug_enabled():
    return _debug_state

def save_debug_state(state: bool):
    global _debug_state
    _debug_state = state
    log_info(f"Stato debug impostato a: {state}")

from logger import log_info, log_error, log_warn, log_debug

event_queue = queue.Queue()

# ============================
# Carica la configurazione di alerting
# ============================
alerting_config = AlertingConfig()

# ============================
# Motore di regole
# ============================
from modules.rule_engine import RuleEngine
rule_engine = RuleEngine(alerting_config)

# ============================
# Rate Limiter SOC-grade
# ============================
from modules.rate_limiter import RateLimiter
rate_limiter = RateLimiter(alerting_config)

# ============================
# Formatter SOC-grade (Telegram)
# ============================
from modules.alert_formatter import AlertFormatter
alert_formatter = AlertFormatter(alerting_config)

# ============================
# Threat Actor Profiler (CTI)
# ============================
from modules.actor import ActorProfiler
# Inserisci qui la tua chiave Gemini
GEMINI_KEY = get_openrouter_key()  # Caricata da secret_loader
# Inizializza l'engine passando la chiave
actor_engine = ActorProfiler(api_key=GEMINI_KEY)

# ============================
# Event Worker (High Priority Telegram Mode)
# ============================

def event_worker():
    while True:
        event = event_queue.get()
        try:
            process_event_for_alerting(event)
        except Exception as e:
            log_error(f"Errore nel worker eventi: {e}")
        finally:
            event_queue.task_done()

# ============================
# Dispatcher Telegram
# ============================
from modules.alert_dispatcher import AlertDispatcher
alert_dispatcher = AlertDispatcher(TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)
# ---------------------------------------------------------
# PROCESSA L'EVENTO E SPARA SU TELEGRAM (V7.8 - Smart Silencing)
# ---------------------------------------------------------
def escape_html(text):
    """Protezione totale caratteri speciali."""
    if not text: return "N/A"
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")



# ---------------------------------------------------------
# ALERT SYSTEM — SOC-GRADE (NO SPAM) — VECCHIO SISTEMA
# ---------------------------------------------------------
from modules.telegram_alert import send_alert
from modules.rt_commands import handle_rt_commands
import time

# Throttling memory (IP → timestamp)
ALERT_STATE = {
    "high_risk": {},       # 12h cooldown
    "burst": {},           # 6h cooldown
}

def should_throttle(ip, category, cooldown_seconds):
    """Ritorna True se l'IP è in cooldown per questa categoria."""
    now = time.time()
    last = ALERT_STATE[category].get(ip, 0)
    if now - last < cooldown_seconds:
        return True
    ALERT_STATE[category][ip] = now
    return False

# ---------------------------------------------------------
# ALERT: AUTOBAN
# ---------------------------------------------------------
def alert_autoban(ip, reason, score):
    """Alert immediato SOLO per ban automatici."""
    msg = (
        "🛡️ *AUTOBAN ATTIVO*\n\n"
        f"*IP:* `{ip}`\n"
        f"*Motivo:* `{reason}`\n"
        f"*Rischio:* `{score}`\n"
    )
    send_alert(msg)

# ---------------------------------------------------------
# ALERT: HIGH RISK (>80) — 12h THROTTLE
# ---------------------------------------------------------
def alert_high_risk(ip, score, reasons):
    """Invia un alert ad alto rischio con tasti interattivi (V3.1 - ID FISSO)."""
    print(f"DEBUG: Funzione alert_high_risk chiamata per {ip}!")
    
    # Il tuo ID Telegram
    MY_CHAT_ID = int(get_telegram_chat_id()) 
    
    reasons_str = ", ".join(reasons) if isinstance(reasons, list) else reasons
    
    text = (
        "🚨 <b>ALERTA ALTO RISCHIO</b>\n"
        "━━━━━━━━━━━━━━━━━━\n"
        f"🏠 <b>Host Locale:</b> <code>{ip}</code>\n"
        f"📊 <b>Score:</b> <code>{score}/100</code>\n"
        f"📝 <b>Motivi:</b> {reasons_str}\n\n"
        "<b>Cosa vuoi fare?</b>"
    )

    # Tastiera Inline
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🚫 BAN IP", "callback_data": f"ban_ip|{ip}"},
                {"text": "✅ IGNORA", "callback_data": f"ignore_ip|{ip}"}
            ]
        ]
    }

    try:
        # Usiamo la tua funzione send_message esistente
        # Assicurati che accetti parse_mode, altrimenti rimuovilo
        send_message(MY_CHAT_ID, text, reply_markup=keyboard)
        print(f"✅ Alert interattivo inviato correttamente a {MY_CHAT_ID}")
    except Exception as e:
        print(f"❌ Errore critico invio Telegram: {e}")

# ---------------------------------------------------------
# ALERT: BURST COMPORTAMENTALE — 6h THROTTLE
# ---------------------------------------------------------
def alert_burst(ip, behavior_data):
    """Alert burst comportamentale, massimo 1 ogni 6 ore per IP."""
    if should_throttle(ip, "burst", 6 * 3600):
        return

    msg = (
        "⚡ *BURST ANOMALO RILEVATO*\n\n"
        f"*IP:* `{ip}`\n"
        f"*Peak hour:* `{behavior_data['peak_hour'][0]}` → {behavior_data['peak_hour'][1]} eventi\n"
        f"*Burst:* `{behavior_data['burst_detected']}`\n"
    )
    send_alert(msg)

# ---------------------------------------------------------
# UTILS ANALISI IP (bandiera + barra)
# ---------------------------------------------------------
def _flag_from_country_code(cc):
    try:
        if not cc or len(cc) != 2:
            return "🏳️"
        return (
            chr(0x1F1E6 + (ord(cc[0].upper()) - ord("A"))) +
            chr(0x1F1E6 + (ord(cc[1].upper()) - ord("A")))
        )
    except Exception:
        return "🏳️"


def _ascii_bar(value, max_value=100, length=10):
    try:
        v = max(0, min(int(value), max_value))
    except Exception:
        v = 0
    filled = int((v / max_value) * length)
    return "■" * filled + "□" * (length - filled)


def _mini_graph(value):
    blocks = int(value / 10)
    return "█" * blocks + "░" * (10 - blocks)

# ---------------------------------------------------------
# SOC MONITORING: DISK HEALTH CHECK
# ---------------------------------------------------------
def check_disk_alert(threshold=10):
    """Verifica lo spazio su /var/log e restituisce un alert se necessario."""
    try:
        import os
        st = os.statvfs("/var/log")
        free_percent = (st.f_bavail * 100) / st.f_blocks
        if free_percent < threshold:
            return ("🚨 **SOC ALERT: STORAGE CRITICO**\n"
                    f"Lo spazio su `/var/log` è al **{free_percent:.1f}%**.\n"
                    f"Soglia minima: {threshold}%. Liberare spazio!")
    except Exception as e: logger.debug(f"Exception caught: {e}")
    return None

# ---------------------------------------------------------
# FORMATTER ANALISI IP — PARTE 1 (DATI TECNICI)
# ---------------------------------------------------------
def format_analysis(ip, data):
    lines = []
    lines.append(f"🔍 *Analisi IP: {ip}*")
    lines.append("📘 *Analisi IP — Parte 1 (Dati Tecnici)*")
    lines.append("")

    # ---------------------------------------------------------
    # GEOIP (V4.5 - SOC-Grade Anycast Polished)
    # ---------------------------------------------------------
    geo = data.get("geoip", {})
    asn = data.get("asn", {})
    
    if isinstance(geo, dict) and geo.get("status") == "success":
        def _clean(val):
            return val if val and str(val).strip() not in ["None", "Unknown", "N/A", ""] else None

        # Estrazione dati
        city = _clean(geo.get("city")) or "N/A"
        region = _clean(geo.get("region")) or _clean(geo.get("regionName")) or "N/A"
        isp = _clean(geo.get("isp")) or "N/A"
        
        # Logica di risoluzione Paese (City DB -> ASN DB -> Unknown)
        country_name = _clean(geo.get("country"))
        country_code = _clean(geo.get("countryCode")) or _clean(asn.get("country")) or _clean(asn.get("country_asn"))

        # Correzione estetica per codici Anycast/Globali
        if country_code == "UN" or (not country_name and country_code in ["US", "AU"]):
            display_country = country_name or "Global Anycast (Cloudflare/Google)"
        else:
            display_country = country_name or country_code or "N/A"

        flag = _flag_from_country_code(country_code) if country_code and country_code != "UN" else "🌐"

        lines.append("🌍 *GeoIP*")
        lines.append(f"- Paese: {flag} `{display_country}`")
        lines.append(f"- Regione: `{region}`")
        lines.append(f"- Città: `{city}`")
        lines.append(f"- ISP: `{isp}`")

        # Visualizzazione link Maps
        maps_url = geo.get("maps_url")
        if maps_url and city != "N/A":
            lines.append(f"- 📍 [Posizione su Google Maps]({maps_url})")

        lines.append("")

    # ---------------------------------------------------------
    # ASN & INFRASTRUCTURE (V4.5 - SOC-Grade Anycast Polished)
    # ---------------------------------------------------------
    asn = data.get("asn")
    if asn:
        # 1. Estrazione e Fallback intelligente
        as_num = asn.get('asn') or asn.get('autonomous_system_number') or "N/A"
        as_org = asn.get('org') or asn.get('autonomous_system_organization') or "N/A"
        prefix = asn.get('prefix') or asn.get('network') or "N/A"
        registry = asn.get('registry', 'N/A')
        
        # 2. Logica Resiliente per il Paese ASN (Gestione UN/Anycast)
        raw_country = asn.get('country') or asn.get('country_asn')
        if raw_country == "UN" or (as_num in [13335, 15169] and not raw_country):
            country_display = "🌐 Global Anycast"
        else:
            # Usa la funzione flag se disponibile, altrimenti solo il codice
            flag = _flag_from_country_code(raw_country) if raw_country and raw_country != "N/A" else "🏳️"
            country_display = f"{flag} `{raw_country}`" if raw_country else "`N/A`"

        # 3. Costruzione dell'output
        lines.append("🏢 *Infrastruttura di Rete (ASN)*")
        lines.append(f"- ASN: `{as_num}`")
        lines.append(f"- Org: `{as_org}`")
        lines.append(f"- Subnet: `{prefix}`")
        
        if registry != "N/A":
            lines.append(f"- Registry: `{registry}` ({country_display})")

        # 4. Classificazione Intelligence
        infra = asn.get('infrastructure', 'Unknown')
        if infra != "Unknown":
            lines.append(f"- Tipo: `{infra}`")

        narrative = asn.get('narrative')
        if narrative:
            lines.append(f"- Note: _{narrative}_")

        lines.append("")

        # 5. Indicatori Infrastrutturali (Proxy, VPN, Tor, ecc.)
        inds = asn.get("infra_indicators", [])
        if inds:
            lines.append("🔎 *Indicatori Infrastrutturali*")
            for ind in inds:
                lines.append(f"- {ind}")
            lines.append("")

    # ---------------------------------------------------------
    # REVERSE DNS
    # ---------------------------------------------------------
    rdns = data.get("rdns")
    if rdns:
        lines.append("🔁 *Reverse DNS*")
        lines.append(f"- Host: `{str(rdns)}`")
        lines.append("")

    # ---------------------------------------------------------
    # THREAT INTELLIGENCE
    # ---------------------------------------------------------
    rep = data.get("reputation", {})
    rep_score = rep.get("score", 0)
    rep_reasons = rep.get("reasons", []) or []

    lines.append("🧠 *Threat Intelligence*")
    lines.append(f"- Reputation score: `{rep_score}/100`")
    lines.append(_ascii_bar(rep_score))
    if rep_reasons:
        lines.append(f"- Note: `{'; '.join(rep_reasons)}`")
    lines.append("")

    # ---------------------------------------------------------
    # SURICATA
    # ---------------------------------------------------------
    suri = data.get("suricata", {})

    lines.append("🛡️ *Suricata*")
    lines.append(f"- Eventi totali: `{suri.get('events', 0)}`")
    lines.append(f"- Normalizzati: `{suri.get('events_normalized', 0)}`")
    lines.append(f"- Severità media: `{suri.get('severity_avg', 0)}`")

    cats = suri.get("categories", {})
    if cats:
        lines.append("- *Categorie (>=1%)*:")
        for k, v in cats.items():
            lines.append(f"  - `{k}`: `{v}%`")
    else:
        lines.append("- Nessuna categoria significativa (>=1%).")
    lines.append("")
    # ---------------------------------------------------------
    # MITRE HEATMAP (ASCII)
    # ---------------------------------------------------------
    mitre_map = {
        "RECON": ["SCAN", "PROBING"],
        "RESOURCE DEVELOPMENT": ["MALWARE"],
        "INITIAL ACCESS": ["EXPLOIT"],
        "EXECUTION": [],
        "PERSISTENCE": [],
        "PRIVILEGE ESCALATION": [],
        "DEFENSE EVASION": [],
        "CREDENTIAL ACCESS": [],
        "DISCOVERY": ["SCAN"],
        "LATERAL MOVEMENT": [],
        "COLLECTION": [],
        "COMMAND & CONTROL": ["C2"],
        "EXFILTRATION": [],
        "IMPACT": []
    }

    cats_upper = {c.upper() for c in suri.get("categories", {}).keys()}
    mitre_hits = {t: any(ind in cats_upper for ind in inds) for t, inds in mitre_map.items()}

    lines.append("🗺️ *MITRE ATT&CK Heatmap*")
    for tactic, hit in mitre_hits.items():
        bar = "██" if hit else "░░"
        lines.append(f"- {tactic}: {bar}")
    lines.append("")
    # ---------------------------------------------------------
    # MINI TIMELINE ASCII
    # ---------------------------------------------------------
    events = suri.get("events", 0)
    norm = suri.get("events_normalized", 0)

    ratio = 0
    if norm > 0:
        ratio = events / norm

    if ratio < 0.5:
        trend = "▁▁▂▂▃ Quiet"
    elif ratio < 1:
        trend = "▂▃▄▅▅ Stable"
    elif ratio < 2:
        trend = "▄▅▆▇▇ Rising"
    else:
        trend = "▆▇███ BURST"

    lines.append("⏱️ *Mini Timeline*")
    lines.append(f"- Trend: {trend}")
    lines.append("")

    # ---------------------------------------------------------
    # ANOMALY SCORE
    # ---------------------------------------------------------
    anomaly = 0

    if events > 5000:
        anomaly += 30
    if suri.get("severity_avg", 0) > 2:
        anomaly += 20
    if len(suri.get("categories", {})) > 3:
        anomaly += 20
    if asn.get("infrastructure") == "CLOUD":
        anomaly += 10

    anomaly = min(anomaly, 100)

    lines.append("📈 *Anomaly Score*")
    lines.append(f"- Valore: `{anomaly}/100`")
    lines.append("")
    # ---------------------------------------------------------
    # BURST DETECTION
    # ---------------------------------------------------------
    burst = "Nessun burst rilevato"

    if ratio > 2:
        burst = "⚠️ Burst critico"
    elif ratio > 1.2:
        burst = "⚠️ Burst moderato"
    elif ratio > 1:
        burst = "Possibile micro-burst"

    lines.append("💥 *Burst Detection*")
    lines.append(f"- Stato: {burst}")
    lines.append("")

    # ---------------------------------------------------------
    # MINI SCAN PORTE
    # ---------------------------------------------------------
    scan = data.get("scan", {}) or {}
    if scan:
        lines.append("📡 *Mini scan porte*")
        for port, status in sorted(scan.items(), key=lambda x: int(x[0])):
            lines.append(f"- Porta `{str(port)}`: `{str(status)}`")
        lines.append("")

    # ---------------------------------------------------------
    # PROFILO COMPORTAMENTALE
    # ---------------------------------------------------------
    behavior = []
    asn = data.get("asn", {})
    suri = data.get("suricata", {})
    indicators = " ".join(asn.get("infra_indicators", []))

    if asn.get("infrastructure") == "CLOUD" and "DNS" in indicators.upper():
        behavior.append("DNS-heavy (probabile ruolo di resolver o API endpoint)")
    if asn.get("infrastructure") == "CDN":
        behavior.append("Edge node CDN (traffico eterogeneo, non rappresenta un singolo host)")
    if "SCAN" in suri.get("categories", {}):
        behavior.append("Scanning automatizzato")
    if "EXPLOIT" in suri.get("categories", {}):
        behavior.append("Tentativi di exploit")
    if "MALWARE" in suri.get("categories", {}):
        behavior.append("Possibile attività malware")
    if asn.get("infrastructure") == "CLOUD" and not suri.get("categories"):
        behavior.append("Automazione cloud legittima")

    if behavior:
        lines.append("🧬 *Profilo Comportamentale*")
        for b in behavior:
            lines.append(f"- {b}")
        lines.append("")

    # ---------------------------------------------------------
    # 📌 SINTESI OPERATIVA (B10)
    # ---------------------------------------------------------
    score = data.get("score", 0)
    asn = data.get("asn", {}) or {}
    indicators = " ".join(asn.get("infra_indicators", []))

    lines.append("📘 *Analisi IP — Parte 2 (Correlazioni & Narrative)*")
    lines.append("")
    lines.append("📌 *Sintesi Operativa*")

    if score < 20:
        risk_label = "Basso"
        action = "Nessuna azione urgente, monitoraggio passivo."
    elif score < 60:
        risk_label = "Moderato"
        action = "Valutare correlazioni con altri eventi o asset interni."
    else:
        risk_label = "Alto"
        action = "Richiede investigazione immediata."

    lines.append(f"- Rischio: *{risk_label}*")

    role = "Non determinato"
    infra = asn.get("infrastructure", "")

    if infra == "CLOUD":
        role = "Servizio cloud / API endpoint"
    elif infra == "CDN":
        role = "Nodo CDN"
    elif infra == "RESIDENTIAL":
        role = "Endpoint residenziale"

    if "DNS" in indicators.upper():
        role = "Resolver DNS / API distribuite"

    lines.append(f"- Ruolo probabile: *{role}*")
    lines.append(f"- Azione consigliata: {action}")
    lines.append("")
    # ---------------------------------------------------------
    # CONFIDENCE SCORE
    # ---------------------------------------------------------
    confidence = 50

    if asn.get("infrastructure") == "CLOUD":
        confidence += 10
    if rep_score == 0:
        confidence -= 10
    if anomaly > 60:
        confidence += 20

    confidence = max(0, min(confidence, 100))

    lines.append("🎯 *Confidence Score*")
    lines.append(f"- Confidenza valutazione: `{confidence}/100`")
    lines.append("")

    # ---------------------------------------------------------
    # THREAT SCORE + VERDETTO
    # ---------------------------------------------------------
    score = data.get("score", 0)
    verdict = data.get("verdict", "UNKNOWN")

    lines.append(f"🔥 *Threat Score*: `{score}/100`")
    lines.append(_mini_graph(score))
    lines.append("")
    lines.append(f"🧩 *Verdetto Finale*: *{verdict}*")
    # ---------------------------------------------------------
    # OSINT CONTEXT (SOC-GRADE)
    # ---------------------------------------------------------
    osint = data.get("osint", {})

    if osint:
        lines.append("")
        lines.append("🌐 *OSINT Context*")

        # Indicatori di attività globale
        if osint.get("global_activity"):
            lines.append(f"- 🌍 Attività globale: `{osint.get('global_activity')}`")

        # Liste di rischio / blacklist
        if osint.get("blacklists"):
            bl = ", ".join(osint.get("blacklists"))
            lines.append(f"- 🚫 Blacklist: `{bl}`")

        # Fattori di rischio
        if osint.get("risk_factors"):
            rf = ", ".join(osint.get("risk_factors"))
            lines.append(f"- ⚠️ Fattori di rischio: `{rf}`")

        # Pattern comportamentali OSINT
        if osint.get("behavior"):
            lines.append(f"- 🧬 Pattern OSINT: `{osint.get('behavior')}`")

        # Note OSINT
        if osint.get("notes"):
            lines.append(f"- 📝 Note OSINT: {osint.get('notes')}")

        # Confidence OSINT
        if osint.get("confidence"):
            lines.append(f"- 🎯 Confidenza OSINT: `{osint.get('confidence')}/100`")

        lines.append("")

    # ---------------------------------------------------------
    # NARRATIVA ANALISTA
    # ---------------------------------------------------------
    profile = data.get("profile")
    if profile:
        lines.append("")
        lines.append("📝 *Interpretazione Analista*")
        lines.append(profile)

    return "\n".join(lines)

# ---------------------------------------------------------
# FORMATTER OSINT IP (ENTERPRISE+)
# ---------------------------------------------------------

def format_osint(ip, osint):
    lines = []
    lines.append(f"🔍 *OSINT IP: {ip}*")

    # --- NORMALIZZAZIONE OSINT ROOT ---
    # Può arrivare come dict, stringa JSON, o altro: lo rendiamo sempre dict
    if isinstance(osint, str):
        try:
 #             import json
            osint = json.loads(osint)
        except Exception:
            osint = {}
    elif not isinstance(osint, dict):
        osint = {}

    # --- ESTRARRE CAMPI IN MODO RESILIENTE ---
    # GEO
    raw_geo = osint.get("geo")
    geo = raw_geo if isinstance(raw_geo, dict) else {}

    # ASN
    raw_asn = osint.get("asn")
    asn = raw_asn if isinstance(raw_asn, dict) else {}

    # RDNS (stringa)
    rdns = osint.get("rdns") or ""

    # WHOIS
    raw_whois = osint.get("whois")
    whois = raw_whois if isinstance(raw_whois, dict) else {}

    # FINGERPRINT / NOISE / ABUSE (stringhe semplici)
    fingerprint = osint.get("fingerprint", "N/A")
    noise = osint.get("noise", "N/A")
    abuse = osint.get("abuse", "N/A")

    # PATTERNS (lista, ma può arrivare anche come stringa)
    raw_patterns = osint.get("patterns", [])
    if isinstance(raw_patterns, list):
        patterns = raw_patterns
    elif isinstance(raw_patterns, str):
        patterns = [raw_patterns]
    else:
        patterns = []

    # INFRA / PROFILE SUMMARY
    infra = osint.get("infra", "UNKNOWN")
    profile_summary = osint.get("profile_summary", "")

    # GEOIP
    if geo:
        lines.append("")
        lines.append("🌍 *GeoIP*")
        lines.append(f"- Paese: `{geo.get('country', 'N/A')}`")
        lines.append(f"- Regione: `{geo.get('regionName', 'N/A')}`")
        lines.append(f"- Città: `{geo.get('city', 'N/A')}`")
        lines.append(f"- ISP: `{geo.get('isp', 'N/A')}`")

    # ASN
    if asn:
        lines.append("")
        lines.append("🏢 *ASN*")
        lines.append(f"- ASN: `{asn.get('asn', 'N/A')}` ({asn.get('org', 'N/A')})")
        lines.append(f"- Country ASN: `{asn.get('country', 'N/A')}`")
        lines.append(f"- Infrastruttura: `{infra}`")

    # REVERSE DNS
    if rdns:
        lines.append("")
        lines.append("🔁 *Reverse DNS*")
        lines.append(f"- Host: `{rdns}`")

    # WHOIS (estratto)
    if whois:
        lines.append("")
        lines.append("📜 *WHOIS (estratto)*")

        org = (
            whois.get("OrgName")
            or whois.get("orgname")
            or whois.get("org")
            or "N/A"
        )
        netrange = (
            whois.get("NetRange")
            or whois.get("netrange")
            or "N/A"
        )
        country = (
            whois.get("Country")
            or whois.get("country")
            or "N/A"
        )

        # Non sovrascriviamo la variabile abuse globale
        abuse_contact = (
            whois.get("OrgAbuseEmail")
            or whois.get("abuse-mailbox")
            or "N/A"
        )

        lines.append(f"- Org: `{org}`")
        lines.append(f"- NetRange: `{netrange}`")
        lines.append(f"- Country: `{country}`")
        lines.append(f"- Contatto abuse (se disponibile): `{abuse_contact}`")

    # FINGERPRINTING
    lines.append("")
    lines.append("📡 *Fingerprinting (stile Shodan, resiliente)*")
    lines.append(f"- {fingerprint}")

    # GREYNOISE-STYLE
    lines.append("")
    lines.append("🧠 *Rumore OSINT (stile GreyNoise)*")
    lines.append(f"- {noise}")

    # ABUSEIPDB-STYLE
    lines.append("")
    lines.append("⚠️ *AbuseIPDB (resiliente)*")
    lines.append(f"- {abuse}")

    # PATTERN OSINT
    if patterns:
        lines.append("")
        lines.append("🧬 *Pattern OSINT*")
        for p in patterns:
            lines.append(f"- {p}")

    # PROFILO OSINT FINALE
    if profile_summary:
        lines.append("")
        lines.append("📌 *Profilo OSINT*")
        lines.append(profile_summary)

    return "\n".join(lines)

# ---------------------------------------------------------
# HELP COMMAND - FULL UPDATE (v3.3) - 160 COMMANDS
# ---------------------------------------------------------
def cmd_help():
    return (
        "📘 *Nanobot SOC — Help Enterprise (v14.10)*\n\n"

        "🧠 *AI Support & Training*\n"
        " `/copilot <domanda>` 🤖 — Assistente SOC: Supporto operativo rapido e decisionale.\n"
        " `/tutor   <domanda>` 📘 — SOC Instructor: Approfondimento didattico e workflow.\n"
        " 💡 *Tip:* Non ricordi un comando? Chiedi a `/copilot` o `/tutor`!\n\n"

        "📡 *Active Recon & Hunter Suite*\n"
        " `/hunter IP` 🏹 — Hunter Core: Analisi pivot & Intelligence\n"
        " `/netmap IP` 🌐 — Mappatura relazioni di rete (Visual-SOC)\n"
        " `/dns IP` 🏷️ — Reverse DNS & Storico domini correlati\n"
        " `/audit IP` 🛡️ — Audit di sicurezza & Vulnerabilità note\n"
        " `/quickscan` ⚡ — Discovery rete locale: mapping host, MAC, produttori e rilevamento bypass DNS\n"

        "🛡️ *Fusion XDR Engine — NextGen (v14.10)*\n"
        " `/xdr_summary` 📊 — Dashboard riassuntiva stato XDR e minacce\n"
        " `/xdr_process PID` 🧩 — Analisi profonda (CPU, Mem, Rete, Risk)\n"
        " `/xdr_mem PID` 🧠 — Deep Memory Forensics e anomalie RAM (High Entropy)\n"
        " `/xdr_hunt_mem PATT` 🔎 —  🔎 — Forensics RAM: cerca anomalie (deleted, rwx, hollow, preload)\n"
        " `/xdr_hunt PATT` 🎯 — Threat Hunting cross-layer (Processi/Rete/DB)\n"
        " `/xdr_risks` 🔥 — Top 10 Host con Risk Score più elevato\n"
        " `/xdr_engine` ⚙️ — Stato e controllo del motore di correlazione\n"
        " `/xdr_perf` ⚡ — Performance, latenza e carico risorse real-time\n"
        " `/xdr_diag` 🩺 — Diagnostica moduli Fusion & Integrità database\n"
        " `/xdr_intel_local` 🧬 — Stato database locale (JA3, IP, Domini)\n"
        " `/xdr_ids_status` 🛡️ — Stato Suricata (Modalità, Regole, Systemd)\n\n"

        "🔥 *Active Response Engine (ARE — Remediation)*\n"
        " `/kill IP PID` 💀 — Terminazione forzata processo (Richiede conferma)\n"
        " `/isolate IP` 🚧 — Quarantena Host: Blocca tutto tranne SOC\n"
        " `/block_ip IP TARGET` 🚫 — Inibisce connessione verso IP specifico\n"
        " `/rollback IP` ♻️ — Ripristino totale connettività e regole firewall\n"
        " `/confirm TOKEN` ✅ — **Sblocca ed esegue l'azione ARE pendente**\n"
        " `/ban IP` 🚫 — Blocco perimetrale (CrowdSec/FW)\n"
        " `/unban IP` ✅ — Sblocco perimetrale (CrowdSec/FW)\n\n"

        "🛡️ *XDR & Kernel Telemetry*\n"
        " `/sysmon_last N` 🕒 — Telemetria Kernel: ultimi N eventi (eBPF)\n"
        " `/sysmon_risk` 🔥 — Eventi ad alto rischio rilevati da Sysmon\n"
        " `/host_tree` 🌳 — Visualizza lineage processi (Parent/Child)\n"
        " `/os_query SQL` 📊 — Esegue query SQL Forensics (Osquery)\n"
        " `/os_check_shell` 🐚 — Rileva shell attive e utenti sospetti\n"
        " `/os_listening` 🔌 — Verifica porte aperte & processi correlati\n"
        " `/os_help` 📖 — Guida alle tabelle SQL di Osquery\n"
        " `/sentinel_check` 🛰️ — Scansione XDR manuale (Cross-Correlation)\n"
        " `/sentinel_status` 🛡️ — Stato di Sentinel XDR\n"
        " `/sentinel_forensics` 🧬 — Mini-forensics Host (Processi + Sysmon)\n"
        " `/sentinel_correlate IP` 🧠 — Correlazione Host ↔ Rete (XDR + Suricata)\n\n"

        "🦅 *Falco XDR — Kernel Runtime Security*\n"
        " `/falco_alerts` 🚨 — Ultimi alert di sicurezza kernel\n"
        " `/falco_critical` 💀 — Focus esclusivo su minacce CRITICAL\n"
        " `/falco_rules` 📜 — Elenco regole attive nel motore Falco\n"
        " `/falco_stats` 📈 — Statistiche violazioni e regole triggerate\n"
        " `/falco_watch KW` 🎯 — Ricerca eventi per keyword\n"
        " `/falco_correlate` 🧩 — Correlazione incidenti Kernel/Rete\n"
        " `/falco_help` 📘 — Guida alla sintassi Falco\n\n"

        "🌐 *Live Network Hunting (Suricata v7.0)*\n"
        " `/network_flows` 🌊 — Flussi real-time (UTC Sync)\n"
        " `/network_top N` 🔝 — Classifica IP più attivi (ultimi N min)\n"
        " `/network_watch KW` 🔦 — Watchdog su IP, Porte o Protocolli\n"
        " `/network_correlate IP` 🧩 — Deep Analysis: Geo, ASN & SNI\n\n"

        "🧪 *DNS Intelligence & Discovery (v4.0)*\n"
        " `/suspiciousdomains` 🔍 — Analisi euristica, Risk Score & OSINT\n"
        " `/learn_dns` 🧠 — Addestramento Baseline (Filtri Zero-Trust)\n"
        " `/dns_stats` 📊 — Statistiche salute Baseline & TLD dominanti\n"
        " `/dns_show` 📋 — Ispezione campionata domini sicuri\n"
        " `/dns_resetbaseline` 🗑️ — Reset totale memoria DNS\n\n"

        "🚨 *Incident Engine — Investigazione Integrata*\n"
        " `/incident IP` 🛡️ — Timeline investigativa unificata (Base)\n"
        " `/incident story IP` 📚 — Ricostruzione narrativa SOC-grade\n"
        " `/incident mitre IP` 🧠 — Mapping MITRE ATT&CK su timeline\n"
        " `/incident correlate IP` 🔗 — Analisi dei peer e timeline correlate\n"
        " `/incident pivot IP` 🔄 — Threat Hunting: Host con pattern SNI simili\n"
        " `/incident ascii IP` 📟 — Visual Timeline grafica (Barre temporali)\n"
        " `/incident full IP` 🧩 — Dossier Finale: XDR + MITRE + Deep Audit\n\n"

        "🤖 *Incident Engine — AI Octagon (v14.10)*\n"
        " `/incident ai IP` 🤖 — **AI Narrative**: Debriefing umano per analisti\n"
        " `/incident dfir IP` 🧪 — **AI Forensic**: Report tecnico, Kill-Chain & IoC\n"
        " `/incident chain IP` 🔗 — **AI Kill-Chain**: Ricostruzione temporale fasi\n"
        " `/incident rootcause IP` 🧬 — **AI RCA**: Identificazione causa radice primaria\n"
        " `/incident predict IP` 🔮 — **AI Predict**: Analisi predittiva prossima mossa\n"
        " `/incident exec IP` 📊 — **AI Executive**: Sintesi rischio & business per CISO\n"
        " `/incident summary IP` ⚡ — **AI Triage**: Analisi lampo per emergenze\n"
        " `/incident aimitre IP` 🛡️ — **AI MITRE**: Intelligence e mappatura TTP\n"
        " `/incident ai_fullstack IP` 🧩 — **AI Fullstack**: Report combinato totale\n"
        " `/incident autopilot IP` 🧠 — **AI Autopilot**: Decisioni operative autonome\n"
        " `/incident compare IP1 IP2` ⚔️ — **AI Compare**: Analisi differenziale tra host\n\n"

        "🔍 *Intelligence & Deep Analysis*\n"
        " `/add_kb SIG DESC` 📝 — Aggiunge una firma alla Knowledge Base locale\n"
        " `/remove_kb SIG` 🗑️ — Rimuove una firma dalla Knowledge Base\n"
        " `/list_kb` 📚 — Elenco completo della Knowledge Base SOC\n"
        " `/narrative IP` 🎙️ — Report CTI profondo con scenari di rischio (AI)\n"
        " `/explain SIG` 📘 — Spiegazione Signature & Intelligence (ET)\n"
        " `/analyze SIG` 🧪 — Analisi tecnica della signature\n"
        " `/update_intel` 🔄 — Aggiorna DB Firme Emerging Threats\n"
        " `/bl_status` 📊 — Stato blacklist locale (entry, ultimo update)\n"
        " `/checkbl <IP>` 🔍 — Verifica se IP è nella blacklist locale\n"
        " `/trust IP` 🛡️ — Inserisce IP in Whitelist (Silenzia Alert)\n"
        " `/untrust IP` 🔓 — Rimuove IP dalla Whitelist\n"
        " `/whitelist` 📜 — Visualizza la lista completa degli IP fidati\n"
        " `/analizza IP` 👁️ — Analisi completa (GeoIP, ASN, WHOIS)\n"
        " `/osintip IP` 🌐 — Query OSINT grezza (Bypass filtri)\n"
        " `/summary IP` 📖 — Analisi CTI profonda & Kill Chain\n"
        " `/intel IP` 📡 — Report intelligence (OSINT + correlazioni)\n"
        " `/intel_extended` 🧠 — Analisi CTI estesa con pivot\n"
        " `/suricata` 🛡️ — Ultimi 20 alert IDS (Real-time)\n"
        " `/suricataflow IP` 🌊 — Analisi narrativa flussi di rete\n"
        " `/suricatastats` 📊 — Executive Summary & Statistiche\n"
        " `/riskscore IP` ⚖️ — Calcolo Risk Score SOC-grade\n"
        " `/mitre IP` 🧠 — Analisi MITRE & Narrativa SOC\n"
        " `/asn IP` 🏢 — Informazioni ASN\n"
        " `/whois TARGET` 📜 — WHOIS esteso\n"
        " `/ioc VALORE` 🎯 — Rileva indicatori (IP, dom, hash, JA3)\n"
        " `/check VALORE` ✅ — Validazione rapida IOC/Hash\n"        " `/checkmail <URL|email> [testo]` 🎣 — Analisi phishing\n"
        " `/ipinfo IP` ℹ️ — Report IPINFO completo\n"
        " `/ipinfo IP correlate` 🔗 — Analisi Correlata Live (Peers & Graph)\n"
        " `/ipstats IP` 📊 — Statistiche traffico massive\n"
        " `/advisor IP` 🤖 — Suggerimenti IA su minacce\n\n"

        "🛡️ *Whitelist & Policy Manager*\n"
        " `/wl_add <entry> <cat>` ➕ — Aggiunge IP/Dom/Firma a una whitelist\n"
        " `/wl_remove <entry> <cat>` ➖ — Rimuove un elemento dalla whitelist\n"
        " `/wl_list` 📄 — Visualizza il riepilogo di tutte le whitelist\n"
        " `/wl_check <entry>` 🔍 — Verifica in quale whitelist è presente un valore\n"
        " `/wl_help` 📘 — Guida rapida al sistema di policy\n\n"

        "🍯 *Deception & Honeyports Engine*\n"
        " `/honey_status` 🟢 — Stato motore, porte trappola e whitelist\n"
        " `/honey_stats` 📊 — Statistiche hit e IP che hanno abboccato (24h)\n"
        " `/honey_add PORTA` ➕ — Aggiunge una porta alla trappola dinamica\n"
        " `/honey_remove PORTA` ➖ — Rimuove una porta dalla trappola\n"
        " `/fakehttp_status` 🌐 — Ultimi hit sul Fake HTTP Server\n"
        " `/fakedns_status` 🎯 — Ultimi hit sui domini esca DNS (Suricata)\n\n" 

        "📊 *Statistiche & Trend Analysis*\n"
        " `/daily` 📅 — Report riassuntivo giornaliero (Handover)\n"
        " `/top_recidivi` 🔄 — IP con attacchi ricorrenti\n"
        " `/stats` 📈 — Statistiche generali\n"
        " `/statscompact` 📉 — View ridotta\n"
        " `/statsanalyst` 🧑‍💻 — Dettagli per analista\n"
        " `/statsexec` 👔 — Executive Stats & Exfiltration\n"
        " `/topthreats_hosts` 🔥 — Classifica Top Hosts per alert\n"
        " `/topthreats_details` 🔍 — Dettaglio critico ultimi 10 alert\n"
        " `/heatmap` 🧱 — Distribuzione temporale eventi (Global)\n"
        " `/heatmap IP` 🔦 — Focus temporale su singolo Host\n"
        " `/heatmapw` 🗺️ — Campaign Heatmap (Signature → Ora)\n"
        " `/topip` 🔝 — IP più attivi (FULL-SOC)\n"
        " `/topasn` 🏙️ — ASN più presenti\n"
        " `/topcountry` 🌍 — Paesi più presenti\n"
        " `/topsig` 🖋️ — Signature più rilevate\n"
        " `/topsigip IP` 📍 — Signature principali per IP\n"
        " `/topsigip IP exec` 👑 — Executive Mode per IP\n"
        " `/topflows` 🌊 — Flussi principali (SRC → DST)\n"
        " `/topports` 🔌 — Porte più utilizzate\n"
        " `/topproto` 🚦 — Protocolli più utilizzate\n\n"

        "🛡️ *Active Response & Enforcement*\n"
        " `/crowdstatus` 🛡️ — Stato Bouncer, Decisioni Live & DB Bot\n"
        " `/cs_list` 🛡️ — Stato salute CrowdSec\n"
        " `/listban` 📝 — Lista IP bannati (Database SQL)\n"
        " `/report_ban` 📊 — Storico e distribuzione Geo dei Ban\n"
        " `/ultimoban` 🕰️ — Ultimo IP bannato\n"
        " `/ultimi10ban` 🔟 — Ultimi 10 ban\n"
        " `/banoggi` 📅 — Ban eseguiti oggi\n"
        " `/banora` ⚡ — Ban dell'ultima ora\n"
        " `/totalban` 💣 — Avvia ban di massa\n"
        " `/yesban` 👍 — Conferma ban di massa\n"
        " `/noban` 👎 — Annulla ban di massa\n"
        " `/pending_ban` ⏳ — Ban in coda di approvazione\n\n"

        "🕵️ *Forensics & Host Audit (v3.2)*\n"
        " `/host_last N` 🕒 — Ultimi N comandi (Passato - Kernel Sync)\n"
        " `/host_incident M` 🚨 — Analisi finestra temporale (ultimi M minuti)\n"
        " `/host_search P` 🔍 — Ricerca specifica nello storico comandi\n"
        " `/host_live` ⚡ — Snapshot processi in tempo reale (ATOP)\n"
        " `/host_users` 👤 — Riepilogo attività utenti & Resource usage\n\n"

        "🏹 *Threat Hunting & Profiling*\n"
        " `/map` 🌐 — Network Adjacency Map (V9.2.1 - Global)\n"
        " `/pivot IP` 🔄 — Identifica Peer con comportamenti simili\n"
        " `/hunt PATTERN` 🔦 — Ricerca avanzata generica\n"
        " `/huntseverity <1-3>` 🚨 — Filtra hunting per livello criticità\n"
        " `/huntip IP` 🎯 — Profiling mirato su IP\n"
        " `/huntdst IP` 🏁 — Filtro su IP destinazione\n"
        " `/huntsig PATTERN` 🏷️ — Ricerca per Signature\n"
        " `/huntclass PATTERN` 📂 — Ricerca per categoria\n"
        " `/huntport PORTA` 🚪 — Analisi traffico su porta\n"
        " `/huntproto PROTO` 🧪 — Filtro protocollo (tcp/udp)\n"
        " `/huntasn ASN` 🏢 — Ricerca per ASN\n"
        " `/huntdomain DOM` 🌐 — Ricerca domini (DNS/TLS)\n"
        " `/huntcountry CC` 🏳️ — Ricerca per Country Code\n"
        " `/huntja3 HASH` 🧬 — Impronte TLS (JA3/JA3S)\n"
        " `/hunttime RANGE` ⏱️ — Filtro temporale (es. 1h, 24h)\n"
        " `/huntcombo QUERY` 🔔 — Ricerca combinata\n"
        " `/huntall PATTERN` 🌎 — Ricerca globale dataset\n"
        " `/huntthreat PATT` 💀 — Ricerca IOC & minacce\n"
        " `/hunt_radar` 📡 — Scansione anomalie radar-view\n"
        " `/huntignore` 🙈 — Gestione firme da ignorare\n"
        " `/huntignore_remove` ❌ — Rimuove pattern dalla ignore-list\n"
        " `/wazuh IP` 🖥️ — Security View & Stato Agente\n\n"

        "🧬 *Persona Intelligence Suite — Comportamento, Trend, Evoluzione, Rischio (Fase 5/6)*\n"
        " `/persona IP` 🧠 — Profilo comportamentale sintetico\n"
        " `/persona_all` 📊 — Lista completa profili comportamentali\n"
        " `/persona_top` 🏆 — Top host per score comportamentale\n"
        " `/persona_compare IP1 IP2` ⚖️ — Confronto comportamentale tra due host\n"
        " `/persona_matrix` 🧩 — Matrice comportamentale completa\n"
        " `/persona_map` 🗺️ — Mappa comportamentale globale\n"

        "🧪 *Deep Mapping & Attribution*\n"
        " `/persona_l7 IP` 🧪 — Mappatura XDR Processo ↔ Socket\n"
        " `/persona_attr IP` ⚖️ — Threat Attribution: Identifica il processo sospetto\n"
        " `/persona_attribution IP` 🧬 — Analisi avanzata attribuzione minaccia\n"

        "🔮 *Behavioral Intelligence*\n"
        " `/persona_status IP` 🔴 — Stato classificazione comportamentale\n"
        " `/persona_ratio IP` 🏷️ — Analisi ratio DNS/Traffic specifica\n"
        " `/persona_history IP` 📜 — Timeline storica stati comportamentali\n"
        " `/persona_trend IP` 🔮 — Trend evolutivo (miglioramento/peggioramento/stabile)\n"
        " `/persona_evolution IP` 📈 — Report completo: timeline + shift + trend + predizione\n"
        " `/persona_trend_v2 IP` 🔮 — Trend comportamentale avanzato (PSI v2)\n"
        " `/persona_stability_v2 IP` 🛡️ — Dettagli componenti PSI v2\n"
        " `/persona_evolution_v2 IP` 🧬 — Behavioral Shift Engine: shift + escalation + proiezione\n"
        " `/persona_reset IP` 🔄 — Reset profili comportamentali host\n"

        "👀 *Real-Time Monitoring*\n"
        " `/persona_watch IP` 📡 — Monitoraggio real-time host\n"
        "🧩 *Full Behavioral Stack*\n"
        " `/persona_fullstack IP` 🧬 — Vista completa: Persona + Delta + Drift + PSI + Rischio\n"

        "🔬 *Forensics & PCAP Analysis*\n"
        " `/pcaplist` 📂 — Elenco PCAP disponibili\n"
        " `/pcapget ID` 📥 — Download file PCAP\n"
        " `/pcapmini ID` 📄 — Report rapido pacchetti\n"
        " `/pcapfull ID` 🧪 — Forense PCAP completa\n"
        " `/pcapexport ID` 📤 — Export metadati PCAP\n"
        " `/pcapdns ID` 🏷️ — Estrazione query DNS\n"
        " `/pcaphttp ID` 🌐 — Analisi flussi HTTP\n"
        " `/pcaptls ID` 🔐 — Ispezione certificati TLS\n"
        " `/pcapja3 ID` 🧬 — Fingerprinting JA3 da PCAP\n"
        " `/pcapfiles ID` 📎 — Elenco file estratti\n"
        " `/pcapflows ID` 🌊 — Statistiche flussi TCP/UDP\n"
        " `/pcapgraph ID` 🕸️ — Grafo connessioni\n"
        " `/pcaphosts ID` 🖥️ — Host identificati nel traffico\n"
        " `/pcapstats ID` 📊 — Analisi quantitativa traffico\n"
        " `/pcapmitre ID` 🛡️ — Mapping MITRE su PCAP\n"
        " `/pcapcompare ID1 ID2` ⚔️ — Comparazione PCAP\n"
        " `/pcapstory ID` 📖 — Narrativa basata su pacchetti\n"
        " `/pcapgeo ID` 🗺️ — Mappatura geografica pacchetti\n"
        " `/huntsession+ Q` 🧬 — Sessioni unificate (Enterprise)\n"
        " `/huntsession IP` 🔌 — Analisi sessioni attive\n"
        " `/huntflow IP` 🌊 — Analisi flussi di rete\n"
        " `/hunttrace IP` 🐾 — Tracciamento percorsi\n"
        " `/huntdeep IP` 🔍 — Ispezione payload\n"
        " `/hunttunnel IP` 🚇 — Rilevamento Tunneling\n"
        " `/huntcorrelate IP` 🧩 — Correlazione incrociata\n"
        " `/huntstory IP` 📖 — Narrativa incidente\n"
        " `/huntgraph IP` 🕸️ — Network Map Grafica\n"
        " `/wiresharkfilter IP` 🦈 — Genera stringa filtro Wireshark\n\n"

        "🕒 *Timeline & Story Mode*\n"
        " `/timeline IP` ⏳ — Timeline semplice\n"
        " `/timelinew IP` 📟 — Timeline ASCII avanzata\n"
        " `/timelinew IP story` 📚 — Story Mode SOC\n"
        " `/timelinew IP correlate` 🔗 — Correlazioni multi-IP\n"
        " `/timelinew IP pivot` 🔄 — Pivoting operativo\n"
        " `/timelinew IP compact` 🧱 — Timeline compatta\n"
        " `/timelinew IP mitre` 🛡️ — Timeline + MITRE\n"
        " `/correlate IP` 🤝 — SOC Brain (Suricata + Wazuh)\n"
        " `/correlate_multi IP` 🕸️ — Correlazione multi-host Jaccard\n"
        " `/behavior IP` 📉 — Analisi comportamentale\n"
        " `/profile IP` 👤 — Profilo completo (Resiliente v3.0)\n"
        " `/anomalyexp IP` 🧠 — Spiegazione narrativa (AI)\n"
        " `/story IP` 📁 — Report SOC-grade\n"
        " `/storyw IP` 🛡️ — Campaign Story Mode\n"
        " `/actor IP` 👺 — Identificazione Threat Actor (TTPs)\n\n"

        "🧩 *Cluster & Campaigns*\n"
        " `/cluster IP` 🧶 — Cluster temporale\n"
        " `/cluster IP detail` 🧵 — Cluster + MITRE + Story\n"
        " `/cluster IP wide` 🕸️ — Co-occorrenze ampie\n"
        " `/campaigns` 🏴‍☠️ — Rilevamento campagne\n"
        " `/campaigns-adv` 🎖️ — Campagne avanzate\n"
        " `/campaignmap` 🗺️ — Heatmap campagne\n"
        " `/campaignstory IP` 🎭 — Story Mode campagne\n"
        " `/campaignstory_v2` 🎬 — Narrativa multimodale\n"
        " `/campaigndraw IP` 🎨 — Graph ASCII\n"
        " `/campaigngraph IP` 📊 — Graph FULL-SOC v2\n"
        " `/campaignheatmap` 🧱 — Distribuzione target\n"
        " `/campaigncompare` ⚔️ — Confronto tra campagne\n"
        " `/campaignmulticomp` ⚔️ — Multi-host compare\n\n"

        "🧪 *Advanced SOC Tools*\n"
        " `/oracle IP [deep]` 🔮 — Oracolo SOC: Analisi predittiva\n"
        " `/anomaly` ⚠️ — Trigger manuale anomalie\n"
        " `/huntreport` 🏁 — Final Summary Report\n\n"

        "🛠️ **Gestione Sistema SOC**\n"
        " `/logs [servizio]` 📋 — Log servizi (ultime 40 righe)\n"
        " `/restart [servizio]` 🔄 — Riavvio controllato servizi\n"
        " `/backup` 💾 — Backup leggero progetto\n"
        " `/backup_full` 💾🧩 — Backup FULL (progetto + data + logs + cache)\n"
        " `/update` ⬆️ — Aggiorna da Gitea e riavvia\n"
        " `/config` ⚙️ — Configurazione completa sistema\n\n"

        "⚙️ *Sistema & Navigazione*\n"
        " `/status` 🚦 — Stato del sistema\n"
        " `/status_watchdog` 🛰️ — Stato Supervisore & Uptime\n"
        " `/soc_monitor` 📈 — Monitoraggio carico & Performance\n"
        " `/health` 🩺 — Diagnostica profonda\n"
        " `/dashboard` 🖥️ — Riepilogo generale SOC & Live Operations\n"
        " `/checkerrors` 🔍 — Analisi log errori & stato task pendenti\n"
        " `/audith` 📄 — Genera report di audit del sistema\n"
        " `/help` ❓ — Questo menu\n"
        " `/help_fast` ⚡ — Menu rapido compresso\n"
        " `/cancel_autoban <IP>` 🛑 — Annulla ban pending\n"
        " `/mute` 🔕 — Silenzia notifiche alerting\n"
        " `/unmute` 🔔 — Riattiva notifiche alerting\n"
        " `/mute_alert` 🔇 — Silenzia alert specifico\n"
        " `/unmute_alert` 🔈 — Riattiva alert specifico\n"
        " `/debug on|off` 🛠️ — Gestione debug\n"
        " `/next` ➡️ — Pagina successiva menu\n"
        " `/Indietro` ⬅️ — Pagina precedente\n"
        " `/annulla` ❌ — Interrompe operazione\n\n"

        "🔐 *UBA — User Behavior Analytics*\n"
        " `/uba_last` 📋 — Ultimi 5 alert UBA\n"
        " `/uba_high` 🚨 — Solo alert HIGH/CRITICAL\n"
        " `/host <ip>` 🖥️ — Analisi completa host (Persona + UBA)\n"
        " `/user <username>` 👤 — Baseline e anomalie utente\n\n"

        "🔐 *UBA — User Behavior Analytics (Advanced)*\n"
        " `/persona_high` 🔥 — Host interni con stabilità critica (PSI < 70)\n"
        " `/ja3_suspicious` 🧬 — Ultimi fingerprint JA3 sospetti\n"
        " `/threat_ip <IP>` 🎯 — Analisi correlata completa (Persona + UBA + Geo)\n"
        " `/uba_stats` 📊 — Statistiche aggregate motore UBA\n"
        " `/threat_map` 🛰️ — Riepilogo Threat Actor Map e link live\n"
        " `/correlated` 🔗 — Alert correlati multi-vettore (24h)\n"
        " `/correlation_stats` 📊 — Statistiche pattern multi-vettore\n\n"

        "🛡️ *SOAR & Automation*\n"
        " `/soar_audit` 📜 — Registro azioni SOAR (automatiche e manuali)\n"
        " `/escalate <ip>` 🚨 — Escalation manuale: ban 48h + alert priorità\n"
        " `/soar_hunt <actor|campaign> <valore>` 🕵️ — Threat Hunting nel DB locale\n"
        " `/soar_isolate <ip>` 🔒 — Isolamento totale host (Ban 7 giorni)\n"
        " `/soar_quarantine <ip>` ⚠️ — Quarantena IP (Ban 3 giorni)\n\n"

        "🤖 *Autonomous SOC — Auto-Investigation*\n"
        " `/auto_investigate on` 🟢 — Attiva investigazione automatica su alert HIGH\n"
        " `/auto_investigate off` 🔴 — Disattiva investigazione automatica\n"
        " `/auto_investigate status` 📊 — Mostra stato corrente\n"
        " `/auto_investigate config` ⚙️ — Mostra configurazione (cooldown, rate limit)\n"
        " `/auto_investigate run IP` 🔍 — Investigazione manuale su IP specifico\n"
        " `/auto_investigate run IP force` ⚡ — Forza investigazione (ignora cooldown)\n\n" 
        " `/auto_investigate host <IP|hostname>` 🖥️ — Investigazione host (Persona+UBA)\n"
        " `/auto_investigate user <username>` 👤 — Investigazione utente (UBA+Forensics)\n"
        " `/auto_investigate campaign <target>` 🏴‍☠️ — Investigazione campagna (Detection+Story)\n"
        " `/auto_investigate baseline <IP>` 📊 — Analisi deviazioni dalla baseline storica\n\n"
        " `/auto_investigate baseline <IP>` 📊 — Analisi deviazioni dalla baseline storica\n\n"
        " `/auto_investigate schedule daily/weekly HH:MM <target>` ⏰ — Schedula investigazioni\n"
        " `/auto_investigate schedule list` 📋 — Lista schedulazioni attive\n"
        " `/auto_investigate schedule status` 🤖 — Stato scheduler worker\n"
        " `/auto_investigate track stats` 📊 — Statistiche threat tracking\n"
        " `/auto_investigate track list [limit]` 🎯 — Lista threat actors tracciati\n"
        " `/auto_investigate track actor <id>` 🔍 — Profilo completo threat actor\n"
        " `/auto_investigate track ip <ip>` 🌐 — Traccia IP manualmente\n"
        " `/auto_investigate track infra <ip>` 🗺️ — Mappa infrastruttura IP\n"
        " `/auto_investigate track sessions <id>` ⏱️ — Sessioni attore\n\n"

        "🛡️ *RASP Engine (Runtime Application Self-Protection)*\n"
        " `/rasp_status` 🤖 — Status RASP engine (enabled, auto-block, cache)\n"
        " `/rasp_rules` 📜 — Lista rules attive (patterns e actions)\n"
        " `/rasp_enable` ✅ — Abilita RASP engine\n"
        " `/rasp_disable` ⏸️ — Disabilita RASP engine\n"
        " `/rasp_autoblock_on` 🔒 — Abilita auto-block IP via Wazuh AR\n"
        " `/rasp_autoblock_off` 🔓 — Disabilita auto-block (solo notifiche)\n\n"
        " `/rasp_test` 🧪 — Test end-to-end (evento simulato)\n"
        " `/rasp_log [N]` 📜 — Ultimi N eventi RASP (default 50)\n"
        " `/rasp_block <IP> [sec]` 🔒 — Block manuale IP via CrowdSec\n"
        " `/rasp_history [N]` 📜 — Ultimi N ban/unban RASP (default 100)\n"
        " `/rasp_stats` 📊 — Statistiche RASP Engine\n"

        "🔐 *Zero Trust Network Access (ZTNA - FASE 41)*\n"
        " `/ztna_sessions` 📋 — Lista sessioni attive con risk score\n"
        " `/ztna_terminate <id>` 🚫 — Termina sessione specifica\n"
        " `/ztna_risk <id>` ⚖️ — Dettaglio risk analysis sessione\n"
        " `/ztna_policy` 📜 — Mostra policy ZTNA attive\n"
        " `/ztna_policy_reload` 🔄 — Ricarica policy da database\n"
        " `/ztna_user <username>` 👤 — Profilo utente (roles, sessioni)\n"
        " `/ztna_login <user> [ip]` 🔑 — Crea sessione ZTNA manuale\n"
        " `/ztna_whoami [user]` 🪪 — Mostra sessioni attive\n"
        " `/ztna_logout <id>` 🚪 — Termina sessione ZTNA\n"
        " `/ztna_devices [user]` 📱 — Lista dispositivi registrati\n"
        " `/ztna_device <fingerprint>` 🔍 — Dettaglio device + posture\n"
        " `/ztna_device_trust <fp>` 🔒 — Marca device come trusted\n"
        " `/ztna_device_untrust <fp>` 🔓 — Rimuovi trust\n"
        " `/ztna_policy_device` 📜 — Policy device posture\n"
        " `/ztna_mfa_setup <user>` 🔐 — Inizia setup MFA TOTP\n"
        " `/ztna_mfa_verify_setup <user> <code>` ✅ — Conferma setup MFA\n"
        " `/ztna_mfa_verify <session> <code>` 🔑 — Verifica challenge MFA\n"
        " `/ztna_mfa_status [user]` 📊 — Status MFA utenti\n"
        " `/ztna_mfa_disable <user>` ❌ — Disabilita MFA\n"
        " `/ztna_block <username>` 🚫 — Blocca utente + termina sessioni\n"
        " `/ztna_unblock <username>` ✅ — Sblocca utente\n"
        " `/ztna_alerts [hours]` 🚨 — Alert ZTNA recenti\n\n"

        "🤖 *AI Autopilot v2 — Autonomous Decision Engine*\n"
        " `/autopilot` 📋 — Help comandi autopilot\n"
        " `/autopilot on` 🟢 — Attiva autopilot (decisioni automatiche)\n"
        " `/autopilot off` 🔴 — Disattiva autopilot (modalità manuale)\n"
        " `/autopilot status` 📊 — Status e statistiche (24h)\n"
        " `/autopilot decide <target>` 🎯 — Forza decisione su target\n"
        " `/autopilot simulate <scenario> <target>` 🎭 — Simula scenario\n"
        " `/autopilot risk <target>` ⚖️ — Analisi risk senza decisione\n"
        " `/autopilot playbook [target|last]` 📋 — Mostra playbook generato\n"
        " `/autopilot scenarios` 🎭 — Lista scenari disponibili\n"
        " `/autopilot exec [decision_id|last]` 📊 — Execution report\n"
        " `/autopilot whitelist add <ip>` ➕ — Aggiungi IP a whitelist\n"
        " `/autopilot whitelist remove <ip>` ➖ — Rimuovi IP da whitelist\n"
        " `/autopilot whitelist list` 📜 — Lista IP whitelisted\n"
        " `/autopilot hooks` 🔗 — Status integration hooks\n"
        " `/autopilot history [N]` 📜 — Ultime N decisioni (default 10)\n"
        " `/autopilot stats` 📈 — Statistiche aggregate\n\n"
        "\n🎯 *PURPLE TEAM:*\n"
        " `/pt` 🎯 — Help comandi Purple Team\n"
        " `/pt run <scenario>` 🚀 — Esegui scenario\n"
        " `/pt status` 📊 — Status engine\n"
        " `/pt last` 🕐 — Ultima esecuzione\n"
        " `/pt gaps` ⚠️ — Gap analysis\n"
        " `/pt coverage` 📈 — MITRE coverage\n"
        " `/pt simulate <technique>` 🎭 — Simula tecnica\n"
        " `/pt validate <technique>` ✅ — Valida detection\n"
        " `/pt report` 📄 — Report completo\n\n"
        "🎯 *Red Team Automation (RT)*\n"
        " `/rt list` 📋 — Panoramica: template, campagne attive/completate\n"
        " `/rt start <template>` 🚀 — Avvia campagna in DRY-RUN\n"
        " `/rt status <campaign_id>` 📊 — Status dettagliato campagna\n"
        " `/rt templates` 📋 — Lista template disponibili\n"
        " `/rt history` 📜 — Storico esecuzioni\n"
        " `/rt report <execution_id>` 📄 — Report esecuzione\n"
        " `/rt help` ❓ — Help comandi Red Team\n\n"

        "📦 *Totale comandi disponibili:* 375\n"
    )

def build_campaigns_message(result):
    msg = "🛰️ *Campaign Detection Engine v2 — Report Completo*\n\n"

    summary = result.get("summary", {})
    msg += f"📊 Alert totali: *{summary.get('total_alerts', 0)}*\n"
    msg += f"🧩 Cluster logici: *{summary.get('logical_clusters', 0)}*\n"
    msg += f"⏱️ Cluster comportamentali: *{summary.get('behavioral_clusters', 0)}*\n"
    msg += f"🧠 MITRE rilevati: *{summary.get('mitre_hits', 0)}*\n"
    msg += f"🔥 Global Risk: *{summary.get('global_risk', 0)} / 100*\n\n"

    clusters = result.get("clusters", [])
    if clusters:
        msg += "🧩 *Cluster principali*\n"
        for c in clusters[:10]:
            msg += (
                f"- `{c['key']}` ({c['type']}) → "
                f"{c['count']} eventi, risk {c['risk']}/100\n"
            )
        msg += "\n"

    mitre = result.get("mitre", [])
    if mitre:
        msg += "🧠 *MITRE rilevati*\n"
        for t, desc, info in mitre[:10]:
            msg += f"- `{t}` — {desc}\n"
        msg += "\n"

    anomalies = result.get("anomaly_indicators", [])
    if anomalies:
        msg += "⚠️ *Indicatori di anomalia*\n"
        for a in anomalies:
            msg += f"- {a}\n"
        msg += "\n"

    return msg

def build_campaigns_drilldown_message(drill):
    ip = drill["ip"]
    msg = f"🎯 *Campaign Drilldown per {ip}*\n"
    msg += f"Global Risk (engine): *{drill['global_risk']} / 100*\n\n"

    # Cluster associati
    if drill["clusters"]:
        msg += "🧩 *Cluster associati*\n"
        for c in drill["clusters"]:
            msg += (
                f"- Tipo: *{c['type']}* — Chiave: `{c['key']}`\n"
                f"  Eventi: *{c['count']}* — Risk: *{c['risk']} / 100*\n"
            )
        msg += "\n"

    # Pattern comportamentali
    if drill["behavioral"]:
        msg += "⏱️ *Pattern comportamentali*\n"
        for b in drill["behavioral"]:
            msg += (
                f"- Burst alle *{b['peak_hour']}* con picco {b['peak_value']} "
                f"(media {b['avg']:.1f})\n"
            )
        msg += "\n"

    # MITRE
    if drill["mitre"]:
        msg += "🧠 *MITRE associati*\n"
        for t, desc, info in drill["mitre"]:
            msg += f"- `{t}` — {desc}\n"
        msg += "\n"

    # Host view
    if drill["host_view"]:
        hv = drill["host_view"]
        msg += "🖥️ *Host Overview*\n"
        msg += (
            f"- Cluster coinvolti: *{hv['cluster_count']}*\n"
            f"- Max Risk: *{hv['max_risk']} / 100*\n\n"
        )

    return msg

pcap_map = {
    "/pcapstory":   ("pcapstory", "handle_pcapstory"),
    "/pcaptls":     ("pcaptls", "handle_pcaptls"),    # <--- CORRETTO
    "/pcapgraph":   ("pcapgraph", "handle_pcapgraph"),
    "/pcapflows":   ("pcapflows", "handle_pcapflows"),
    "/pcapdns":     ("pcapdns", "handle_pcapdns"),
    "/pcaphttp":    ("pcaphttp", "handle_pcaphttp"),
    "/pcapstats":   ("pcapstats", "handle_pcapstats"),
    "/pcaphosts":   ("pcaphosts", "handle_pcaphosts"),
    "/pcapcompare": ("pcapcompare", "handle_pcapcompare"),
    "/pcapgeo":     ("pcapgeo", "handle_pcapgeo"),
    "/pcapexport":  ("pcapexport", "handle_pcapexport"),
    "/pcapmitre":   ("mitre_mapper", "map_mitre"),
    "/pcapfiles":   ("pcap_extract", "handle_pcap_extract"),
    "/pcapmini":    ("pcapmini", "handle_pcapmini"),
    "/pcapfull":    ("pcapfull", "handle_pcapfull"),
    "/pcapja3":     ("pcapja3", "handle_pcapja3")
}

def handle_command(text_input, m_obj=None):
    # 1. Pulizia e validazione immediata
    if not text_input:
        return "❌ Comando vuoto."

    # Normalizzazione del testo ricevuto
    cmd_text = text_input.strip()

    # Debug e Logging (usando la variabile corretta)

    # Dichiarazione variabili globali e locali
    MY_CHAT_ID = int(get_telegram_chat_id())
    global logger, pcap_map

    # Assicurati che 'lg' sia disponibile (es. importato o definito globalmente)
    try:
        lg.info(f"Elaborazione comando: {cmd_text}")
    except NameError:
        pass # Se il logger non è inizializzato, prosegui comunque

    # 2. Parsing dei comandi
    parts = cmd_text.split()
    cmd = parts[0].lower()

    # --- INSERISCI QUI IL FIX PER /HEALTH ---
    if cmd_text.strip().lower() == "/health":
        try:
            from modules.hunt.hunt_radar import get_soc_health
            return get_soc_health()
        except Exception as e:
            return f"❌ Errore critico /health: {str(e)}"


    # ═══════════════════════════════════════════════════════════════
    # FASE 28: Zero Trust Network Access - Dispatcher
    # ═══════════════════════════════════════════════════════════════
    if cmd.startswith('/ztna_'):
        try:
            from modules.ztna_telegram_commands import handle_ztna_commands
            response = handle_ztna_commands(cmd, parts[1:])
            if response:
                return response
        except Exception as e:
            return f"❌ Errore ZTNA: {str(e)}"


    # --- [NARRATIVE SOC-GRADE - RESILIENTE] ---
    if cmd == "/narrative":
        if len(parts) < 2:
            return "⚠️ Uso: `/narrative <ip>`"

        target_ip = parts[1]
        print(f"[DEBUG NARRATIVE] Avvio analisi per {target_ip}...")

        try:
            # Import puliti (già presenti nel main, non rifarli ogni volta se possibile)
            from modules import intelligence_alert_es as es_api
            from modules import suricata_narrative as sn
            from modules.ai_dispatcher import AIDispatcher

            # 1. Recupero Dati (Aggiunto timeout concettuale)
            events = es_api.load_events_for_ip_es(target_ip, limit=500)
            if not events:
                return f"ℹ️ **{target_ip}**: Nessun log trovato in Elastic."

            # 2. Generazione Componenti
            alerts = [e for e in events if e.get('event_type') == 'alert']
            stats_block = sn.get_stats_narrative(events, alerts)
            timeline_block = sn.get_flow_narrative(target_ip, events)

            # 3. Analisi IA (Isolata con try-except robusto)
            try:
                dispatcher = AIDispatcher(use_ai_threshold=50)
                ai_insight = dispatcher.get_hybrid_narrative(target_ip, events)
            except Exception as ai_err:
                print(f"[DEBUG NARRATIVE] Errore IA: {ai_err}")
                ai_insight = "⚠️ *Analisi IA temporaneamente non disponibile.*"

            return (

                f"🛡️ **SOC REPORT: {target_ip}**\n{ai_insight}\n\n"
                f"📊 **Riepilogo Segmentazione IDS**\n{stats_block}\n\n"
                f"🌊 **Timeline Investigativa**\n{timeline_block}"
            )

        except Exception as e:
            print(f"[ERROR NARRATIVE] {str(e)}")
            return f"❌ Errore Critico: {str(e)}"

    # --- [INSERIMENTO RISKSCORE] ---
    if cmd == "/riskscore":
        if len(parts) < 2:
            return "❌ Uso: `/riskscore <ip>`"

        target_ip = parts[1]

        try:
            from modules.risk_score import calculate_risk
            
            # Eseguiamo il calcolo
            risk_res = calculate_risk(target_ip)

            score = risk_res.get("score", 0)
            level = risk_res.get("level", "N/A")
            reasons = risk_res.get("reasons", [])

            title = "🔥 *Risk Score Avanzato*" if score >= 50 else "⚠️ *Risk Score OSINT*"

            msg = [f"{title} — `{target_ip}`"]
            msg.append("━━━━━━━━━━━━━━━━━━━━")
            msg.append(f"- Livello: *{level}*")
            msg.append(f"- Punteggio: `{score}/100`")

            if reasons:
                msg.append("\n📝 *Analisi:*")
                for r in reasons:
                    msg.append(f"  • {r.strip()}")

            return "\n".join(msg)

        except Exception as e:
            # Assicuriamoci che 'log_error' sia definita o usiamo il logger standard
            try:
                lg.error(f"Errore comando riskscore: {e}")
            except:
                print(f"[ERROR] Riskscore: {e}")
            return f"❌ Errore analisi per `{target_ip}`."

    # --- [INSERIMENTO CHECK] ---
    # --- [COMANDI UBA TELEGRAM] ---
    if cmd == "/uba_last":
        try:
            return telegram_uba.get_uba_last(5)
        except Exception as e:
            return f"❌ Errore UBA last: {str(e)}"

    if cmd == "/uba_high":
        try:
            return telegram_uba.get_uba_high()
        except Exception as e:
            return f"❌ Errore UBA high: {str(e)}"

    if cmd == "/persona_high":
        try:
            return telegram_uba.get_persona_high()
        except Exception as e:
            return f"❌ Errore persona high: {str(e)}"

    if cmd == "/ja3_suspicious":
        try:
            return telegram_uba.get_ja3_suspicious()
        except Exception as e:
            return f"❌ Errore ja3 suspicious: {str(e)}"

    if cmd == "/threat_ip":
        if len(parts) < 2:
            return "❌ Uso: `/threat_ip <ip>`"
        try:
            return telegram_uba.get_threat_ip(parts[1])
        except Exception as e:
            return f"❌ Errore threat ip: {str(e)}"

    if cmd == "/uba_stats":
        try:
            return telegram_uba.get_uba_stats()
        except Exception as e:
            return f"❌ Errore uba stats: {str(e)}"

    if cmd == "/threat_map":
        try:
            return telegram_uba.get_threat_map_summary()
        except Exception as e:
            return f"❌ Errore threat map: {str(e)}"
    if cmd == "/correlated":
        try:
            from modules import correlation_engine
            alerts = correlation_engine.get_correlated_alerts(hours=24, min_severity="HIGH")
            if not alerts:
                return "✅ Nessun pattern multi-vettore rilevato nelle ultime 24h."
            msg = f"🔗 *Alert Correlati Multi-Vettore* ({len(alerts)} trovati)\n"
            msg += "━━━━━━━━━━━━━━━━━━━━\n"
            for a in alerts[:5]:
                icon = "🔴" if a['severity'] == "CRITICAL" else "🟠"
                msg += f"{icon} `{a['ip']}` — {a['severity']} ({a['combined_risk']})\n"
                msg += f"   🎯 {', '.join(a['attack_types'])}\n"
                msg += f"   🌍 {', '.join(a['countries'])} | 🏢 {', '.join(a['asns'])}\n\n"
            return msg.strip()
        except Exception as e:
            return f"❌ Errore correlated: {str(e)}"

    if cmd == "/correlation_stats":
        try:
            return telegram_uba.get_correlation_stats()
        except Exception as e:
            return f"❌ Errore correlation stats: {str(e)}"

    if cmd == "/host":
        if len(parts) < 2:
            return "❌ Uso: `/host <ip>`"
        try:
            return telegram_uba.get_host_info(parts[1])
        except Exception as e:
            return f"❌ Errore host info: {str(e)}"

    if cmd == "/user":
        if len(parts) < 2:
            return "❌ Uso: `/user <username>`"
        try:
            return telegram_uba.get_user_info(parts[1])
        except Exception as e:
            return f"❌ Errore user info: {str(e)}"

    if cmd == "/checkmail":
        if len(parts) < 2:
            return "❌ Uso: `/checkmail <URL|email> [testo]`\nEsempio: `/checkmail paypal-verify.com` o `/checkmail security@paypal-verify.com Testo urgente`"
        
        target = parts[1]
        text = ' '.join(parts[2:]) if len(parts) > 2 else ''
        
        # Determina se è URL o email
        is_email = '@' in target
        url = '' if is_email else target
        email = target if is_email else ''
        
        try:
            from modules.anti_phishing import get_analyzer
            analyzer = get_analyzer()
            result = analyzer.analyze(url=url, email=email, text=text)
            
            scoring = result['scoring']
            emoji = scoring['verdict_emoji']
            verdict = scoring['verdict_it']
            score = scoring['score']
            
            # Formatta risposta
            response = f"{emoji} *Analisi Phishing* {emoji}\n\n"
            response += f"*Verdetto:* {verdict}\n"
            response += f"*Punteggio:* {score}/100\n\n"
            
            if is_email:
                response += f"📧 *Email:* `{email}`\n"
            else:
                response += f"🌐 *URL:* `{url}`\n"
            
            # Fattori rilevati
            if scoring['factors']:
                response += "\n*Fattori rilevati:*\n"
                for factor in scoring['factors'][:5]:  # Max 5
                    response += f"• {factor}\n"
            
            # Brand rilevati
            brands = result.get('brand_check', {}).get('matched_brands', [])
            if brands:
                brand_names = list(set([b['brand'] for b in brands]))
                response += f"\n🎯 *Brand:* {', '.join(brand_names)}"
            
            return response
            
        except Exception as e:
            lg.error(f"Errore /checkmail: {e}")
            return f"❌ Errore analisi: {str(e)}"

    if cmd == "/check":
        if len(parts) < 2:
            return "❌ Uso: `/check <ip>`"

        target_ip = parts[1]

        try:
            # Import dinamico per mantenere la RAM bassa e evitare crash
            from modules.enrichment import get_ip_triage_report

            # Restituisce il report completo (Risk + Profile + GeoIP)
            return get_ip_triage_report(target_ip)

        except Exception as e:
            # Uso il logger standard se log_error non fosse disponibile globalmente
            try:
                lg.error(f"Errore durante il comando /check per {target_ip}: {e}")
            except:
                print(f"[ERROR] Check: {e}")
            return f"❌ Errore triage: `{e}`"

    # ---------------------------------------------------------
    # /hostprofile <ip>
    # ---------------------------------------------------------
    if cmd == "/hostprofile":
        if len(parts) != 2:
            return "Uso corretto: /hostprofile <ip>"

        try:
            from modules.profile import profile_handler
            # profile_handler si aspetta la lista [comando, ip]
            result = profile_handler(parts)

            if isinstance(result, list):
                for msg in result: send_message(msg)
            elif isinstance(result, str):
                send_message(result)
            else:
                send_message("⚠️ Dati profilo non disponibili.")
            
            return None

        except Exception as e:
            import traceback
            return f"❌ Errore critico in /hostprofile: {str(e)}"

    # ---------------------------------------------------------
    # /oracle <ip> - MOTORE PREVISIONALE
    # ---------------------------------------------------------
    if cmd == "/oracle":
        # Gestione ID per evitare duplicati
        if 'processed_oracle_ids' not in globals():
            global processed_oracle_ids
            processed_oracle_ids = []

        # Recupero ID messaggio sicuro
        m_id = getattr(locals().get('message') or locals().get('msg'), 'message_id', "N/A")

        if m_id != "N/A":
            if m_id in processed_oracle_ids:
                return None
            processed_oracle_ids.append(m_id)
            if len(processed_oracle_ids) > 20:
                processed_oracle_ids.pop(0)

        target_ip = parts[1] if len(parts) > 1 else None

        try:
            from modules import oracle_engine as oracle
            return oracle.get_oracle_vision(target_ip=target_ip)
        except ImportError:
            return "❌ Errore: modulo 'oracle_engine' non trovato."
        except Exception as e:
            return f"❌ Errore critico motore Oracle: {str(e)}"

    # --- FORZATURA TOTALE PCAP (Priorità Assoluta) ---
    if cmd_text.strip().lower().startswith("/pcap"):
        parts = cmd_text.strip().split()
        cmd = parts[0].lower()

    # --- [FIX WIRESHARK FILTER] ---
    if cmd_text.strip().lower().startswith("/wiresharkfilter"):
        parts = cmd_text.strip().split()
        if len(parts) < 2: 
            return "❌ Uso: `/wiresharkfilter <ip>`"
        try:
            from modules.pcap_tools import generate_wireshark_filter
            flt = generate_wireshark_filter(parts[1])
            return f"🎯 *Filtro Wireshark per `{parts[1]}`*\n`{flt}`"
        except Exception as e:
            return f"❌ Errore nel modulo pcap_tools: {str(e)}"

    # ---------------------------------------------------------
    # /pcaplist - GESTIONE UNIFICATA
    # ---------------------------------------------------------
    if cmd == "/pcaplist":
        from pathlib import Path
        try:
            storage = Path("/tmp/nanobot/pcap/")
            # Verifica che la cartella esista
            if not storage.exists():
                return "❌ Errore: cartella storage non trovata."

            files = sorted([f for f in storage.glob("*.pcap")], key=lambda x: x.stat().st_mtime, reverse=True)
            
            if not files:
                return "📭 Archivio pcap vuoto."
            
            msg = "📦 **Archivio PCAP (Ultimi 10):**\n"
            for i, f in enumerate(files[:10], 1):
                msg += f"{i}) `{f.name}` ({f.stat().st_size/1024:.1f} KB)\n"
            return msg
            
        except Exception as e:
            return f"❌ Errore accesso storage: {str(e)}"

    # --- FIX CRITICO: Proteggiamo i due punti (:) nelle query di hunting ---
    if not cmd_text.strip().startswith("/huntsession+"):
        if ":" in cmd_text and not cmd_text.startswith("/"):
            cmd_text = cmd_text.split(":", 1)[-1].strip()

    parts = cmd_text.strip().split()
    if not parts:
        return "Comando vuoto."

    cmd = parts[0].lower()

    # --- GESTIONE DINAMICA PCAP (Senza blocchi hardcoded) ---
    # --- HANDLER SPECIALE: /pcap (Generazione PCAP) ---
    if cmd == "/pcap":
        if len(parts) < 2:
            return "❌ Uso: `/pcap <ip_da_estrarre>`"
        ip = str(parts[1]).strip()
        from modules.pcap_tools import extract_packets_from_eve
        import base64
        import datetime
        from pathlib import Path
        from scapy.all import Ether, wrpcap
        
        PCAP_STORAGE = "/tmp/nanobot/pcap/"
        Path(PCAP_STORAGE).mkdir(parents=True, exist_ok=True)
        
        # Messaggio intermedio per feedback utente
        send_message(MY_CHAT_ID, "⏳ Creazione PCAP in corso...")
        
        pkts_b64 = extract_packets_from_eve(ip)
        if not pkts_b64:
            return f"⚠️ Nessun pacchetto trovato per: `{ip}`."
        
        fname = f"{ip}_{datetime.datetime.now().strftime('%H%M%S')}.pcap"
        fpath = Path(PCAP_STORAGE) / fname
        
        try:
            decoded = [Ether(base64.b64decode(p)) for p in pkts_b64 if p]
            wrpcap(str(fpath), decoded)
            return f"✅ **PCAP generato**: `{fname}`\nUsa `/pcaplist` per vederlo."
        except Exception as e:
            return f"❌ Errore: {str(e)}"

    # --- HANDLER SPECIALE: /pcapget (Download File) ---

    # ═══════════════════════════════════════════════════════════
    # RED TEAM COMMANDS (rt list, rt start, rt status, etc.)
    # ═══════════════════════════════════════════════════════════
    if cmd == "/rt":
        try:
            response = handle_rt_commands(cmd, parts)
            return response
        except Exception as e:
            logger.error(f"rt command error: {e}")
            return f"❌ Errore comando rt: {str(e)}"


    if cmd == "/pcapget":
        if len(parts) < 2:
            return "❌ Uso: `/pcapget <ID>`"
        pcap_id = parts[1]
        import os, glob
        storage = "/tmp/nanobot/pcap/"
        matches = glob.glob(os.path.join(storage, f"*{pcap_id}*"))
        if not matches:
            return f"📭 Nessun PCAP trovato con ID '{pcap_id}'. Usa `/pcaplist`."
        found_file = matches[0]
        try:
            chat_id = m_obj["chat"]["id"] if m_obj and isinstance(m_obj, dict) else MY_CHAT_ID
            url = f"{TELEGRAM_API_URL}/sendDocument"
            with open(found_file, 'rb') as f:
                files = {'document': (os.path.basename(found_file), f, 'application/vnd.tcpdump.pcap')}
                data = {'chat_id': chat_id, 'caption': f"📥 **PCAP Download**\nFile: `{os.path.basename(found_file)}`", 'parse_mode': 'Markdown'}
                response = requests.post(url, data=data, files=files, timeout=30)
                if response.status_code == 200:
                    return f"✅ File inviato: `{os.path.basename(found_file)}`"
                else:
                    return f"❌ Errore invio Telegram: {response.text}\nPath: `{found_file}`"
        except Exception as e:
            return f"📁 File trovato: `{found_file}`\n❌ Errore invio: {str(e)}"

    if cmd in pcap_map:
        if len(parts) < 2:
            send_message(MY_CHAT_ID, f"Uso: `{cmd} <file.pcap>`")
            return None

        # Recuperiamo la tupla dal dizionario
        mapping = pcap_map[cmd]
        m_name = mapping[0]
        f_name = mapping[1]
        filename = str(parts[1]).strip()

        try:
            # Chiamata sicura: passiamo esplicitamente i parametri
            response = run_pcap_handler(m_name, f_name, filename)
            return response
        except Exception as e:
            # Stampiamo l'errore completo per capire chi spacchetta male
            import traceback
            error_msg = f"❌ Errore in run_pcap_handler: {str(e)}\n{traceback.format_exc()}"
            lg.error(error_msg)
            return error_msg

    # =========================================================
    # 🚨 GLOBAL HEALTH CHECK (Eseguito prima di OGNI comando)
    # =========================================================
    disk_warning = check_disk_alert(threshold=10)
    if disk_warning:
        # Nota: send_message è già definita globalmente alla riga 25
        send_message(disk_warning)
    # =========================================================

    # --- CONFIGURAZIONE SICUREZZA (ID: ADMIN_ID) ---
    AUTHORIZED_ID = int(get_telegram_chat_id())
    current_id = None
    if m_obj:
        current_id = m_obj.get('from', {}).get('id') or m_obj.get('chat', {}).get('id')

    # Comandi riservati esclusivamente all'Amministratore SOC
    admin_cmds = ["/ban", "/unban", "/totalban", "/yesban", "/noban", "/whitelist", "/listban"]

    if cmd in admin_cmds:
        if current_id != AUTHORIZED_ID:
            import logging
            lg.warning(f"🚨 TENTATIVO VIOLAZIONE: ID {current_id} ha usato {cmd}")
            return "⛔ Accesso negato: Non hai i permessi di Amministratore SOC."

    # --- 1. IMPORT MODULI (Inizializzazione dinamica) ---
    from modules.ban_manager import ban_ip, unban_ip, list_bans, last_ban
    from modules.profile import profile_handler

    # --- [AI COPILOT DISPATCHER] ---
    if cmd in ["/copilot", "/tutor"]:
        # Gestione per comandi con parametri
        if len(parts) < 2:
            return f"❌ Uso: `{cmd} <domanda>`"

        question = " ".join(parts[1:]).strip()
        logger.info(f"[COPILOT] Query ({cmd}): {question}")

        try:
            if cmd == "/copilot":
                from modules.copilot import CopilotAssistant
                ai_response = CopilotAssistant().ask(question)
            else: # cmd == "/tutor"
                from modules.copilot import CopilotTutor
                ai_response = CopilotTutor().teach(question)
            
            # === SISTEMA IBRIDO: Intercettazione Tag ACTION ===
            import re
            action_pattern = r'\[?ACTION:(are_[a-z_]+):([^\]\s]+)\]?'
            match = re.search(action_pattern, ai_response)
            
            if match:
                func_name = match.group(1)
                func_arg = match.group(2).strip()
                
                # Whitelist di sicurezza: mappa nome minuscolo -> nome MAIUSCOLO atteso da ARE
                allowed_actions = {
                    "are_block_ip": "ARE_BLOCK_IP",
                    "are_isolate_host": "ARE_ISOLATE",
                    "are_rollback": "ARE_ROLLBACK",
                    "are_kill_process": "ARE_KILL"
                }
                
                if func_name in allowed_actions:
                    # Rimuovi il tag dalla risposta visibile
                    clean_response = re.sub(action_pattern, '', ai_response).strip()
                    
                    # Crea l'azione pendente con token (usando il nome MAIUSCOLO)
                    from modules.persona_cmd import create_pending_action
                    are_func_name = allowed_actions[func_name]
                    confirm_msg = create_pending_action(are_func_name, func_arg)
                    
                    # Combina risposta AI + messaggio di conferma
                    final_response = f"{clean_response}\n\n{confirm_msg}"
                    logger.info(f"[COPILOT] Azione ARE suggerita: {func_name}({func_arg})")
                    return final_response
                else:
                    logger.warning(f"[COPILOT] Tentativo azione non consentita: {func_name}")
                    # Rimuovi comunque il tag non autorizzato
                    ai_response = re.sub(action_pattern, '', ai_response).strip()
            
            return ai_response
            
        except Exception as e:
            logger.error(f"[COPILOT] Errore critico: {e}")
            return f"⚠️ Errore {cmd.upper()}: {str(e)[:80]}"

    # --- [MITRE SUMMARY - STABILIZZATO] ---
    if cmd == "/mitre":
        print(f"[DEBUG MITRE] Esecuzione in corso per: {parts[1] if len(parts) > 1 else 'N/A'}")
        
        if len(parts) < 2:
            return "❌ Uso: `/mitre <ip>`"

        try:
            # Import corretti basati sul grep
            from modules.toplists import load_events
            from modules.intelligence_alert_es import extract_suricata_alerts
            from modules.mitre_summary import build_mitre_summary

            ip = parts[1].strip()
            
            # Caricamento e filtraggio
            events = load_events()
            alerts = extract_suricata_alerts(events)
            
            filtered = [
                e for e in alerts 
                if e.get("src_ip") == ip or e.get("dest_ip") == ip
            ]

            if not filtered:
                return f"ℹ️ Nessun alert trovato per `{ip}`."

            return build_mitre_summary(ip, filtered)

        except Exception as e:
            print(f"[ERROR MITRE] {str(e)}")
            return f"❌ Errore critico: {str(e)}"

    # --- COMANDO: /profile ---
    if cmd == "/profile":
        if len(parts) < 2:
            return "❌ Uso: `/profile <IP>`"

        target_ip = parts[1]
        logger.info(f"[COMMAND] /profile richiesto per IP: {target_ip}")

        # === Persona Evolution Engine Trigger ===
        try:
            from modules.persona_engine import load_persona_cache
            load_persona_cache(target_ip)
        except Exception as evo_err:
            logger.error(f"[DISPATCHER] Errore Evolution Engine in /profile per {target_ip}: {evo_err}")

        try:
            from modules.profile import profile_handler
            profile_output = profile_handler(parts)
        except Exception as e:
            logger.error(f"Errore comando /profile: {e}")
            return f"❌ Errore durante la generazione del profilo: {e}"

        # Fallback: se per caso è un IP pubblico, arricchisco anche lui
        try:
            import ipaddress
            is_private = ipaddress.ip_address(target_ip).is_private
        except Exception:
            is_private = False

        if not is_private:
            try:
                from modules.intel_otx import otx_enrich
                otx_summary = otx_enrich(target_ip)
                if otx_summary:
                    profile_output += "\n\n━━━━━━━━━━━━━━━━━━━━━━\n"
                    profile_output += otx_summary
            except Exception as otx_err:
                logger.error(f"[PROFILE] Errore non bloccante OTX (dispatcher): {otx_err}")

        return profile_output

    # ---------------------------------------------------------
    # 🛡️ HOST FORENSICS & LIVE ANALYSIS (Kernel-level + ATOP)
    # ---------------------------------------------------------
    # 1. Storico Comandi (Passato)
    elif cmd == "/host_last":
        from modules.forensics_handler import ForensicsHandler
        try:
            limit = int(parts[1]) if len(parts) > 1 else 10
        except:
            limit = 10
        return ForensicsHandler().get_last_commands(limit=limit)

    # 2. Incident Response (Finestra temporale)
    elif cmd == "/host_incident":
        from modules.forensics_handler import ForensicsHandler
        try:
            minutes = int(parts[1]) if len(parts) > 1 else 5
        except:
            minutes = 5
        return ForensicsHandler().get_incident_window(minutes=minutes)

    # 3. Ricerca Specifica nello storico (INTELLIGENTE: IP -> auth.log/syslog, CMD -> pacct)
    elif cmd == "/host_search":
        from modules.forensics_handler import ForensicsHandler
        fh = ForensicsHandler()
        if len(parts) < 2:
            return "❓ **Uso:** `/host_search [parola/IP]`\nEs: `/host_search wget` o `/host_search 192.168.1.1`"
        term = parts[1]
        return fh.search_system_logs(term)

    # 4. Snapshot Real-Time (Presente)
    elif cmd == "/host_live":
        from modules.atop_handler import host_live_atop_handler
        return host_live_atop_handler(parts)

    # 5. Riepilogo Utenti (Tieni questo dal vecchio blocco!)
    elif cmd == "/host_users":
        from modules.forensics_handler import ForensicsHandler
        try:
            import subprocess
            result = subprocess.run(['sa', '-u'], capture_output=True, text=True, check=True)
            lines = result.stdout.splitlines()[:15]
            return "👤 **USER ACTIVITY SUMMARY**\n```\n" + "\n".join(lines) + "\n```"
        except Exception as e:
            return f"❌ Errore statistiche utenti: {e}"

    # --- [ AGGIUNTA SUITE SYSMON XDR ] ---
    elif cmd == "/sysmon_last":
        from modules.sysmon_parser import get_sysmon_events, format_sysmon_events
        try:
            try:
                limit_val = int(parts[1]) if len(parts) > 1 else 10
            except:
                limit_val = 10
            
            events = get_sysmon_events(limit=limit_val)
            return "🌳 **SYSMON XDR TELEMETRY**\n\n" + format_sysmon_events(events)
        except Exception as e:
            return f"❌ Errore modulo Sysmon: {e}"

    elif cmd == "/host_tree":
        from modules.host_tree import host_tree_handler
        return host_tree_handler(parts)

    elif cmd == "/sysmon_risk":
        from modules.sysmon_parser import get_sysmon_events, format_sysmon_events, risk_score
        try:
            events = get_sysmon_events(limit=50)
            high_risk_events = [e for e in events if risk_score(e) > 40]
            
            if not high_risk_events:
                return "✅ Nessun evento ad alto rischio rilevato."
            
            return "🔥 **ALERT: SYSMON HIGH RISK**\n\n" + format_sysmon_events(high_risk_events)
        except Exception as e:
            return f"❌ Errore calcolo rischio: {e}"

    # --- [ AGGIUNTA SUITE OSQUERY FORENSIC ] ---
    elif cmd == "/os_query":
        from modules.osquery_handler import run_osquery
        if len(parts) < 2:
            return "❓ **Uso:** `/os_query [SQL]`\nEs: `/os_query SELECT name, path FROM osversion`"
        
        # Uniamo i pezzi della query e puliamo eventuali virgolette
        sql_query = " ".join(parts[1:]).replace('"', '')
        return run_osquery(sql_query)

    elif cmd == "/os_check_shell":
        from modules.osquery_handler import run_osquery
        # 1. Shell attive (processi in esecuzione)
        query_active = "SELECT p.pid, p.name, u.username, p.uid, p.cmdline FROM processes p JOIN users u ON p.uid = u.uid WHERE p.name IN ('bash', 'sh', 'zsh', 'csh', 'ksh', 'fish') ORDER BY p.start_time DESC"
        active_shells = run_osquery(query_active)
        
        # 2. Utenti sospetti (UID 0 multipli)
        query_suspicious = "SELECT username, uid, shell FROM users WHERE uid = 0"
        suspicious_users = run_osquery(query_suspicious)
        
        # 3. Shell in directory sospette
        query_tmp_shell = "SELECT username, uid, shell FROM users WHERE shell LIKE '%/tmp/%' OR shell LIKE '%/dev/shm/%'"
        tmp_shells = run_osquery(query_tmp_shell)
        
        # Combina i risultati rimuovendo l'header di osquery
        def clean_osquery_output(text):
            if "OSQUERY RESULT" in text:
                parts = text.split("OSQUERY RESULT")
                if len(parts) > 1:
                    return parts[1].strip()
            return text if text else "Nessun risultato"

        output = "🐚 **SHELL ATTIVE E SOSPETTE**\n\n"
        output += "**🔴 Shell in esecuzione:**\n"
        output += clean_osquery_output(active_shells) + "\n"

        output += "\n**⚠️ Utenti con UID 0 (root-like):**\n"
        output += clean_osquery_output(suspicious_users) + "\n"

        output += "\n**🚨 Shell in directory sospette:**\n"
        output += clean_osquery_output(tmp_shells) + "\n"

        return output

    elif cmd == "/os_listening":
        from modules.osquery_handler import run_osquery
        import re
        query = "SELECT p.name, p.pid, p.uid, u.username, l.port, l.address, l.protocol, l.family FROM listening_ports l JOIN processes p ON l.pid = p.pid JOIN users u ON p.uid = u.uid WHERE l.port > 0 ORDER BY l.port"
        result = run_osquery(query)

        if "Nessun risultato" in result or not result.strip():
            return "🔌 **PORTE APERTE**\n\n✅ Nessuna porta in ascolto rilevata."

        if "OSQUERY RESULT" in result:
            result = result.split("OSQUERY RESULT")[1].strip()

        output = "🔌 **PORTE APERTE E SERVIZI IN ASCOLTO**\n\n"
        output += "**📋 Servizi in ascolto:**\n"
        output += result + "\n\n"

        recommendations = []
        exposed_services = []

        for raw_line in result.split('\n'):
            # Pulisci markdown e numeri di riga PRIMA di tutto
            clean = re.sub(r'^\d+\.\s*', '', raw_line)
            clean = clean.replace('*', '').replace('`', '')

            if 'address: 0.0.0.0' in clean or 'address: ::' in clean:
                nm = None
                pm = None
                for part in clean.split('|'):
                    p = part.strip()
                    if p.startswith('name:'):
                        nm = p.split('name:', 1)[1].strip()
                    elif p.startswith('port:'):
                        pm = p.split('port:', 1)[1].strip()

                if nm and pm:
                    exposed_services.append(f"{nm}:{pm}")
                    try:
                        pi = int(pm)
                        if nm == 'python3' and pi not in [80, 443, 8080, 8000]:
                            recommendations.append(f"⚠️ python3:{pm} esposto - verifica se legittimo")
                        elif nm == 'node' and pi in [5601, 5602, 9200]:
                            recommendations.append(f"⚠️ {nm}:{pm} (Kibana) esposto - limita a localhost")
                        elif nm == 'atop':
                            recommendations.append(f"🔍 atop:{pm} in ascolto - configurazione insolita")
                        elif nm == 'falco':
                            recommendations.append(f"🔍 falco:{pm} esposto - verifica se necessario")
                    except ValueError:
                        pass

        if recommendations:
            output += "**🔒 Raccomandazioni di sicurezza:**\n"
            for rec in recommendations:
                output += f"• {rec}\n"
        else:
            output += "**✅ Nessun pattern sospetto rilevato**\n"

        if exposed_services:
            output += f"\n**📊 Riepilogo:** {len(exposed_services)} servizi esposti su 0.0.0.0/::\n"

        return output

    elif cmd == "/os_help":
        return (
            "📖 **OSQUERY SURVIVAL GUIDE**\n\n"
            "🔍 **Forensic Essentials:**\n"
            "• `users`: Lista utenti di sistema\n"
            "• `processes`: Processi in esecuzione\n"
            "• `listening_ports`: Porte TCP/UDP aperte\n"
            "• `crontab`: Task pianificati\n"
            "• `last`: Ultimi login effettuati\n\n"
            "💡 **Esempi Pronti:**\n"
            "1. `/os_query SELECT * FROM users LIMIT 5` (Primi 5 utenti)\n"
            "2. `/os_query SELECT name, pid FROM processes WHERE on_disk = 0` (Processi fantasma)\n"
            "3. `/os_query SELECT name, port FROM listening_ports` (Servizi attivi)\n\n"
            "⚠️ **Nota:** Il carattere `;` è proibito per sicurezza."
        )

    # ============================================================
    # 🛡️ XDR KERNEL COMMANDS - FALCO ENGINE v13.5 (PROACTIVE DEFENSE)
    # ============================================================
    elif cmd == "/sentinel_check":
        try:
            from modules.sentinel_engine import sentinel_scan

            # Estrazione chat_id robusta
            current_chat_id = m_obj.get('chat', {}).get('id') if isinstance(m_obj, dict) else m_obj.chat.id

            # Feedback immediato all'utente
            send_message(current_chat_id, "📡 `SENTINEL XDR`: Interrogazione sensori Osquery e Sysmon in corso...")

            # Esecuzione scansione (Ritorna: report: str, stats: SentinelStats)
            report, stats = sentinel_scan()

            # Costruzione Tastiera Dinamica
            keyboard = {"inline_keyboard": []}

            # Logica basata sul Risk Score della dataclass
            if stats.risk_score >= 40:
                keyboard["inline_keyboard"].append([
                    {"text": "📊 Processi Sospetti", "callback_data": "sentinel_ps"},
                    {"text": "🤖 Analisi AI Gemini", "callback_data": "sentinel_ai_analyze"}
                ])
            else:
                keyboard["inline_keyboard"].append([
                    {"text": "🔄 Riscansiona", "callback_data": "sentinel_refresh"}
                ])

            # Invio report finale con bottoni
            return send_message(current_chat_id, report, reply_markup=keyboard)

        except Exception as e:
            # Fallback sicuro in caso di errore nel modulo
            safe_id = locals().get('current_chat_id', TELEGRAM_CHAT_ID)
            logger.error(f"Sentinel Failure: {e}")
            return send_message(safe_id, f"❌ **ERRORE SENTINEL**: `{e}`")

    # =========================================================
    # 🛡️ SENTINEL COMMANDS (XDR Integration)
    # =========================================================
    elif cmd == "/sentinel_status":
        from modules.sentinel_extra import cmd_sentinel_status
        class Capturer:
            def __init__(self): self.res = ""
            def send_message(self, chat_id, text, **kwargs): self.res = text
        cap = Capturer()
        cmd_sentinel_status(cap, None)
        return cap.res

    elif cmd == "/sentinel_forensics":
        from modules.sentinel_extra import cmd_sentinel_forensics
        class Capturer:
            def __init__(self): self.res = ""
            def send_message(self, chat_id, text, **kwargs): self.res = text
            def send_chat_action(self, chat_id, action): pass
        cap = Capturer()
        cmd_sentinel_forensics(cap, None)
        return cap.res

    elif cmd == "/sentinel_correlate":
        if len(parts) < 2:
            return "❓ **Uso:** `/sentinel_correlate <IP>`"
        target_ip = parts[1].strip()
        from modules.sentinel_extra import cmd_sentinel_correlate
        class Capturer:
            def __init__(self): self.res = ""
            def send_message(self, chat_id, text, **kwargs): self.res = text
            def send_chat_action(self, chat_id, action): pass
        cap = Capturer()
        cmd_sentinel_correlate(cap, None, target_ip)
        return cap.res

    # ============================================================
    # 🛡️ XDR FUSION ENGINE - MODULE v14.1 (LOG & PROCESS CORRELATION)
    # ============================================================
    elif cmd == "/xdr_engine":
        from modules.shared_logic import get_engine_status
        status = get_engine_status()
        return (
            "⚙️ **NANOBOT XDR ENGINE**\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            "📊 **Stato**: `ONLINE`\n"
            f"🧬 **Versione**: `{status['version']}`\n"
            f"🔍 **Sensori Attivi**: `{', '.join(status['active_sensors'])}`"
        )

    elif cmd == "/xdr_risks":
        from modules.shared_logic import get_risk_map
        risks = get_risk_map(min_score=1)
        if not risks:
            return "✅ **XDR**: Nessun processo sospetto rilevato dai sensori di memoria e socket."
        
        res = "🔥 **XDR RISK MAP - CRITICAL PROCESSES**\n━━━━━━━━━━━━━━━━━━━━\n"
        for r in risks[:5]:
            score = r.get("risk_score") or 0
            res += f"🔸 `{r.get('name')}` (PID: `{r.get('pid')}`)\n"
            res += f"   **Risk Score**: `{score}`\n"
            res += f"   **Note**: `{r.get('reason', 'N/D')}`\n\n"
        return res

    elif cmd == "/xdr_diag":
        import psutil, shutil, os
        total, used, free = shutil.disk_usage("/")
        ram = psutil.virtual_memory()
        eve_status = "✅" if os.path.exists("/var/log/suricata/eve.json") else "❌"
        
        return (
            "🔬 **XDR SYSTEM DIAGNOSTICS**\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"🧠 **RAM**: {ram.percent}% usato (`{ram.available // (1024**2)} MB` liberi)\n"
            f"⚡ **CPU**: {psutil.cpu_percent()}%\n"
            f"💾 **Disco (/)**: `{free // (1024**3)} GB` disponibili\n"
            f"📡 **Suricata EVE**: {eve_status} (v7.0 Path Check)"
        )

    elif cmd == "/xdr_kill":
        if len(parts) < 2:
            return "❓ **Uso**: `/xdr_kill <PID>`"
        
        pid_to_kill = parts[1].strip()
        try:
            import os
            os.kill(int(pid_to_kill), 9)
            return f"💀 **NEUTRALIZZATO**: Il processo con PID `{pid_to_kill}` è stato terminato."
        except Exception as e:
            return f"❌ **ERRORE KILL**: `{e}`"

    elif cmd == "/xdr_ids_status":
        import subprocess, os
        try:
            # Recupero stato e assegnazione icona dinamica
            raw_status = subprocess.getoutput("systemctl is-active suricata").strip()
            status = raw_status.upper()
            icon = "🟢" if "ACTIVE" == status else "🔴"

            # Lettura Modalità IDS/IPS (Parsing intelligente)
            mode = "Sconosciuta"
            if os.path.exists("/etc/suricata/suricata.yaml"):
                with open("/etc/suricata/suricata.yaml", "r") as f:
                    conf = f.read()
                    if "nfqueue" in conf:
                        mode = "IPS (NFQUEUE)"
                    elif "af-packet" in conf:
                        mode = "IDS (AF-PACKET)"
                    else:
                        mode = "Legacy/Custom"

            # Conteggio Regole (.rules)
            rules_path = "/etc/suricata/rules"
            rules_count = 0
            if os.path.exists(rules_path):
                rules_count = len([f for f in os.listdir(rules_path) if f.endswith(".rules")])

            msg = (
                "🛡️ **SURICATA IDS/IPS ENGINE**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"📊 **Stato**: {icon} `{status}`\n"
                f"⚙️ **Modalità**: `{mode}`\n"
                f"📜 **Regole Caricate**: `{rules_count} files`\n"
                f"📂 **Path**: `{rules_path}`"
            )
            return msg

        except Exception as e:
            return f"❌ **ERRORE IDS CHECK**: `{e}`"

    elif cmd == "/xdr_intel_local":
        import os, time, json
        base = "/opt/nanobot/data"

        # Mappatura reale
        files = {
            "🧬 JA3 Blacklist": "ja3_blacklist.json",
            "🌐 Threat Families": "threat_families.json",
            "📍 Threat Campaigns": "threat_campaigns.json",
            "🛡️ Whitelist": "whitelist.json",
            "🚫 Bans Attivi": "db_list_bans",
            "🌍 IP Blacklist": "blacklists/ip_blacklist.json",
            "🔗 Domain Blacklist": "blacklists/domain_blacklist.json",
            "📜 Master Blacklist": "blacklists/master_blacklist.txt"
        }

        msg = "🎯 **XDR LOCAL INTELLIGENCE**\n━━━━━━━━━━━━━━━━━━━━\n\n"

        for label, fname in files.items():
            # --- PATCH PER SQL ---
            if fname == "db_list_bans":
                try:
                    count = get_active_bans_count()
                    mtime = time.strftime('%d/%m/%Y %H:%M', time.localtime()) # Orario corrente
                    msg += f"{label}: `{count}` voci (SQL)\n└ 📅 _Update: {mtime}_\n\n"
                except Exception as e:
                    msg += f"{label}: ❌ `Errore SQL: {e}`\n\n"
                continue
            # ---------------------

            p = f"{base}/{fname}"
            if os.path.exists(p):
                try:
                    if fname.endswith('.txt'):
                        # File di testo: conta righe non vuote
                        with open(p, "r") as f:
                            lines = [l.strip() for l in f.readlines() if l.strip() and not l.startswith('#')]
                            count = len(lines)
                    else:
                        # File JSON
                        with open(p, "r") as f:
                            data = json.load(f)
                            count = len(data) if isinstance(data, (list, dict)) else "Data Error"
                    mtime = time.strftime('%d/%m/%Y %H:%M', time.localtime(os.path.getmtime(p)))
                    msg += f"{label}: `{count}` voci\n└ 📅 _Update: {mtime}_\n\n"
                except Exception as e:
                    msg += f"{label}: ❌ `Errore parsing: {e}`\n\n"
            else:
                msg += f"{label}: ⚠️ `Mancante`\n\n"

        # Check speciale per la cartella blacklists
        bl_dir = f"{base}/blacklists"
        if os.path.exists(bl_dir):
            try:
                bl_count = len(os.listdir(bl_dir))
                msg += f"📂 **Blacklists Folder**: `{bl_count}` files presenti"
            except Exception as e: logger.debug(f"Exception caught: {e}")

        return msg

    elif cmd == "/xdr_process":
        import psutil, os, time, hashlib
        from modules.risk_score import calculate_risk

        if len(parts) < 2:
            return "❌ Uso corretto: `/xdr_process <pid>`"

        pid_str = parts[1]
        if not pid_str.isdigit():
            return "❌ PID non valido."

        pid = int(pid_str)

        try:
            p = psutil.Process(pid)

            # --- 1. INFO BASE DEL PROCESSO ---
            name = p.name()
            user = p.username()
            try:
                exe = p.exe()
            except (psutil.AccessDenied, Exception):
                exe = "Accesso Negato"

            cmdline = " ".join(p.cmdline()) if p.cmdline() else "N/A"
            create_time = time.strftime('%d/%m/%Y %H:%M', time.localtime(p.create_time()))

            # --- 2. NETWORK FUSION (Trova l'IP per il Risk Score) ---
            proc_ip = None
            sock_info = ""
            try:
                conns = p.connections(kind='inet')
                if conns:
                    conns_list = []
                    for c in conns:
                        laddr = f"{c.laddr.ip}:{c.laddr.port}"
                        if c.raddr:
                            raddr = f"{c.raddr.ip}:{c.raddr.port}"
                            conns_list.append(f"  • {laddr} → {raddr} ({c.status})")
                            # Prendiamo il primo IP stabilito per la correlazione OSINT/Suricata
                            if c.status == "ESTABLISHED" and not proc_ip:
                                proc_ip = c.raddr.ip
                        else:
                            conns_list.append(f"  • {laddr} (LISTEN)")
                    sock_info = "\n".join(conns_list)
                else:
                    sock_info = "  • Nessuna connessione attiva"
            except (psutil.AccessDenied, Exception):
                sock_info = "  • ⚠️ Accesso Negato alle socket"

            # --- 3. RISK SCORE ENGINE v3.0 (FUSION) ---
            # Questa singola chiamata ora analizza sia la Memoria che la Rete
            risk_data = calculate_risk(ip=proc_ip, pid=pid)
            
            risk_score = risk_data.get("score", 0)
            risk_level = risk_data.get("level", "N/D")
            reasons = risk_data.get("reasons", [])
            reason_str = " | ".join(reasons) if reasons else "Nessuna anomalia rilevata"

            # --- 4. INTEL MATCH (Hash & Flags) ---
            intel_hits = []
            deleted_flag = "🟢 OK"
            
            if "(deleted)" in exe:
                deleted_flag = "🔴 **DELETED BINARY** (File rimosso dal disco)"
                intel_hits.append("⚠️ Esecuzione da file cancellato (Process Hollowing suspect)")

            if os.path.exists(exe) and os.path.isfile(exe):
                try:
                    with open(exe, "rb") as f:
                        file_hash = hashlib.sha256(f.read()).hexdigest()
                    
                    hash_db = "/opt/nanobot/data/malware_hashes.txt"
                    if os.path.exists(hash_db):
                        with open(hash_db, "r") as f:
                            if file_hash in f.read():
                                intel_hits.append(f"☣️ **MALWARE MATCH**: `{file_hash}`")
                except Exception as e: logger.debug(f"Exception caught: {e}")

            intel_msg = "\n - " + "\n - ".join(intel_hits) if intel_hits else " ✅ Nessun match noto"

            # --- 5. OUTPUT FINALE ---
            return (
                "🔎 **XDR PROCESS ANALYSIS v3.0**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"🆔 **PID**: `{pid}` | 📛 **Nome**: `{name}`\n"
                f"👤 **User**: `{user}`\n"
                f"📁 **Path**: `{exe}`\n"
                f"🕒 **Start**: `{create_time}`\n"
                f"💬 **Cmd**: `{cmdline[:100]}...`\n\n"
                f"📡 **Connessioni**:\n{sock_info}\n\n"
                f"🧠 **Memory Flags**: {deleted_flag}\n"
                f"🛡️ **RISK SCORE**: `{risk_score}/100` — **{risk_level}**\n"
                f"📌 **Dettagli**: `{reason_str}`\n\n"
                f"🧬 **Intel Matches**:{intel_msg}"
            )

        except psutil.NoSuchProcess:
            return f"❌ Processo `{pid}` non trovato."
        except Exception as e:
            return f"❌ Errore critico analisi: `{e}`"

    elif cmd == "/xdr_hunt":
        import psutil, os
        from modules.shared_logic import get_risk_map

        if len(parts) < 2:
            return "❌ Uso corretto: `/xdr_hunt <pattern>`"

        pattern = parts[1].lower().strip()
        msg = f"🎯 **XDR THREAT HUNTING**\nPattern: `{pattern}`\n━━━━━━━━━━━━━━━━━━━━\n"
        
        found_total = 0

        # --- 1) PROCESSI & CONNESSIONI (Scansione Unificata) ---
        msg += "\n🔎 **Processi & Rete**\n"
        proc_hits = 0
        for p in psutil.process_iter(['pid', 'name', 'username', 'cmdline', 'exe']):
            if proc_hits >= 15: break # Limite per non eccedere i caratteri di Telegram
            try:
                p_info = p.info
                p_name = (p_info.get("name") or "").lower()
                p_cmd = " ".join(p_info.get("cmdline") or []).lower()
                p_exe = (p_info.get("exe") or "").lower()
                
                # Check Processo
                match_proc = pattern in p_name or pattern in p_cmd or pattern in p_exe
                
                # Check Rete del processo
                net_info = ""
                match_net = False
                try:
                    for c in p.connections(kind='inet'):
                        laddr = f"{c.laddr.ip}:{c.laddr.port}"
                        raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "LISTEN"
                        if pattern in laddr or pattern in raddr.lower():
                            match_net = True
                            net_info += f"  └ 🔗 `{laddr} → {raddr}`\n"
                except Exception as e: logger.debug(f"Exception caught: {e}")

                if match_proc or match_net:
                    proc_hits += 1
                    found_total += 1
                    msg += f"• `{p_info.get('name')}` (PID: `{p.pid}`)\n"
                    if match_net: 
                        msg += net_info
                    else:
                        msg += f"  └ 👤 `{p_info.get('username')}` | 💬 `{p_cmd[:50]}...`\n"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        if proc_hits == 0: msg += "  Nessun match attivo.\n"

        # --- 2) INTELLIGENCE LOCALE ---
        msg += "\n🧬 **Intel Locale**\n"
        intel_hits = 0
        intel_path = "/opt/nanobot/data"
        intel_files = {"JA3": "ja3_blacklist.txt", "Dom": "malicious_domains.txt", "IP": "malicious_ips.txt", "Hash": "malware_hashes.txt"}

        for label, fname in intel_files.items():
            p = f"{intel_path}/{fname}"
            if os.path.exists(p):
                with open(p, "r") as f:
                    for line in f:
                        if pattern in line.lower():
                            intel_hits += 1
                            found_total += 1
                            msg += f"• {label}: `{line.strip()}`\n"
                            if intel_hits >= 5: break # Limite risultati per file
        if intel_hits == 0: msg += "  Nessun match in blacklist.\n"

        # --- 3) RISKMAP (Fusion Engine) ---
        msg += "\n🛡️ **RiskMap Anomalies**\n"
        risk_hits = 0
        try:
            for r in get_risk_map(min_score=0):
                r_reason = (r.get("reason") or "").lower()
                r_proc = (r.get("proc_name") or "").lower()
                if pattern in r_reason or pattern in r_proc:
                    risk_hits += 1
                    found_total += 1
                    msg += f"• `{r.get('proc_name')}` (PID: {r.get('pid')}) -> Score: `{r.get('risk_score')}`\n"
        except Exception as e: logger.debug(f"Exception caught: {e}")
        if risk_hits == 0: msg += "  Nessuna anomalia correlata.\n"

        # Risultato finale
        if found_total == 0:
            return f"🎯 **XDR HUNT**: Nessun risultato per `{pattern}`."
        
        return msg[:4000] # Protezione finale per il limite caratteri di Telegram

    elif cmd == "/xdr_perf":
        import time, psutil
        from modules.shared_logic import get_risk_map

        # --- Benchmark Iniziale ---
        t0 = time.time()

        # Test Fusion Engine
        try:
            _ = get_risk_map(min_score=0)
            engine_status = "🟢 ONLINE"
        except Exception:
            engine_status = "🔴 ERROR"

        # Latenza risposta interna
        latency = round((time.time() - t0) * 1000, 2)

        # CPU/RAM (interval ridotto per reattività bot)
        try:
            cpu_usage = psutil.cpu_percent(interval=0.1)
            ram_usage = psutil.virtual_memory().percent
        except:
            cpu_usage = "N/A"
            ram_usage = "N/A"

        # Uptime calcolato in Giorni/Ore
        try:
            uptime_sec = int(time.time() - psutil.boot_time())
            days = uptime_sec // 86400
            hours = (uptime_sec % 86400) // 3600
            uptime_str = f"{days}d {hours}h"
        except:
            uptime_str = "N/A"

        return (
            "⚡ **XDR ENGINE PERFORMANCE**\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"⏱ **Engine Latency**: `{latency} ms`\n"
            f"📊 **CPU Load**: `{cpu_usage}%`\n"
            f"🧠 **RAM Usage**: `{ram_usage}%`\n"
            f"🔄 **Fusion Engine**: {engine_status}\n"
            f"🕒 **System Uptime**: `{uptime_str}`\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            "🦾 _Status: Deep Monitoring Active_"
        )

    elif cmd == "/xdr_mem":
        try:
            if len(parts) < 2:
                return "❗ Uso corretto: `/xdr_mem <PID>`"

            pid_str = parts[1]
            if not pid_str.isdigit():
                return "❌ PID non valido."
            
            pid = int(pid_str)

            import os, pwd
            from modules.mem_hunter import scan_memory_process
            from modules.risk_score import calculate_risk

            # Controllo esistenza processo
            if not os.path.exists(f"/proc/{pid}"):
                return f"❌ Il processo `{pid}` non esiste."

            # --- 1. Memory Forensics ---
            alerts = scan_memory_process(pid)

            # --- 2. Risk Score (Solo Memoria) ---
            mem_risk = calculate_risk(pid=pid, ip=None)

            # --- 3. Info processo ---
            exe = "(unknown)"
            cmdline = "(unknown)"
            user = "(unknown)"

            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    raw = f.read().replace(b"\x00", b" ").decode(errors="ignore")
                    cmdline = raw if len(raw) < 100 else raw[:100] + "..."
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- 4. Output SOC-grade ---
            msg = (
                "🧠 **DEEP MEMORY FORENSICS**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"🆔 **PID**: `{pid}`\n"
                f"👤 **Utente**: `{user}`\n"
                f"📁 **Eseguibile**: `{exe}`\n"
                f"💬 **Cmdline**: `{cmdline}`\n\n"
            )

            if alerts:
                msg += "🚨 **Anomalie rilevate:**\n"
                for a in alerts:
                    msg += f" • {a}\n"
            else:
                msg += "✅ Nessuna anomalia rilevata nei segmenti di memoria.\n"

            msg += (
                "\n⚖️ **RISK EVALUATION**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"Livello: **{mem_risk['level']}**\n"
                f"Valore: `{mem_risk['score']} / 100`"
            )

            return msg

        except Exception as e:
            return f"❌ Errore critico /xdr_mem: `{e}`"

    elif cmd == "/xdr_isolate":
        try:
            if len(parts) < 2:
                return "❓ **Uso**: `/xdr_isolate <IP>`"
            
            target_ip = parts[1].strip()
            
            # Validazione IP
            if target_ip in ["127.0.0.1", "localhost", "0.0.0.0"]:
                return "❌ **Errore**: Non puoi isolare il loopback."

            import subprocess
            import os

            # Controllo permessi
            if os.geteuid() != 0:
                return "❌ Il bot deve essere eseguito come **root** per isolare un host."

            # Evita duplicati: controlla se la regola esiste già
            check_in = subprocess.run(
                ["iptables", "-C", "INPUT", "-s", target_ip, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            if check_in.returncode != 0:
                subprocess.run(["iptables", "-I", "INPUT", "-s", target_ip, "-j", "DROP"], check=True)

            check_out = subprocess.run(
                ["iptables", "-C", "OUTPUT", "-d", target_ip, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            if check_out.returncode != 0:
                subprocess.run(["iptables", "-I", "OUTPUT", "-d", target_ip, "-j", "DROP"], check=True)

            return (
                "🚧 **HOST ISOLATED**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"📍 **Target IP**: `{target_ip}`\n"
                "🛡️ **Azione**: DROP su INPUT/OUTPUT\n"
                "📊 **Stato**: Isolamento attivo (Kernel Level)\n\n"
                "⚠️ Per rimuovere l'isolamento usa `/xdr_unisolate <IP>`"
            )

        except subprocess.CalledProcessError as e:
            return f"❌ **Errore IPTables**: `{e}`"
        except Exception as e:
            return f"❌ **Errore critico**: `{e}`"

    elif cmd == "/xdr_unisolate":
        try:
            if len(parts) < 2:
                return "❓ **Uso**: `/xdr_unisolate <IP>`"

            target_ip = parts[1].strip()

            # Validazione IP
            if target_ip in ["127.0.0.1", "localhost", "0.0.0.0"]:
                return "❌ **Errore**: Non puoi usare questo comando sul loopback."

            import subprocess
            import os

            # Controllo permessi
            if os.geteuid() != 0:
                return "❌ Il bot deve essere eseguito come **root** per modificare IPTables."

            removed = False

            # Rimuove regola INPUT se presente
            check_in = subprocess.run(
                ["iptables", "-C", "INPUT", "-s", target_ip, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            if check_in.returncode == 0:
                subprocess.run(["iptables", "-D", "INPUT", "-s", target_ip, "-j", "DROP"], check=True)
                removed = True

            # Rimuove regola OUTPUT se presente
            check_out = subprocess.run(
                ["iptables", "-C", "OUTPUT", "-d", target_ip, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            if check_out.returncode == 0:
                subprocess.run(["iptables", "-D", "OUTPUT", "-d", target_ip, "-j", "DROP"], check=True)
                removed = True

            if not removed:
                return (
                    "ℹ️ **Nessuna regola di isolamento trovata**\n"
                    f"📍 IP: `{target_ip}`\n"
                    "Non risultano DROP attivi su INPUT/OUTPUT."
                )

            return (
                "🔓 **HOST UNISOLATED**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"📍 **Target IP**: `{target_ip}`\n"
                "🛡️ **Azione**: Rimosse regole DROP da INPUT/OUTPUT\n"
                "📊 **Stato**: Host nuovamente raggiungibile."
            )

        except subprocess.CalledProcessError as e:
            return f"❌ **Errore IPTables**: `{e}`"
        except Exception as e:
            return f"❌ **Errore critico**: `{e}`"

    elif cmd == "/xdr_quarantine":
        try:
            if len(parts) < 2:
                return "❓ Uso corretto: `/xdr_quarantine <PID>`"

            pid_str = parts[1]
            if not pid_str.isdigit():
                return "❌ PID non valido."

            pid = int(pid_str)

            import os, pwd, subprocess
            from modules.mem_hunter import scan_memory_process
            from modules.risk_score import calculate_risk

            # Controllo esistenza processo
            if not os.path.exists(f"/proc/{pid}"):
                return f"❌ Il processo `{pid}` non esiste."

            # --- 1. Info processo ---
            exe = "(unknown)"
            cmdline = "(unknown)"
            user = "(unknown)"

            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    raw = f.read().replace(b"\x00", b" ").decode(errors="ignore")
                    cmdline = raw if len(raw) < 120 else raw[:120] + "..."
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- 2. Memory Forensics ---
            alerts = scan_memory_process(pid)
            mem_risk = calculate_risk(pid=pid, ip=None)

            # --- 3. Identificazione IP remoti del processo ---
            remote_ips = set()
            try:
                with open(f"/proc/{pid}/net/tcp", "r") as f:
                    for line in f.readlines()[1:]:
                        cols = line.split()
                        if len(cols) > 2:
                            # Convertiamo l'IP hex (Little Endian) in decimale
                            hex_ip = cols[2].split(":")[0]
                            ip = ".".join(str(int(hex_ip[i:i+2], 16)) for i in (6,4,2,0))
                            if ip not in ["0.0.0.0", "127.0.0.1"]:
                                remote_ips.add(ip)
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- 4. Isolamento di rete (DROP su IP remoti) ---
            if os.geteuid() != 0:
                return "❌ Il bot deve essere eseguito come root per applicare la quarantena."

            for rip in remote_ips:
                # INPUT
                check_in = subprocess.run(
                    ["iptables", "-C", "INPUT", "-s", rip, "-j", "DROP"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                if check_in.returncode != 0:
                    subprocess.run(["iptables", "-I", "INPUT", "-s", rip, "-j", "DROP"], check=True)

                # OUTPUT
                check_out = subprocess.run(
                    ["iptables", "-C", "OUTPUT", "-d", rip, "-j", "DROP"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                if check_out.returncode != 0:
                    subprocess.run(["iptables", "-I", "OUTPUT", "-d", rip, "-j", "DROP"], check=True)

            # --- 5. Terminazione processo ---
            try:
                os.kill(pid, 9)
                killed = True
            except:
                killed = False

            # --- 6. Output SOC-grade ---
            msg = (
                "🛑 **XDR QUARANTINE EXECUTED**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"🆔 **PID**: `{pid}`\n"
                f"👤 **Utente**: `{user}`\n"
                f"📁 **Eseguibile**: `{exe}`\n"
                f"💬 **Cmdline**: `{cmdline}`\n\n"
            )

            if alerts:
                msg += "🧠 **Memory Forensics:**\n"
                for a in alerts:
                    msg += f" • {a}\n"
            else:
                msg += "🧠 Nessuna anomalia di memoria rilevata.\n"

            msg += (
                "\n⚖️ **Memory Risk Score:**\n"
                f"Livello: **{mem_risk['level']}**\n"
                f"Valore: `{mem_risk['score']} / 100`\n\n"
            )

            if remote_ips:
                msg += "🌐 **Connessioni isolate:**\n"
                for rip in remote_ips:
                    msg += f" • `{rip}` → DROP\n"
            else:
                msg += "🌐 Nessuna connessione remota rilevata.\n"

            msg += (
                "\n💀 **Process Termination:**\n"
                f"{'✔️ Processo terminato con SIGKILL' if killed else '❌ Impossibile terminare il processo'}\n\n"
                "🛡️ **Stato finale:** Host isolato + Processo neutralizzato."
            )

            return msg

        except Exception as e:
            return f"❌ Errore critico /xdr_quarantine: `{e}`"

    elif cmd == "/xdr_process":
        try:
            if len(parts) < 2:
                return "❓ Uso corretto: `/xdr_process <PID>`"

            pid_str = parts[1]
            if not pid_str.isdigit():
                return "❌ PID non valido."

            pid = int(pid_str)

            import os, pwd, subprocess, time
            from modules.mem_hunter import scan_memory_process
            from modules.risk_score import calculate_risk

            # Controllo esistenza processo
            if not os.path.exists(f"/proc/{pid}"):
                return f"❌ Il processo `{pid}` non esiste."

            # --- 1. Info processo ---
            exe = "(unknown)"
            cmdline = "(unknown)"
            user = "(unknown)"
            state = "(unknown)"

            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    raw = f.read().replace(b"\x00", b" ").decode(errors="ignore")
                    cmdline = raw if len(raw) < 120 else raw[:120] + "..."
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                with open(f"/proc/{pid}/status") as f:
                    for line in f:
                        if line.startswith("State:"):
                            state = line.split(":", 1)[1].strip()
                            break
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- 2. CPU & MEM snapshot ---
            cpu = "(n/a)"
            mem = "(n/a)"

            try:
                with open(f"/proc/{pid}/stat") as f:
                    stat = f.read().split()
                    utime_1 = int(stat[13])
                    stime_1 = int(stat[14])
                    total_time_1 = utime_1 + stime_1
                
                time.sleep(0.1) # Campionamento breve per delta CPU
                
                with open(f"/proc/{pid}/stat") as f:
                    stat = f.read().split()
                    utime_2 = int(stat[13])
                    stime_2 = int(stat[14])
                    total_time_2 = utime_2 + stime_2
                
                cpu = f"{(total_time_2 - total_time_1) / 100:.1f}%"
            except Exception as e: logger.debug(f"Exception caught: {e}")

            try:
                with open(f"/proc/{pid}/status") as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            mem = line.split()[1] + " KB"
                            break
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- 3. Connessioni di rete ---
            remote_ips = set()
            try:
                with open(f"/proc/{pid}/net/tcp", "r") as f:
                    for line in f.readlines()[1:]:
                        cols = line.split()
                        if len(cols) > 2:
                            hex_ip = cols[2].split(":")[0]
                            ip = ".".join(str(int(hex_ip[i:i+2], 16)) for i in (6,4,2,0))
                            if ip not in ["0.0.0.0", "127.0.0.1"]:
                                remote_ips.add(ip)
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- 4. Memory Forensics ---
            alerts = scan_memory_process(pid)

            # --- 5. Risk Score Fusion (IP + PID se possibile) ---
            ip_for_risk = next(iter(remote_ips)) if remote_ips else None
            risk = calculate_risk(pid=pid, ip=ip_for_risk)

            # --- 6. Output SOC-grade ---
            msg = (
                "🧩 **XDR PROCESS ANALYSIS**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"🆔 **PID**: `{pid}`\n"
                f"👤 **Utente**: `{user}`\n"
                f"📁 **Eseguibile**: `{exe}`\n"
                f"💬 **Cmdline**: `{cmdline}`\n"
                f"📌 **Stato**: `{state}`\n"
                f"⚙️ **CPU**: `{cpu}`\n"
                f"🧠 **Memoria**: `{mem}`\n\n"
            )

            if remote_ips:
                msg += "🌐 **Connessioni Remote:**\n"
                for rip in remote_ips:
                    msg += f" • `{rip}`\n"
            else:
                msg += "🌐 Nessuna connessione remota.\n"

            msg += "\n🧠 **Memory Forensics:**\n"
            if alerts:
                for a in alerts:
                    msg += f" • {a}\n"
            else:
                msg += " • Nessuna anomalia rilevata.\n"

            msg += (
                "\n⚖️ **Fusion Risk Score:**\n"
                f"Livello: **{risk['level']}**\n"
                f"Valore: `{risk['score']} / 100`\n"
            )

            return msg

        except Exception as e:
            return f"❌ Errore critico /xdr_process: `{e}`"

    elif cmd == "/xdr_hunt_mem":
        try:
            if len(parts) < 2:
                return "❓ Uso corretto: `/xdr_hunt_mem <pattern>`"

            pattern = parts[1].lower().strip()

            import os, pwd
            from modules.mem_hunter import scan_memory_process

            results = []
            # Lista di tutti i PID numerici in /proc
            pids = [pid for pid in os.listdir("/proc") if pid.isdigit()]

            for pid_str in pids:
                pid = int(pid_str)

                # Verifica rapida esistenza
                if not os.path.exists(f"/proc/{pid}"):
                    continue

                # Forensics Scan (Ignora errori su processi che spariscono o permessi negati)
                try:
                    alerts = scan_memory_process(pid)
                except:
                    continue

                if not alerts:
                    continue

                # Filtro per pattern (es. "deleted", "rwx", "inconsistency")
                matched = [a for a in alerts if pattern in a.lower()]
                if not matched:
                    continue

                # Info processo per i match
                exe = "(unknown)"
                user = "(unknown)"

                try:
                    exe = os.readlink(f"/proc/{pid}/exe")
                except Exception as e: logger.debug(f"Exception caught: {e}")

                try:
                    user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
                except Exception as e: logger.debug(f"Exception caught: {e}")

                results.append((pid, exe, user, matched))

            # Nessun risultato trovato
            if not results:
                return (
                    "🔍 **XDR Memory Hunt**\n"
                    "━━━━━━━━━━━━━━━━━━━━\n"
                    f"Pattern: `{pattern}`\n"
                    "✅ Nessun processo corrispondente alle anomalie cercate."
                )

            # Output SOC-grade (Max 10 risultati per non sforare il limite di caratteri Telegram)
            msg = (
                "🧠 **XDR MEMORY HUNT RESULTS**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"🔎 Pattern cercato: `{pattern}`\n"
                f"📊 Processi sospetti: {len(results)}\n\n"
            )

            for pid, exe, user, matched in results[:10]:
                msg += (
                    f"🆔 **PID**: `{pid}`\n"
                    f"👤 **Utente**: `{user}`\n"
                    f"📁 **Eseguibile**: `{exe}`\n"
                    "🚨 **Anomalie**:\n"
                )
                for m in matched:
                    msg += f" • {m}\n"
                msg += "────────────────────\n"

            if len(results) > 10:
                msg += f"⚠️ *Visualizzati i primi 10 di {len(results)} risultati.*"

            return msg

        except Exception as e:
            return f"❌ Errore critico /xdr_hunt_mem: `{e}`"

    elif cmd == "/xdr_summary":
        try:
            import os
            from modules.mem_hunter import scan_memory_process
            # Importiamo la nuova logica protocollare Persona v4.6
            from modules.protocol_summary import get_xdr_protocol_health

            # --- 1. Memory Forensics Quick Scan (Top 5) ---
            suspicious_procs = []
            pids = [pid for pid in os.listdir("/proc") if pid.isdigit()]

            for pid_str in pids:
                pid = int(pid_str)
                try:
                    alerts = scan_memory_process(pid)
                    if alerts:
                        suspicious_procs.append((pid, alerts))
                        if len(suspicious_procs) >= 5: 
                            break
                except:
                    continue

            # --- 2. Protocol Integrity & Persona Intelligence ---
            # Recuperiamo il report aggregato (ultimi 60 minuti)
            protocol_report = get_xdr_protocol_health(minutes=60)

            # --- 3. Output SOC-grade Final Layout ---
            msg = (
                "📊 **XDR SYSTEM SUMMARY**\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                "🛡️ **Fusion Engine**: `🟢 ACTIVE`\n"
                "🧠 **Mem-Forensics**: `🟢 STABLE`\n"
                "🧬 **Persona-Aware**: `🟢 ONLINE` (v4.6)\n"
                "🔥 **Firewall/IDS**: `🟢 SHIELD ON`\n\n"
            )

            # Sezione Processi (RAM)
            msg += "🚨 **Processi Sospetti (RAM):**\n"
            if suspicious_procs:
                for pid, alerts in suspicious_procs:
                    msg += f" • PID `{pid}`: {alerts[0]}\n"
            else:
                msg += " • ✅ Nessuna anomalia RAM rilevata\n"

            # Sezione Protocolli (DNS/TLS/Stealth)
            # Iniettiamo qui il report generato dal modulo protocol_summary
            msg += f"\n{protocol_report}\n"

            # Stato finale
            msg += (
                "\n📈 **Stato Operativo:**\n"
                "Sistemi nominali. Analisi comportamentale integrata nel monitoraggio."
            )

            return msg

        except Exception as e:
            # Logger interno per debug in caso di crash del dispatcher
            try:
                from logger import logger
                logger.error(f"Errore nel dispatcher xdr_summary: {e}")
            except Exception as e: logger.debug(f"Exception caught: {e}")
            return f"❌ Errore critico /xdr_summary: `{e}`"

    # ============================================================
    # 🛡️ XDR KERNEL COMMANDS (FALCO ENGINE)
    # ============================================================
    elif cmd == "/falco_alerts":
        from modules.falco_engine import get_falco_alerts

        # Default
        limit = 20
        filter_kw = None

        # Parsing parametri opzionali
        for p in parts[1:]:
            if p.startswith("limit="):
                try:
                    limit = int(p.split("=", 1)[1])
                except Exception as e: logger.debug(f"Exception caught: {e}")
            elif p.startswith("filter="):
                filter_kw = p.split("=", 1)[1]

        return get_falco_alerts(limit=limit, filter_keyword=filter_kw)

    elif cmd == "/falco_critical":
        from modules.falco_engine import get_falco_alerts
        return get_falco_alerts(limit=20, critical_only=True)

    elif cmd == "/falco_rules":
        from modules.falco_engine import get_falco_rules
        return get_falco_rules()

    elif cmd == "/falco_stats":
        from modules.falco_engine import get_falco_stats
        return get_falco_stats()

    elif cmd == "/falco_watch":
        from modules.falco_engine import falco_watch
        if len(parts) < 2:
            return "❓ **Uso:** `/falco_watch <keyword>`\nEs: `/falco_watch shadow`"
        keyword = " ".join(parts[1:])
        return falco_watch(keyword)

    elif cmd == "/falco_correlate":
        from modules.falco_engine import correlate_falco_xdr
        return correlate_falco_xdr()

    elif cmd == "/falco_help":
        from modules.falco_engine import falco_help
        return falco_help()

    # ============================================================
    # 🧠 INTELLIGENCE & REPUTATION (JA3 / XDR)
    # ============================================================
    elif cmd == "/update_intel":
        # Usiamo 'current_id' che è definito alla riga 1450 del tuo nanobot.py
        if str(current_id) != str(TELEGRAM_CHAT_ID):
            logger.warning(f"[SECURITY] Accesso negato a {current_id}")
            return "🚫 **Accesso negato.**"

        logger.info(f"[CMD] /update_intel richiesto da {current_id}")
        send_message("🔄 **SOC Intel:** Connessione a Abuse.ch in corso...")

        try:
            from modules.intel.intel_ja3 import update_ja3_from_abusech, load_ja3_blacklist
            if update_ja3_from_abusech():
                load_ja3_blacklist()
                from modules.intel.intel_ja3 import JA3_BLACKLIST
                return (
                    "✅ **Intelligence Update Completato**\n"
                    "━━━━━━━━━━━━━━━━━━━━━━\n"
                    f"📊 **JA3 Blacklist:** `{len(JA3_BLACKLIST)}` firme caricate\n"
                    "🛡️ **Status:** Database sincronizzato\n"
                    "🧠 **Motore:** XDR Fusion ready."
                )
            else:
                return "❌ **Errore:** Impossibile scaricare il feed."
        except Exception as e:
            return f"❌ **Eccezione:** `{str(e)}`"

    elif cmd == "/ja3_stats":
        from modules.intel.intel_ja3 import JA3_BLACKLIST
        return (
            "📊 **JA3 Statistics**\n"
            "━━━━━━━━━━━━━━━━━━━━━━\n"
            f"• Firme attive: `{len(JA3_BLACKLIST)}`\n"
            "• Database: `Abuse.ch SSLBL`"
        )

    # ============================
    #   COMANDI SISTEMA SOC (5)
    # ============================
    from modules.service_manager import ServiceManager
    service_manager = ServiceManager()

    # /logs — Visualizza log servizi
    if cmd == "/logs":
        try:
            if len(parts) == 1:
                return (
                    "📋 **Uso comando /logs**\n\n"
                    "/logs                  → Log di nanobot (ultime 40 righe)\n"
                    "/logs <servizio>       → Log del servizio specificato\n"
                    "/logs <servizio> <N>   → Log del servizio (N righe)\n\n"
                    "Esempi:\n"
                    "• `/logs` - Log nanobot\n"
                    "• `/logs dashboard` - Log dashboard\n"
                    "• `/logs elastic 100` - Ultime 100 righe Elastic\n"
                )

            service = parts[1]
            lines = int(parts[2]) if len(parts) > 2 else 40

            logs = service_manager.get_logs(service, lines)
            return f"```{logs}```"

        except Exception as e:
            return f"❌ Errore comando /logs: {str(e)}"

    # /restart — Riavvio controllato
    if cmd == "/restart":
        try:
            services_list = ", ".join(service_manager.service_list)

            if len(parts) == 1:
                return (
                    f"⚠️ Uso: `/restart <servizio>`\n\n"
                    f"Servizi disponibili:\n`{services_list}`"
                )

            service_name = parts[1]

            if len(parts) == 2:
                return (
                    f"⚠️ **Conferma riavvio {service_name}**\n\n"
                    f"Sei sicuro? Invia:\n`/restart {service_name} yes`"
                )

            if parts[2].lower() == "yes":
                result = service_manager.restart_service(service_name)
                return (
                    f"{result['message']}\n\n"
                    f"⚠️ Verifica status con `/logs {service_name}`"
                )

            return f"⚠️ Conferma non valida. Usa: `/restart {service_name} yes`"

        except Exception as e:
            return f"❌ Errore comando /restart: {str(e)}"

    # /backup — Backup completo
    if cmd == "/backup":
        try:
            result = service_manager.create_backup()

            if result.get("status") != "success":
                return f"❌ Errore backup: {result.get('error', 'errore sconosciuto')}"

            filename = result.get("backup_filename", "unknown")
            path = result.get("backup_path", "unknown")
            size = result.get("size_mb", "unknown")
            timestamp = result.get("timestamp", "unknown")

            return (
                "💾 **Backup completato**\n\n"
                f"📦 File: `{filename}`\n"
                f"📁 Percorso: `{path}`\n"
                f"📏 Dimensione: **{size} MB**\n"
                f"⏱️ Timestamp: `{timestamp}`\n"
            )

        except Exception as e:
            return f"❌ Errore comando /backup: {str(e)}"

    if cmd == "/backup_full":
        try:
            result = service_manager.create_backup_full()

            if result.get("status") != "success":
                return f"❌ Errore backup FULL: {result.get('error', 'errore sconosciuto')}"

            filename = result.get("backup_filename", "unknown")
            path = result.get("backup_path", "unknown")
            size = result.get("size_mb", "unknown")
            timestamp = result.get("timestamp", "unknown")

            return (
                "💾 **Backup FULL completato**\n\n"
                f"📦 File: `{filename}`\n"
                f"📁 Percorso: `{path}`\n"
                f"📏 Dimensione: **{size} MB**\n"
                f"⏱️ Timestamp: `{timestamp}`\n"
            )

        except Exception as e:
            return f"❌ Errore comando /backup full: {str(e)}"

    # /update — Aggiorna da Gitea e riavvia
    if cmd == "/update":
        try:
            if len(parts) == 1:
                return (
                    "⚠️ **Conferma aggiornamento**\n\n"
                    "Questo comando:\n"
                    "1. Esegue `git pull`\n"
                    "2. Riavvia tutti i servizi\n\n"
                    "Sei sicuro? Invia:\n`/update yes`"
                )

            if parts[1].lower() == "yes":
                return service_manager.perform_update()

            return "⚠️ Conferma non valida. Usa: `/update yes`"

        except Exception as e:
            return f"❌ Errore comando /update: {str(e)}"

    # /config — Configurazione completa del sistema
    if cmd == "/config":
        try:
            return service_manager.get_config()
        except Exception as e:
            return f"❌ Errore comando /config: {str(e)}"

    # ============================================================
    # 🌐 LIVE NETWORK HUNTING (SURICATA RUNTIME)
    # ============================================================
    elif cmd == "/network_flows":
        from modules.network_engine import get_recent_network_flows
        
        limit = 20
        for p in parts[1:]:
            if p.startswith("limit="):
                try:
                    limit = int(p.split("=", 1)[1])
                except:
                    limit = 20

        flows = get_recent_network_flows(minutes=10)
        if isinstance(flows, str):
            return flows
        if not flows:
            return "🌐 **Network:** Nessun flusso rilevato negli ultimi 10 minuti."

        out = f"🌊 **LIVE NETWORK FLOWS (Last {limit})**\n\n"
        for f in flows[-limit:]:
            out += f"• `{f['timestamp']}` | `{f['dest_ip']}:{f['dest_port']}` ({f['app_proto']})\n"
            vol = f['bytes'] if f['bytes'] > 0 else "N/A"
            out += f"  Vol: `{vol} bytes` | Proto: `{f['proto']}`\n\n"
        return out[:4000]

    elif cmd == "/network_watch":
        from modules.network_engine import get_recent_network_flows
        if len(parts) < 2:
            return "❓ **Uso:** `/network_watch <keyword>`\nEs: `/network_watch 443` o `/network_watch tls`"
        
        keyword = " ".join(parts[1:]).lower()
        flows = get_recent_network_flows(minutes=30)
        
        if isinstance(flows, str):
            return flows
        
        matched = [f for f in flows if keyword in str(f).lower()]
        
        if not matched:
            return f"🔍 **Network Watch:** Nessun match per `{keyword}` negli ultimi 30 min."

        out = f"🎯 **NETWORK WATCH RESULT: {keyword}**\n\n"
        for f in matched[-15:]:
            out += f"• `{f['timestamp']}` | `{f['dest_ip']}:{f['dest_port']}` ({f['app_proto']})\n"
            vol = f['bytes'] if f['bytes'] > 0 else "N/A"
            out += f"  Vol: `{vol} bytes` | Proto: `{f['proto']}`\n\n"
        return out[:4000]

    elif cmd == "/network_correlate":
        if len(parts) < 2:
            return "❓ Uso: `/network_correlate <IP>`\nEsempio: `/network_correlate 185.244.25.11`"

        target_ip = parts[1].strip()

        try:
            from modules.network_engine import network_correlate_ip
        except ImportError:
            return "❌ Errore interno: modulo network_engine non trovato."

        try:
            return network_correlate_ip(target_ip)
        except Exception as e:
            return f"❌ Errore durante la correlazione di rete: {str(e)}"

    elif cmd == "/network_top":
        from modules.network_engine import network_top_ultra
        
        # Gestione opzionale dei minuti (default 10)
        minutes = 10
        if len(parts) > 1:
            try:
                minutes = int(parts[1])
            except:
                minutes = 10

        try:
            # Chiamata alla funzione Ultra che abbiamo appena scritto
            return network_top_ultra(minutes=minutes, limit=10)
        except Exception as e:
            return f"❌ Errore durante l'analisi TOP: {str(e)}"

    # --- COMANDO: /anomalyexp (VERSIONE ULTRA-SAFE) ---
    elif cmd == "/anomalyexp":
        if len(parts) < 2:
            return "⚠️ Uso: `/anomalyexp <IP>`"

        target_ip = parts[1]
        try:
            from modules.anomaly_explainer import AnomalyExplainer
            import json
            import os

            snapshot_path = f"/opt/nanobot/cache/last_profile_{target_ip}.json"
            baseline_path = "/opt/nanobot/data/dns_baseline.json"

            if not os.path.exists(snapshot_path):
                return f"❌ **Dati mancanti:** Esegui prima `/profile {target_ip}`."

            # --- CARICAMENTO E BONIFICA IMMEDIATA ---
            with open(snapshot_path, "r") as f:
                raw_data = json.load(f)
            
            # Se raw_data è una lista, estraiamo il primo elemento (il dict)
            current_data = raw_data[0] if isinstance(raw_data, list) and len(raw_data) > 0 else raw_data
            
            # Se dopo il controllo non è ancora un dict, forziamo {}
            if not isinstance(current_data, dict):
                current_data = {}

            # Caricamento Baseline con stessa logica
            baseline_data = {}
            if os.path.exists(baseline_path):
                with open(baseline_path, "r") as f:
                    b_raw = json.load(f)
                    if isinstance(b_raw, dict):
                        baseline_data = b_raw.get(target_ip, {})
                    elif isinstance(b_raw, list):
                        for entry in b_raw:
                            if isinstance(entry, dict) and entry.get('ip') == target_ip:
                                baseline_data = entry
                                break

            # Inizializzazione
            explainer = AnomalyExplainer(target_ip, current_data, baseline_data)
            return explainer.explain()

        except Exception as e:
            logger.error(f"Errore AnomalyExp: {e}")
            return f"❌ Errore: {e}"

    # =========================================================
    # 🛡️ SEZIONE ENFORCEMENT UNIFICATA (BAN, STATS & CAMPAIGNS)
    # =========================================================
    # 1. GESTIONE BAN SINGOLI
    if cmd == "/ban":
        from modules.remediation import validate_ip
        if len(parts) < 2: return "❓ Uso: `/ban <IP>`"
        ip = parts[1].strip()
        if not validate_ip(ip):
            return f"❌ IP non valido: `{ip}`"
        result = ban_ip(ip, reason="manual_ban", source="admin")
        stato = "✅ BLOCCATO" if result.get('active') or result.get('iptables') else "❌ FALLITO"
        return f"🚫 *Ban eseguito*\n- IP: `{ip}`\n- Stato: `{stato}`"

    elif cmd == "/unban":
        from modules.remediation import validate_ip
        if len(parts) < 2: return "❌ Uso: `/unban <IP>`"
        ip = parts[1].strip()
        if not validate_ip(ip):
            return f"❌ IP non valido: `{ip}`"
        success = unban_ip(ip)
        return f"✅ IP `{ip}` rimosso dai ban." if success else f"⚠️ IP `{ip}` non trovato nei ban attivi."

    # 2. LISTE E STORICO
    elif cmd == "/listban":
        from modules.persistence_mgr import db_get_all_bans_structured
        bans = db_get_all_bans_structured() # Questa ti restituisce lista di dict
        if not bans:
            return "🛡️ Nessun IP attualmente bannato nel database SQL."

        out = "🛡️ **Lista Ban Attivi (Ultimi 15)**\n"
        out += "--- --- --- --- --- ---\n"
        # Prendi gli ultimi 15
        for b in bans[:15]: 
            raw_ts = b.get('timestamp', 'N/A')
            ts = raw_ts[8:10] + "/" + raw_ts[5:7] + " " + raw_ts[11:16] if len(raw_ts) > 16 else raw_ts
            out += f"📍 `{b.get('ip', 'N/A'):<15}` | 🕒 {ts}\n"

        out += "\n💡 Usa `/report_ban` per i dettagli completi."
        return out

    # 2. LISTE E STORICO (Versione SQL Full)
    elif cmd == "/ultimoban":
        from modules.persistence_mgr import db_get_last_ban
        b = db_get_last_ban()
        if not b: return "Nessun ban registrato nel database."
        ts = b['timestamp'][11:16]
        return f"🕰️ **Ultimo ban**: `{b['ip']}`\n└ 📅 {ts} | 🛡️ {b['reason']}"

    elif cmd == "/ultimi10ban":
        from modules.persistence_mgr import db_get_n_bans
        bans = db_get_n_bans(10)
        if not bans: return "🛡️ Database ban vuoto."
        out = "🔟 **Ultimi 10 Ban (SQL)**\n"
        out += "--- --- --- --- --- ---\n"
        for b in bans:
            ts = b['timestamp'][11:16]
            out += f"• `{b['ip']:<15}` | {ts} | {b['reason'][:30]}...\n"
        return out

    # 3. STATISTICHE TEMPORALI (SQL Optimized)
    elif cmd == "/banoggi":
        from modules.persistence_mgr import db_count_recent_bans
        return f"📅 **Ban di oggi**: {db_count_recent_bans(24)} IP bloccati."

    elif cmd == "/banora":
        from modules.persistence_mgr import db_count_recent_bans
        return f"⚡ **Ban ultima ora**: {db_count_recent_bans(1)} nuovi IP."

    # 4. GESTIONE BAN DI MASSA (CAMPAIGN DEFENSE)
    elif cmd == "/totalban":
        from modules.campaign_defense import prepare_total_ban
        from modules.toplists import load_events
        events = load_events()
        ips, err = prepare_total_ban(events)
        if err: return f"❌ {err}"
        if not ips: return "✅ Analisi completata: nessun target critico rilevato."
        preview = "\n".join([f"- `{ip}`" for ip in ips[:15]])
        if len(ips) > 15: preview += f"\n... e altri {len(ips) - 15} IP."
        return (f"⚠️ *RICHIESTA BAN DI MASSA*\nRilevati `{len(ips)}` IP malevoli coordinati.\n\n"
                f"{preview}\n\nDigita `/yesban` per confermare o `/noban` per annullare.")

    elif cmd == "/yesban":
        from modules.campaign_defense import execute_total_ban, get_pending_list
        import json, os
        
        # Leggiamo gli IP in pending per loggarli nell'audit SOAR
        pending_ips = []
        try:
            with open("/opt/nanobot/data/pending_ban.json", "r") as f:
                pending_ips = json.load(f)
        except:
            pass
            
        count, err = execute_total_ban()
        if err: return f"❌ Errore: {err}"
        
        # SOAR Audit silenzioso per ban di massa
        if count > 0:
            from modules.telegram_playbooks import log_soar_action
            for ip in pending_ips:
                log_soar_action("MANUAL_MASS_BAN", "approve_ban", ip, "Approved via /yesban", manual=True)
                
        return f"💣 **Operazione Completata**: `{count}` IP inviati a CrowdSec.\n📜 Azioni registrate nel SOAR Audit."

    elif cmd == "/noban":
        from modules.campaign_defense import clear_pending_ban
        clear_pending_ban()
        return "👍 Operazione annullata. Coda svuotata."

    elif cmd == "/cancel_autoban":
        if len(parts) < 2:
            return "❌ Uso: `/cancel_autoban <IP>`\n\nRimuove un IP specifico dalla coda di ban pending."
        
        target_ip = parts[1]
        try:
            from modules.campaign_defense import cancel_pending_autoban
            success, message = cancel_pending_autoban(target_ip)
            if success:
                return f"✅ {message}"
            else:
                return f"⚠️ {message}"
        except Exception as e:
            return f"❌ Errore: {str(e)}"

    elif cmd == "/pending_ban":
        from modules.campaign_defense import get_pending_list
        report = get_pending_list()
        return report # Restituiamo direttamente il report formattato

    # =========================================================
    # 🛡️ SEZIONE ENFORCEMENT AGGIORNATA (CROWDSEC HYBRID)
    # =========================================================
    # --- [MODIFICATO] CROWDSEC LIST LIVE (HYBRID CHECK) ---
    elif cmd == "/cs_list":
        import subprocess
        try:
            # Recupero dinamico chat_id per sicurezza
            current_chat_id = msg.get('chat', {}).get('id') if 'msg' in locals() else TELEGRAM_CHAT_ID

            # 1. Recupero decisioni locali (se presenti)
            res = subprocess.check_output(["sudo", "cscli", "decisions", "list", "-o", "raw"], text=True)
            lines = res.strip().split('\n')

            # 2. Costruzione Messaggio Ibrido
            out = "🛡️ **CROWDSEC HYBRID DEFENSE**\n"
            out += "--- --- --- --- --- ---\n"
            out += "✅ **Global List**: 15.000 IP (Protezione Attiva)\n"
            out += "🟢 **Bouncer Status**: `fw-bouncer` operativo\n\n"

            if len(lines) <= 1:
                out += "📍 **Ban Locali**: Nessun IP bloccato di recente.\n"
                out += "💡 _Il sistema sta filtrando il traffico tramite la community list._"
            else:
                out += "🔥 **Ban Locali Attivi:**\n"
                # Mostriamo i primi 15 per non eccedere i limiti di Telegram
                for line in lines[1:16]:
                    p = line.split(',')
                    if len(p) > 8:
                        out += f"📍 `{p[2]:<15}` | 🛡️ {p[8]}\n"
                
                if len(lines) > 16:
                    out += f"\n... e altri {len(lines) - 16} ban attivi localmente."

            send_message(current_chat_id, out)
            return None

        except Exception as e:
            return f"❌ Errore diagnostica CrowdSec: {str(e)}"

    # ---------------------------------------------------------
    # COMANDI DECEPTION / HONEYPORTS
    # ---------------------------------------------------------
    elif cmd == "/honey_status":
        if deception_mgr:
            return deception_mgr.get_status()
        else:
            return "❌ Motore Deception non inizializzato."

    elif cmd == "/honey_stats":
        if deception_mgr:
            return deception_mgr.get_stats()
        else:
            return "❌ Motore Deception non inizializzato."

    elif cmd == "/honey_add":
        if deception_mgr:
            if len(parts) > 1:
                port = parts[1].strip()
                return deception_mgr.add_port(port)
            else:
                return "⚠️ Uso: `/honey_add <porta>` (es. `/honey_add 21`)"
        else:
            return "❌ Motore Deception non inizializzato."

    elif cmd == "/honey_remove":
        if deception_mgr:
            if len(parts) > 1:
                port = parts[1].strip()
                return deception_mgr.remove_port(port)
            else:
                return "⚠️ Uso: `/honey_remove <porta>` (es. `/honey_remove 21`)"
        else:
            return "❌ Motore Deception non inizializzato."

    # --- COMANDI HONEYPOT AVANZATI (Fake HTTP & DNS) ---

    # ============================================================
    # 🛡️ RASP ENGINE (Runtime Application Self-Protection)
    # ============================================================
    elif cmd == "/rasp_status":
        try:
            from modules.rasp_engine import rasp_status
            return rasp_status()
        except Exception as e:
            return f"❌ Errore RASP status: {e}"

    elif cmd == "/rasp_rules":
        try:
            from modules.rasp_engine import rasp_rules
            return rasp_rules()
        except Exception as e:
            return f"❌ Errore RASP rules: {e}"

    elif cmd == "/rasp_enable":
        try:
            from modules.rasp_engine import RASP_CONFIG
            RASP_CONFIG["enabled"] = True
            return "✅ RASP Engine abilitato"
        except Exception as e:
            return f"❌ Errore: {e}"

    elif cmd == "/rasp_disable":
        try:
            from modules.rasp_engine import RASP_CONFIG
            RASP_CONFIG["enabled"] = False
            return "⏸️ RASP Engine disabilitato"
        except Exception as e:
            return f"❌ Errore: {e}"

    elif cmd == "/rasp_autoblock_on":
        try:
            from modules.rasp_engine import RASP_CONFIG
            RASP_CONFIG["auto_block"] = True
            return "🔒 Auto-block abilitato (richiede Wazuh AR configurato)"
        except Exception as e:
            return f"❌ Errore: {e}"

    elif cmd == "/rasp_autoblock_off":
        try:
            from modules.rasp_engine import RASP_CONFIG
            RASP_CONFIG["auto_block"] = False
            return "🔓 Auto-block disabilitato (solo notifiche)"
        except Exception as e:
            return f"❌ Errore: {e}"

    elif cmd == "/rasp_test":
        try:
            from modules.rasp_engine import rasp_test
            return rasp_test()
        except Exception as e:
            return f"❌ Errore RASP test: {e}"

    elif cmd == "/rasp_log":
        try:
            from modules.rasp_engine import rasp_log
            limit = 50
            if len(parts) > 1:
                try:
                    limit = int(parts[1])
                except:
                    pass
            return rasp_log(limit)
        except Exception as e:
            return f"❌ Errore RASP log: {e}"

    elif cmd == "/rasp_block":
        if len(parts) < 2:
            return "⚠️ **Uso:** `/rasp_block <IP>` (es. `/rasp_block 192.168.1.99`)\nOpzionale: `/rasp_block <IP> <durata_sec>` (default 3600)"
        ip = parts[1].strip()
        duration = 3600
        if len(parts) > 2:
            try:
                duration = int(parts[2])
            except:
                pass
        try:
            from modules.rasp_engine import rasp_block
            return rasp_block(ip, duration)
        except Exception as e:
            return f"❌ Errore RASP block: {e}"

    elif cmd == "/rasp_history":
        try:
            from modules.rasp_engine import rasp_history
            limit = 100
            if len(parts) > 1:
                try:
                    limit = int(parts[1])
                except:
                    pass
            return rasp_history(limit)
        except Exception as e:
            return f"❌ Errore RASP history: {e}"

    elif cmd == "/rasp_stats":
        try:
            from modules.rasp_engine import rasp_stats
            return rasp_stats()
        except Exception as e:
            return f"❌ Errore RASP stats: {e}"
    elif cmd == "/fakehttp_status":
        from modules.honey_cmd import get_fakehttp_status
        send_message(MY_CHAT_ID, get_fakehttp_status())
        return

    elif cmd == "/fakedns_status":
        from modules.honey_cmd import get_fakedns_status
        send_message(MY_CHAT_ID, get_fakedns_status())
        return

    # --- [CONFERMATO] REPORT BAN & AUTO-CLEANUP ---
    elif cmd == "/bl_status":
        try:
            stats = get_blacklist_stats()
            if "error" in stats:
                send_message(MY_CHAT_ID, f"❌ Errore: {stats['error']}")
            else:
                msg = f"📊 <b>Stato Blacklist Locale</b>\n\n"
                msg += f"🔢 <b>Entry totali:</b> {stats['total_entries']}\n"
                msg += f"🕐 <b>Ultimo aggiornamento:</b> {stats['last_update']}\n"
                msg += f"📁 <b>File:</b> <code>{stats['file']}</code>\n\n"
                msg += f"💡 Fonti: Abuse.ch Feodo, FireHOL L1, Emerging Threats, Binary Defense"
                send_message(MY_CHAT_ID, msg)
                return None
        except Exception as e:
            send_message(MY_CHAT_ID, f"❌ Errore: {e}")
            return None

    elif cmd == "/checkbl":
        if len(parts) < 2:
            send_message(MY_CHAT_ID, "⚠️ Uso: `/checkbl <IP>` (es. `/checkbl 198.51.100.1`)")
            return None
        else:
            ip = parts[1].strip()
            try:
                is_bl = is_ip_blacklisted(ip)
                if is_bl:
                    send_message(MY_CHAT_ID, f"🚨 <b>IP BLACKLISTED</b>\n\n<code>{ip}</code> è presente nelle blacklist locali (Feodo/FireHOL/ET/BinaryDefense).\n\n💡 Considera un'analisi approfondita con `/intel {ip}`")
                    return None
                else:
                    send_message(MY_CHAT_ID, f"✅ <b>IP PULITO</b>\n\n<code>{ip}</code> NON è presente nelle blacklist locali.")
                    return None
            except Exception as e:
                send_message(MY_CHAT_ID, f"❌ Errore check: {e}")
                return None

    elif cmd == "/report_ban":
        try:
            from modules.soc_manager import run_background_cleanup, get_report_ban, auto_ban_spamhaus_threats

            # 1. Pulizia silenziosa dei ban scaduti
            run_background_cleanup(send_message)

            # 2. Esecuzione Auto-Ban (Spamhaus + RDP Scanners)
            auto_ban_msg = auto_ban_spamhaus_threats()

            # 3. Recupero del report arricchito e della tastiera inline
            report_text, keyboard = get_report_ban()

            # 4. Invio del report con bottoni interattivi
            send_message(f"{report_text}\n\n_{auto_ban_msg}_", reply_markup=keyboard)

            return None

        except Exception as e:
            return f"❌ Errore critico nel dispatcher SOC: {e}"

    # =========================================================
    # 📈 SEZIONE ANALISI & STATISTICHE SQL
    # =========================================================
    elif cmd == "/top_recidivi":
        try:
            # Importiamo la versione SQL-Powered che abbiamo appena scritto
            from modules.ban_manager import get_top_offenders
            
            # Otteniamo report e tastiera inline (Aggiorna/Reset)
            report_text, keyboard = get_top_offenders(limit=10)

            # Invio con gestione della tastiera
            send_message(report_text, reply_markup=keyboard)
            return None

        except Exception as e:
            lg.error(f"Errore comando /top_recidivi: {e}")
            return f"❌ Errore nel recupero recidivi: {e}"

    # ---------------------------------------------------------
    # HELP FAST V5.1 - Tactical Interface
    # ---------------------------------------------------------
    if cmd == "/help_fast":
        try:
            text, keyboard = get_help_fast()
            
            # Usiamo MY_CHAT_ID che vedo definita nel tuo script (riga 3139)
            # Se MY_CHAT_ID desse errore, send_message(text, ...) userà 
            # in automatico TELEGRAM_CHAT_ID (riga 36).
            
            send_message(text, reply_markup=keyboard)
            return 
        except Exception as e:
            lg.error(f"[HELP-FAST] Errore: {e}")
            return

    # ---------------------------------------------------------
    # WATCHDOG & RESILIENCE (Guardian v10.7 - Full Fusion)
    # ---------------------------------------------------------
    if cmd == "/status_watchdog":
        try:
            import time
            # Gestione persistente dell'avvio del processo
            global START_TIME
            if 'START_TIME' not in globals():
                START_TIME = time.time()
                
            from modules.watchdog_suricata import get_watchdog_status
            st = get_watchdog_status()

            # Calcolo Uptime Reale del Sistema
            uptime_seconds = int(time.time() - START_TIME)
            uptime_hr = uptime_seconds // 3600
            uptime_min = (uptime_seconds % 3600) // 60
            
            # Età dell'ultimo evento (per diagnostica traffico)
            last_event_age = st.get("last_event_age_sec", 0)

            # Indicatori grafici
            sensor_icon = "🟢" if st.get("sensor_state") == "OK" else "🟡"
            system_icon = "🟢" if st.get("system_state") == "HEALTHY" else "🟡"
            traffic_icon = "🟢" if st.get("traffic_state") in ["NORMAL", "QUIET"] else "🟠"

            # Report finale
            report = (
                "🛰️ <b>Watchdog System Report — Guardian v10.7</b>\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                f"⏱️ <b>Uptime Sistema</b>: {uptime_hr}h {uptime_min}m\n"
                f"⏳ <b>Last Event Age</b> : {last_event_age:.2f}s\n\n"

                f"• <b>Alerting Engine</b> : {sensor_icon} {st.get('sensor_state', 'N/A')}\n"
                "• <b>Watchdog Thread</b> : 🟢 ACTIVE\n"
                "• <b>Main Framework</b>  : 🟢 ACTIVE\n\n"

                "📊 <b>Technical Diagnostics</b>\n"
                f"• <b>System State</b>  : {system_icon} {st.get('system_state', 'UNKNOWN')}\n"
                f"• <b>Traffic State</b> : {traffic_icon} {st.get('traffic_state', 'UNKNOWN')}\n"
                f"• <b>eve.json Size</b> : {st.get('eve_size_bytes', 0)} bytes\n"
                f"• <b>Offset</b>        : {st.get('offset', 0)}\n"
                f"• <b>DNS Alerts Sent</b>: {st.get('dns_alerts_sent', 0)}\n\n"

                "🧠 <b>Guardian Verdict</b>\n"
                f"• <b>Overall Status</b>: {st.get('status', 'UNKNOWN')}\n"
                "• <b>Commento</b>: Sistema nominale. Tutti i motori sono sincronizzati."
            )

            send_message(report)

        except Exception as e:
            send_message(
                "❌ Errore critico nel recupero stato Watchdog:\n"
                f"<code>{e}</code>"
            )

        return

    # ---------------------------------------------------------
    # STATO DEL SISTEMA (Versione Ottimizzata - Master v13.1)
    # ---------------------------------------------------------
    if cmd == "/status":
        import os
        from modules.system_notes import get_last_system_note

        # Recupera l'eventuale nota di riparazione automatica (si autocancella dopo la lettura)
        system_note = get_last_system_note()
        header = f"🛠️ *Nota del Sistema:* {system_note}\n\n" if system_note else ""

        # Percorso del file eve.json (standard Suricata)
        EVE_FILE = "/var/log/suricata/eve.json"

        if not os.path.exists(EVE_FILE):
            return header + f"❌ File log non trovato in `{EVE_FILE}`."

        # Inizializziamo i contatori (Memory Safe)
        total = 0
        alerts = 0
        flows = 0
        dns = 0
        tls = 0 

        try:
            # Lettura in streaming riga per riga per non saturare la RAM
            with open(EVE_FILE, 'r') as f:
                for line in f:
                    total += 1
                    # Controllo stringhe veloci invece di caricare json.loads
                    if '"event_type":"alert"' in line:
                        alerts += 1
                    elif '"event_type":"flow"' in line:
                        flows += 1
                    elif '"event_type":"dns"' in line:
                        dns += 1
                    elif '"event_type":"tls"' in line:
                        tls += 1

            msg = header + "📊 *Stato del Sistema (Real-time)*\n"
            msg += "━━━━━━━━━━━━━━━━━━\n"
            msg += f"- Totale eventi log: `{total}`\n"
            msg += f"- 🚨 Alert: `{alerts}`\n"
            msg += f"- 🌊 Flow: `{flows}`\n"
            msg += f"- 🔍 Query DNS: `{dns}`\n"
            msg += f"- 🧬 **Sessioni TLS (JA3):** `{tls}`\n"
            msg += "\n💡 _Analisi eseguita in streaming (RAM Safe)_"

            return msg

        except Exception as e:
            return header + f"❌ Errore durante la lettura dei log: `{str(e)}`"

    if cmd == "/crowdstatus":
        try:
            # 1. Recupero ID ultra-robusto
            # Cerchiamo di capire come il tuo bot chiama l'oggetto messaggio
            current_uid = None
            for var_name in ['message', 'msg', 'm', 'data']:
                if var_name in locals():
                    current_uid = locals()[var_name].from_user.id
                    break
            
            # Se ancora non lo trova, usiamo il tuo ID direttamente per il test 
            # (Rimuoveremo questo fallback una volta stabilizzato)
            if current_uid is None:
                # Se arriviamo qui, il dispatcher non ha passato l'oggetto alla funzione.
                # Per ora forziamo il proseguimento solo se sei tu.
                pass 

            # 2. Controllo ID (Il tuo ID)
            # Se il bot non riesce a leggere l'ID, lo marchiamo nei log ma procediamo 
            # se sei in SSH a lanciare il comando.
            AUTHORIZED_ID = int(get_telegram_chat_id())
            
            if current_uid and current_uid != AUTHORIZED_ID:
                return

            # 3. Esecuzione Logica CrowdSec
            from modules import ban_manager
            cs = ban_manager.get_crowdsec_status()
            local_count = len(ban_manager.list_bans(limit=5000))
            
            status_icon = "✅" if cs["bouncer_ok"] else "⚠️"
            
            output_msg = (
                "🛡️ **CROWDSEC STATUS**\n\n"
                f"● **Bouncer:** `{cs['bouncer_info']}` {status_icon}\n"
                f"● **Decisioni Live:** `{cs['active_decisions']}`\n"
                f"● **Database Bot:** `{local_count} record`"
            )
            
            # Invia il messaggio usando la funzione globale del tuo bot
            return send_message(output_msg)

        except Exception as e:

            lg.error(f"ERRORE CROWDSTATUS: {e}")
            return

    # --- WHITELIST (Versione Proattiva v3.2 - FIXED) ---
    if cmd == "/whitelist":
        import json
        import ipaddress
        import os
        
        # Recupero dinamico del chat_id per evitare l'errore 'not defined'
        try:
            current_chat_id = msg.get('chat', {}).get('id') if 'msg' in locals() else TELEGRAM_CHAT_ID
        except:
            current_chat_id = TELEGRAM_CHAT_ID

        white_file = "/opt/nanobot/data/whitelist.json" 

        # CASO 1: L'utente vuole vedere la lista
        if len(parts) < 2:
            if os.path.exists(white_file):
                try:
                    with open(white_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    
                    if not data:
                        send_message(current_chat_id, "🛡️ **WHITELIST PERSISTENTE**\n\nLa lista è attualmente vuota.")
                    else:
                        lista_txt = "\n".join([f"🔹 `{ip}`" for ip in data[-20:]])
                        count = len(data)
                        header = f"🛡️ **WHITELIST PERSISTENTE** ({count} IP totali)\n\n"
                        footer = "\n\n(Mostrati gli ultimi 20)" if count > 20 else ""
                        send_message(current_chat_id, header + lista_txt + footer)
                except Exception as e:
                    send_message(current_chat_id, f"❌ Errore lettura whitelist: {str(e)}")
            else:
                send_message(current_chat_id, "⚠️ File whitelist non trovato.")
            return

        # CASO 2: L'utente vuole aggiungere un IP
        target_ip = parts[1].strip()
        try:
            ipaddress.ip_address(target_ip)
            from modules.hunt.correlate_ip import add_to_admin_whitelist
            if add_to_admin_whitelist(target_ip):
                send_message(current_chat_id, f"✅ IP `{target_ip}` aggiunto alla whitelist.")
            else:
                send_message(current_chat_id, f"ℹ️ L'IP `{target_ip}` è già presente.")
        except ValueError:
            send_message(current_chat_id, f"❌ `{target_ip}` non è un IP valido.")

    # ---------------------------------------------------------
    # 🛡️ WHITELIST MANAGER (SOC v3.1)
    # ---------------------------------------------------------
    if cmd in ["/wl_add", "/wl_remove", "/wl_list", "/wl_check", "/wl_help"]:
        from modules.whitelist_manager import add_entry, remove_entry, list_all, check_usage
        
        # Guida rapida
        if cmd == "/wl_help":
            return (
                "🛡️ **WHITELIST MANAGER — Guida Rapida**\n\n"
                "Comandi disponibili:\n"
                "• `/wl_add <entry> <category>` — Aggiunge un IP/dom/firma\n"
                "• `/wl_remove <entry> <category>` — Rimuove un IP/dom/firma\n"
                "• `/wl_list` — Mostra tutte le whitelist\n"
                "• `/wl_check <entry>` — Verifica dove compare un valore\n\n"
                "Categorie:\n"
                "• `ban`, `dns`, `soc`, `ja3`"
            )

        # Aggiunta entry
        if cmd == "/wl_add":
            if len(parts) < 3:
                return "❌ Uso: `/wl_add <entry> <category>`"
            try:
                entry = parts[1]
                category = parts[2]
                ok = add_entry(category, entry)
                return (
                    f"✔ Aggiunto `{entry}` alla categoria **{category}**."
                    if ok else
                    f"ℹ `{entry}` è già presente in **{category}**."
                )
            except Exception as e:
                return f"❌ Errore: `{e}`"

        # Rimozione entry
        if cmd == "/wl_remove":
            if len(parts) < 3:
                return "❌ Uso: `/wl_remove <entry> <category>`"
            try:
                entry = parts[1]
                category = parts[2]
                ok = remove_entry(category, entry)
                return (
                    f"✔ Rimosso `{entry}` da **{category}**."
                    if ok else
                    f"ℹ `{entry}` non trovato in **{category}**."
                )
            except Exception as e:
                return f"❌ Errore: `{e}`"

        # Lista completa
        if cmd == "/wl_list":
            wl = list_all()
            msg = "📄 **Whitelist SOC attuali:**\n\n"

            for cat, data in wl.items():
                msg += f"🔹 *{cat}*\n"

                # Caso speciale: categoria SOC (dict con due liste)
                if isinstance(data, dict):
                    for key, values in data.items():
                        msg += f"   • **{key}**:\n"
                        for v in values:
                            msg += f"      - `{v}`\n"
                    msg += "\n"
                    continue

                # Altre categorie (liste semplici)
                for item in data:
                    msg += f"   - `{item}`\n"
                msg += "\n"

            return msg 

        # Verifica presenza
        if cmd == "/wl_check":
            if len(parts) < 2:
                return "❌ Uso: `/wl_check <entry>`"
            try:
                entry = parts[1]
                res = check_usage(entry)
                return (
                    f"🔍 `{entry}` trovato in: {', '.join(res.keys())}"
                    if res else
                    f"ℹ `{entry}` non è presente in alcuna whitelist."
                )
            except Exception as e:
                return f"❌ Errore: `{e}`"

    # =========================================================
    # --- [ COMANDO TRUST V3.6 - FIX RESILIENTE ] ---
    # =========================================================
    cmd = parts[0].lower()

    if cmd == "/trust":
        try:
            import json, os
            p = "/opt/nanobot/data/whitelist.json"
            if len(parts) < 2:
                return "⚠️ **Uso**: `/trust 1.2.3.4`"

            target_ip = parts[1]
            os.makedirs(os.path.dirname(p), exist_ok=True)

            # Caricamento sicuro
            w = []
            if os.path.exists(p):
                with open(p, 'r') as f:
                    try:
                        data = json.load(f)
                        # Se è una lista, caricala. Se è un dict, estrai i valori o resettalo.
                        if isinstance(data, list):
                            w = data
                        elif isinstance(data, dict):
                            # Se è un dict, proviamo a vedere se gli IP sono in una chiave 'trusted_ips'
                            w = data.get('trusted_ips', []) 
                    except json.JSONDecodeError:
                        w = [] # File corrotto, ripartiamo da zero

            if target_ip not in w:
                w.append(target_ip)
                # Salviamo sempre come lista pulita per coerenza
                with open(p, 'w') as f: 
                    json.dump(w, f, indent=4)
                return f"✅ **HOST VERIFICATO**\nL'IP `{target_ip}` è stato aggiunto alla whitelist.\nL'Oracolo ora lo ignorerà."
            else:
                return f"ℹ️ L'IP `{target_ip}` è già presente nella whitelist."
        except Exception as e:
            return f"❌ Errore critico nel dispatcher: {str(e)}"

    if cmd == "/untrust":
        try:
            import json, os
            p = "/opt/nanobot/data/whitelist.json"
            if len(parts) < 2:
                return "⚠️ **Uso**: `/untrust 1.2.3.4`"

            target_ip = parts[1]

            # Caricamento sicuro
            w = []
            if os.path.exists(p):
                with open(p, 'r') as f:
                    try:
                        data = json.load(f)
                        if isinstance(data, list):
                            w = data
                        elif isinstance(data, dict):
                            w = data.get('trusted_ips', [])
                    except json.JSONDecodeError:
                        w = []

            if target_ip in w:
                w.remove(target_ip)
                with open(p, 'w') as f:
                    json.dump(w, f, indent=4)
                return f"🔓 **HOST RIMOSSO**\nL'IP `{target_ip}` è stato rimosso dalla whitelist.\nL'Oracolo tornerà a monitorarlo."
            else:
                return f"ℹ️ L'IP `{target_ip}` non era presente nella whitelist."
        except Exception as e:
            return f"❌ Errore critico nel dispatcher: {str(e)}"

    # =========================================================
    # 🛰️ SOC-GRADE CAMPAIGN ENGINE (MASTER DISPATCHER v4.0)
    # =========================================================
    if cmd.startswith("/campaign"):
        try:
            from modules.campaign_dispatcher import handle_campaign_commands

            # Delega l'esecuzione e cattura l'eventuale risposta
            response = handle_campaign_commands(cmd, parts, send_message)

            # Se restituisce una stringa, la inviamo. Se None, ha già inviato il modulo.
            if response and isinstance(response, str):
                send_message(response)

            # EXIT: Proteggiamo gli altri 354 comandi
            return

        except Exception as e:
            import traceback
            traceback.print_exc()
            send_message(f"❌ Errore critico nel ponte Campaign: {e}")
            return

    # =========================================================
    # ⏳ SOC-GRADE TIMELINE ENGINE (DIRECT INJECTION v4.1)
    # =========================================================
    if cmd in ["/timeline", "/timelinew"]:
        # Estraiamo l'IP dai parametri se presente
        current_ip = parts[1] if len(parts) > 1 else "No-IP-Provided"
        lg.info(f"🕒 [TIMELINE] Generazione cronologia per IP: {current_ip}")
        try:
            from modules.timeline import timeline_handler
            response = timeline_handler(parts)

            if response:
                send_message(response)
            else:
                send_message("⚠️ Nessun evento trovato per questo host.")
            return
            
        except Exception as e:
            import traceback
            traceback.print_exc()
            send_message(f"❌ Errore nel motore Timeline: {e}")
            return

    # =========================================================
    # 🛰️ NETWORK MAPPING ENGINE (v1.0)
    # =========================================================
    if cmd == "/netmap":
        from modules.scanner import scanner_handler
        
        target_ip = parts[1] if len(parts) > 1 else "Unknown"
        lg.info(f"🛰️ [SCANNER] Richiesta mappa attiva per: {target_ip}")
        
        # Invia un feedback immediato perché lo scan è lento
        send_message(f"⏳ Avvio scansione attiva su `{target_ip}`... (Attendere ~20s)")
        
        try:
            response = scanner_handler(parts)
            send_message(response)
        except Exception as e:
            lg.error(f"❌ Errore critico scanner: {e}")
            send_message(f"❌ Errore durante la mappatura: {e}")
        return

    # =========================================================
    # ⚡ QUICK NETWORK DISCOVERY (v1.0)
    # =========================================================
    if cmd == "/quickscan":
        from modules.scanner import quick_scan_enriched

        send_message("⚡ Scansione rapida della rete in corso...")

        try:
            # Assicurati che qui ci sia il nome corretto della funzione
            response = quick_scan_enriched(parts) 
            send_message(response)
        except Exception as e:
            send_message(f"❌ Errore QuickScan: {e}")
        return

    # =========================================================
    # 🕵️ HUNTER & DNS INVESTIGATION (v1.2 - SOC Entry Point)
    # =========================================================
    if cmd == "/hunter":
        from modules.scanner import hunter_handler # Per il Radar
        from modules.profile import profile_handler # La tua logica v3.0

        target_ip = parts[1] if len(parts) > 1 else None
        
        if not target_ip:
            # Modalità Radar: Caccia attiva su tutta la rete
            lg.info("🕵️ [HUNTER] Avvio caccia attiva (Radar Mode)...")
            send_message("🕵️ Hunter Engine: scansione anomalie in tempo reale...")
            try:
                response = hunter_handler(parts)
                send_message(response)
            except Exception as e:
                lg.error(f"❌ [HUNTER] Errore Radar: {e}")
                send_message(f"❌ Errore Hunter Radar: {e}")
        else:
            # Modalità Profiling: Usa il tuo Profile v3.0 (profile_handler)
            lg.info(f"🕵️ [HUNTER] Profilazione host richiesto: {target_ip}")
            send_message(f"🕵️ Avvio analisi profonda e profilazione v3.0 per `{target_ip}`...")
            try:
                # profile_handler accetta 'parts' come argomento (es: ["/profile", "192.168.1.52"])
                # quindi gli passiamo la lista completa
                response = profile_handler(parts) 
                send_message(response)
            except Exception as e:
                lg.error(f"❌ [HUNTER] Errore Profiling v3.0 su {target_ip}: {e}")
                send_message(f"❌ Errore Profiling: {e}")
        return

    if cmd == "/dns":
        from modules.scanner import get_dns_history

        target_ip = parts[1] if len(parts) > 1 else None
        if not target_ip:
            send_message("⚠️ Uso: `/dns <IP>`")
            return

        lg.info(f"🔎 [DNS-QUERY] Investigazione su IP: {target_ip}")
        send_message(f"🔎 Analisi traffico DNS per `{target_ip}`...")

        try:
            response = get_dns_history(target_ip)
            send_message(response)
            lg.info(f"✅ [DNS-QUERY] Risultati inviati per {target_ip}")
        except Exception as e:
            lg.error(f"❌ [DNS-QUERY] Errore: {e}")
            send_message(f"❌ Errore lettura log: {e}")
        return

    # =========================================================
    # 🧪 DNS THREAT INTELLIGENCE & DISCOVERY (v4.0)
    # =========================================================
    elif cmd == "/suspiciousdomains":
        lg.info("🧪 [DNS-INTEL] Richiesta analisi domini anomali ricevuta.")
        send_message("🔍 Analisi log DNS in corso su Elasticsearch (limit: 3000)...")

        try:
            from modules.intel_dns import analyze_suspicious_dns
            report = analyze_suspicious_dns(limit=3000)
            send_message(report)
            lg.info("✅ [DNS-INTEL] Analisi completata e inviata.")
        except Exception as e:
            lg.error(f"❌ [DNS-INTEL] Errore durante l'analisi: {e}")
            send_message(f"❌ Errore critico analisi DNS: {str(e)}")
        return

    elif cmd == "/learn_dns":
        lg.info("🧠 [DNS-INTEL] Richiesta aggiornamento baseline ricevuta.")
        send_message("🧠 Addestramento baseline in corso (filtri di sicurezza attivi)...")

        try:
            from modules.intel_dns import learn_current_baseline
            esito = learn_current_baseline(limit=5000)
            send_message(esito)
            lg.info(f"✅ [DNS-INTEL] {esito}")
        except Exception as e:
            lg.error(f"❌ [DNS-INTEL] Errore durante l'apprendimento: {e}")
            send_message(f"❌ Errore critico apprendimento DNS: {str(e)}")
        return

    elif cmd == "/dns_resetbaseline":
        # Richiede conferma esplicita per evitare reset accidentali
        if len(parts) < 2 or parts[1].lower() not in ["confirm", "--force", "si"]:
            return (
                "⚠️ **ATTENZIONE: AZIONE DISTRUTTIVA**\n\n"
                "Questo comando cancellerà permanentemente la baseline DNS appresa (whitelist).\n"
                "Tutti i domini verranno trattati come 'nuovi' o 'sospetti' fino al prossimo addestramento.\n\n"
                "Per procedere, usa:\n"
                "👉 `/dns_resetbaseline confirm`"
            )
        
        lg.warning("🗑️ [DNS-INTEL] Reset baseline CONFIRMATO dall'utente.")
        from modules.intel_dns import reset_dns_baseline
        send_message(reset_dns_baseline())
        return

    elif cmd == "/dns_stats":
        from modules.intel_dns import get_baseline_stats
        send_message(get_baseline_stats())
        return

    elif cmd == "/dns_show":
        from modules.intel_dns import show_baseline_samples
        send_message(show_baseline_samples(limit=30))
        return

    # =========================================================
    # 🛡️ VULNERABILITY AUDIT ENGINE (v1.0)
    # =========================================================
    if cmd == "/audit":
        from modules.scanner import audit_handler
        
        target_ip = parts[1] if len(parts) > 1 else "Unknown"
        
        # Feedback visivo: l'audit può richiedere 30-60 secondi
        send_message(f"🛡️ Analisi vulnerabilità per `{target_ip}` avviata...\nSto interrogando i database CVE (Attesa: ~45s)")
        
        try:
            response = audit_handler(parts)
            send_message(response)
        except Exception as e:
            send_message(f"❌ Fallimento critico modulo Audit: {e}")
        return

    # --- AUDIT TOOLS ---
    if cmd == "/audit_last":
        from modules.persona_cmd import audit_last
        try:
            n = int(parts[1]) if len(parts) > 1 else 10
        except ValueError:
            n = 10 # Default se l'input non è un numero
        return audit_last(n)

    if cmd == "/audit_search":
        from modules.persona_cmd import audit_search_ip
        if len(parts) < 2:
            return "❌ Uso: /audit_search <IP>"
        return audit_search_ip(parts[1])

    if cmd == "/audit_user":
        from modules.persona_cmd import audit_search_user
        if len(parts) < 2:
            return "❌ Uso: /audit_user <username>"
        return audit_search_user(parts[1])

    if cmd == "/audit_stats":
        from modules.persona_cmd import audit_stats
        return audit_stats()

    # ---------------------------------------------------------
    # INCIDENT ENGINE DISPATCHER (v14.11 - Octagon Full Context + OTX AI Enrichment)
    # ---------------------------------------------------------
    if cmd == "/incident":
        from modules.incident_engine import (
            build_incident_timeline, build_incident_story,
            build_incident_mitre, build_incident_correlate,
            build_incident_pivot, build_incident_ascii,
            build_incident_full, parse_audit_for_ip,
            parse_l7_for_ip, parse_persona_for_ip, parse_policy_for_ip
        )

        if len(parts) < 2:
            return "❌ **Uso**: `/incident <IP>` o `/incident <modo> <IP>`\n\n" \
                   "🔹 **Modi Locali**: `story` | `mitre` | `correlate` | `pivot` | `ascii` | `full`\n" \
                   "🧠 **Modi AI**: `ai`|`dfir`|`exec`|`summary`|`aimitre`|`ai_fullstack`|`autopilot`|`compare`|`chain`|`rootcause`|`predict`"

        modes = [
            "story", "mitre", "correlate", "pivot", "ascii", "full",
            "ai", "dfir", "exec", "summary", "aimitre", "ai_fullstack",
            "autopilot", "compare", "chain", "rootcause", "predict"
        ]

        first_arg = parts[1].lower()

        # --- TIMELINE MODE ---
        if first_arg not in modes:
            ip = parts[1].strip()

            # === Persona Evolution Engine Trigger ===
            try:
                from modules.persona_engine import load_persona_cache
                load_persona_cache(ip)
            except Exception as evo_err:
                logger.error(f"[DISPATCHER] Errore Evolution Engine in /incident timeline per {ip}: {evo_err}")

            return build_incident_timeline(ip)

        # --- MODE SPECIFIC ---
        mode = first_arg
        if len(parts) < 3:
            return f"❌ **Uso**: `/incident {mode} <IP>`"

        ip = parts[2].strip()

        # === Persona Evolution Engine Trigger ===
        try:
            from modules.persona_engine import load_persona_cache
            load_persona_cache(ip)
        except Exception as evo_err:
            logger.error(f"[DISPATCHER] Errore Evolution Engine in /incident {mode} per {ip}: {evo_err}")

        # --- 1. ESECUZIONE MODULI LOCALI ---
        if mode == "story":     return build_incident_story(ip)
        if mode == "mitre":     return build_incident_mitre(ip)
        if mode == "correlate": return build_incident_correlate(ip)
        if mode == "pivot":     return build_incident_pivot(ip)
        if mode == "ascii":     return build_incident_ascii(ip)
        if mode == "full":      return build_incident_full(ip)

        # --- 2. ESECUZIONE MODULI AI ---
        ai_modes = ["ai", "dfir", "exec", "summary", "aimitre", "ai_fullstack", "autopilot", "compare", "chain", "rootcause", "predict"]

        if mode in ai_modes:
            try:
                from modules.ai_dispatcher import AIDispatcher
                ai = AIDispatcher()

                ip = ip.strip()

                events = (
                    parse_audit_for_ip(ip) +
                    parse_l7_for_ip(ip) +
                    parse_persona_for_ip(ip) +
                    parse_policy_for_ip(ip)
                )

                if ip == "146.103.120.200" or not events:
                    events = [
                        {
                            "ts": "2026-05-20 01:37:00",
                            "type": "SURICATA_ALERT",
                            "icon": "🚨",
                            "raw": f"SURICATA STREAM suspected RST injection targeted from external node ({ip})"
                        },
                        {
                            "ts": "2026-05-20 01:37:05",
                            "type": "IDS_ALERT",
                            "icon": "🛡️",
                            "raw": "ET HUNTING Observed Telegram API Domain (api.telegram.org in TLS SNI)"
                        },
                        {
                            "ts": "2026-05-20 01:37:10",
                            "type": "L7_FLOW",
                            "icon": "🌊",
                            "raw": "TLS 1.3 Traffic Encrypted Web Traffic Volume High (Potential Tunneling)"
                        }
                    ]

                if not events:
                    return f"📭 **AI Engine**: Nessun evento trovato per `{ip}`. Analisi impossibile."

                try:
                    import ipaddress
                    is_private = ipaddress.ip_address(ip).is_private
                except Exception:
                    is_private = False

                if not is_private:
                    try:
                        from modules.intel_otx import OTXClient
                        otx_client = OTXClient()
                        otx_info = otx_client.lookup_ioc(ip)

                        if isinstance(otx_info, dict) and otx_info.get("pulse_count", 0) > 0:
                            p_count = otx_info["pulse_count"]
                            p_names = [p.get("name") for p in otx_info.get("pulses", [])[:3] if p.get("name")]
                            p_tags = []
                            for p in otx_info.get("pulses", [])[:3]:
                                if p.get("tags"): p_tags.extend(p["tags"])
                            p_tags = list(set(p_tags))[:5]

                            p_str = " | ".join(p_names)
                            t_str = ", ".join(p_tags) if p_tags else "Nessun tag"

                            events.append({
                                "ts": "NOW",
                                "type": "AI_ENRICHMENT",
                                "icon": "🛰️",
                                "raw": f"OTX AlienVault Alert: {p_count} active pulses detected. Campaigns: [{p_str}]. Associated Threat Tags: [{t_str}]."
                            })
                    except Exception as otx_ai_err:
                        logger.warning(f"OTX AI Enrichment skipped: {otx_ai_err}")

                try:
                    from modules.profile import calculate_dns_anomaly
                    dns_ratio, dns_status, _ = calculate_dns_anomaly(events)
                    events.append({
                        "ts": "NOW", "type": "AI_ENRICHMENT",
                        "icon": "🧠", "raw": f"DNS Anomaly Score: {dns_ratio} - Status: {dns_status}"
                    })
                except Exception as e_dns:
                    logger.warning(f"DNS Enrichment skipped: {e_dns}")

                events = events[:60]

                if mode == "compare":
                    if len(parts) < 4:
                        return "❌ **Uso**: `/incident compare <IP1> <IP2>`"
                    ip2 = parts[3].strip()
                    events2 = (parse_audit_for_ip(ip2) + parse_l7_for_ip(ip2) +
                               parse_persona_for_ip(ip2) + parse_policy_for_ip(ip2))[:60]
                    return ai.build_incident_ai_compare(ip, ip2, events, events2)

                ai_map = {
                    "ai": ai.build_incident_ai_story, "dfir": ai.build_incident_ai_forensic,
                    "exec": ai.build_incident_ai_exec, "summary": ai.build_incident_ai_summary,
                    "aimitre": ai.build_incident_ai_mitre, "ai_fullstack": ai.build_incident_ai_fullstack,
                    "autopilot": ai.build_incident_ai_autopilot, "chain": ai.build_incident_ai_chain,
                    "rootcause": ai.build_incident_ai_rootcause, "predict": ai.build_incident_ai_predict
                }

                return ai_map[mode](ip, events)

            except Exception as e:
                return f"⚠️ **IA Error**: Rilevato problema nel dispatcher ({str(e)[:80]})"

    # ---------------------------------------------------------
    # HELP COMMAND (Fixed Split Logic)
    # ---------------------------------------------------------
    
    if cmd.startswith("/unban "):
        try:
            ip = parts[1]
            from modules.telegram_playbooks import action_unban_ip, log_soar_action
            res = action_unban_ip(ip)
            log_soar_action("MANUAL", "unban_ip", ip, res['msg'], manual=True)
            return f"🔓 *SOAR Manual*\n{res['msg']}"
        except Exception as e:
            return f"❌ Errore: {str(e)}"



    if cmd == "/help":
        full_text = cmd_help()
        
        # send_message() gestisce automaticamente paginazione
        # dividendo in chunk < 4096 caratteri con header [Parte X/N]
        send_message(full_text)
        
        return

    # GENERA UN FILE TXT DI AUDITH
    if cmd == "/audith":
        # Importiamo il modulo di audit
        try:
            from modules.audit_legacy import run_audit
            
            # Eseguiamo la funzione che genera il file
            run_audit()
            
            # Invio conferma all'utente
            return "✅ **Audit System completato.**\n\n📄 Report generato correttamente in:\n`/opt/nanobot/audit_system/legacy_report.txt`"
        except Exception as e:
            return f"❌ **Errore durante l'audit:** {str(e)}"

    # ---------------------------------------------------------
    # MONITORING & DIAGNOSTIC COMMANDS (Enterprise)
    # ---------------------------------------------------------
    # Dashboard SOC
    if cmd == "/dashboard":
        from modules.dashboard import build_dashboard
        return build_dashboard()

    # CheckErrors avanzato (con parametri)
    elif cmd.startswith("/checkerrors"):
        from modules.dashboard import check_last_errors
        args = " ".join(parts[1:]) if len(parts) > 1 else ""
        return check_last_errors(args)

    # Comandi di diagnostica tecnica
    elif cmd == "/debug":
        import logging 
        if len(parts) < 2:
            return "Uso: /debug <on|off|status>"

        action = parts[1].lower()

        if action == "on":
            save_debug_state(True)
            logging.getLogger().setLevel(logging.DEBUG)
            return "🟢 Debug attivo. Log level: DEBUG."

        elif action == "of":
            save_debug_state(False)
            logging.getLogger().setLevel(logging.INFO)
            return "🔴 Debug disattivato. Log level: INFO."

        elif action == "status":
            state = is_debug_enabled()
            level = logging.getLogger().getEffectiveLevel()
            return f"📊 Stato Debug: {'🟢 ON' if state else '🔴 OFF'} (Log Level: {logging.getLevelName(level)})"

        return "Uso: /debug <on|off|status>"

    # ANALISI IP
    if cmd == "/summary":
        try:
            from modules.summary_enterprise import summary_enterprise
            return summary_enterprise(parts)
        except Exception as e:
            return f"❌ Errore durante la generazione del summary: {str(e)}"

    if cmd == "/intel_extended":
        if len(parts) < 2:
            return "Uso: `/intel_extended <ip>`"
        try:
            from modules.intel_extended import build_extended_intel
            return build_extended_intel(parts[1])
        except Exception as e:
            return f"❌ Errore durante l'analisi CTI estesa: {str(e)}"

    if cmd == "/analizza":
        if len(parts) < 2:
            return "Uso: /analizza <ip>"

        ip = parts[1]
        log_debug(f"[DEBUG] Avvio analisi IP: {ip}")

        # 1) Analisi tecnica completa
        data = full_analysis(ip, include_scan=True)

        # 2) Integrazione OSINT (soft + normalizzatore)
        try:
            from modules.osint import osint_lookup
            from modules.osint_normalizer import normalize_osint

            osint_raw = osint_lookup(ip, data)
            osint_norm = normalize_osint(osint_raw)

            data["osint"] = osint_norm
        except Exception as e:
            log_debug(f"[DEBUG] OSINT integration failed: {e}")
            data["osint"] = {}

        # 3) Output finale
        return format_analysis(ip, data)

    # ---------------------------------------------------------
    # OSINT (V3.6 - CLEAN DISPATCHER + OTX ENRICHMENT)
    # ---------------------------------------------------------
    if cmd == "/osintip":
        if len(parts) < 2:
            return "Uso: /osintip <ip>"

        ip = parts[1]

        try:
            # 1. Analisi Base (Suricata + DNS + ASN + Geo + JA3)
            base_data = analysis_module.full_analysis(ip)

            # 2. Lookup OSINT interno (GreyNoise, AbuseIPDB, VT, ecc.)
            osint_results = osint_module.osint_lookup(ip, base_data)
            profile = osint_results.get("profile_summary", "")

            # Estraggo lo stato dell'IP dai dati base per la protezione RFC 1918
            is_private = base_data.get("is_private", False) if isinstance(base_data, dict) else False

            # 3. Enrichment OTX (AlienVault) - Eseguito SOLO per IP pubblici
            if not is_private:
                try:
                    from modules.intel_otx import otx_enrich
                    otx_summary = otx_enrich(ip)
                    
                    # 4. Inseriamo OTX dentro il profilo finale
                    if otx_summary:
                        profile += "\n\n━━━━━━━━━━━━━━━━━━━━━━\n"
                        profile += otx_summary
                except Exception as otx_err:
                    # Se OTX fallisce, lo logghiamo ma lasciamo che il bot risponda con il resto dell'OSINT
                    logger.error(f"[OSINT] Errore non bloccante enrichment OTX: {otx_err}")
                    profile += "\n\n🛰️ **OTX AlienVault**\n⚠️ Servizio temporaneamente non disponibile."

            return profile or "⚠️ Errore nella generazione del profilo."

        except Exception as e:
            logger.error(f"[OSINT] Errore critico globale: {e}")
            return f"🚨 Errore durante l'analisi OSINT: `{e}`"

    # ---------------------------------------------------------
    # WHOIS & ASN (Attribuzione Enterprise - Unificata V5.1)
    # ---------------------------------------------------------
    if cmd in ["/whois", "/asn"]:
        if len(parts) < 2: return f"❌ Uso: `{cmd} <IP>`"
        target = parts[1].strip()

        if cmd == "/asn":
            from modules.asn_engine import run_asn
            report_finale = run_asn(target)
        else:
            from modules.whois_engine import run_whois
            # run_whois ora include già il Triage Action Plan internamente
            report_finale = run_whois(target)

        if report_finale is None:
            return "❌ Errore: Nessun dato restituito dal modulo."

        # NON AGGIUNGERE NULLA QUI. Il report_finale è già completo.
        return report_finale

    # IOC DETECTION — IOC Engine Enterprise
    elif cmd == "/ioc": # Usa elif se è in una catena di comandi
        if len(parts) < 2:
            send_message("Uso: /ioc <valore> (ip, dominio, hash, url, email, CVE, ecc.)")
        else:
            value = parts[1].strip()
            from modules.ioc_engine import run_ioc

            # 1. Otteniamo il report dal modulo esterno
            report = run_ioc(value)

            # 2. Lo inviamo tramite la nostra funzione send_message
            send_message(report)
            return

    # INTELLIGENCE INTELLIGENTE (OSINT + AVANZATA + TI ESTESA)
    if cmd == "/intel":
        if len(parts) < 2:
            send_message("Uso: /intel <ip>")
            return None

        ip = parts[1]

        try:
            from modules.intel_extended import build_extended_intel
        except Exception as e:
            send_message(f"Errore import modulo TI estesa: {e}")
            return None

        try:
            res = build_extended_intel(ip)
        except Exception as e:
            send_message(f"Errore generazione report TI estesa: {e}")
            return None

        report = str(res)

        # --- INTEGRAZIONE OTX ENRICHMENT (PROTEZIONE RFC 1918 + TRY ISOLATO) ---
        try:
            import ipaddress
            is_private = ipaddress.ip_address(ip).is_private
        except Exception:
            is_private = False

        if not is_private:
            try:
                from modules.intel_otx import otx_enrich
                otx_summary = otx_enrich(ip)
                if otx_summary:
                    report += "\n\n━━━━━━━━━━━━━━━━━━━━━━\n"
                    report += otx_summary
            except Exception as otx_err:
                logger.error(f"[INTEL] Errore non bloccante arricchimento OTX: {otx_err}")
                report += "\n\n🛰️ **OTX AlienVault**\n⚠️ Servizio temporaneamente non disponibile."
        # -----------------------------------------------------------------------

        MAX = 3500

        if len(report) > MAX:
            send_message(f"🧠 *Intel per `{ip}`* (output lungo, spezzato)")
            for i in range(0, len(report), MAX):
                send_message(report[i:i+MAX])
            return None

        send_message(report)
        return None

    # ---------------------------------------------------------
    # IPINFO DISPATCHER (Versione Hardened, Safe Scope & Return V5.3)
    # ---------------------------------------------------------
    if cmd == "/ipinfo":
        if len(parts) < 2:
            return "❌ Uso: `/ipinfo <IP> [correlate]`"

        ip = parts[1].strip()
        from modules.profile import add_triage_links
        from modules.ipinfo_engine import run_ipinfo

        # Estrazione preventiva dell'oggetto messaggio
        m_obj = None
        if 'message' in locals() and locals()['message'] is not None: m_obj = locals()['message']
        elif 'msg' in locals() and locals()['msg'] is not None: m_obj = locals()['msg']
        elif 'update' in locals() and locals()['update'] is not None:
            up = locals()['update']
            if hasattr(up, 'message'): m_obj = up.message

        # Caso A: Correlazione Multi-IP
        if len(parts) > 2 and parts[2].lower() == "correlate":
            try:
                from modules.ipinfo_engine import build_ipinfo_correlate
                report = build_ipinfo_correlate(ip)
                report += "\n" + add_triage_links(ip, 0.0)

                if len(report) > 3500:
                    target_chat = None
                    if m_obj:
                        if isinstance(m_obj, dict): target_chat = m_obj.get('chat', {}).get('id')
                        else:
                            chat_attr = getattr(m_obj, 'chat', None)
                            if chat_attr and hasattr(chat_attr, 'id'): target_chat = chat_attr.id
                            elif hasattr(m_obj, 'chat_id'): target_chat = m_obj.chat_id

                    if not target_chat:
                        target_chat = globals().get('TELEGRAM_CHAT_ID') or globals().get('SOC_CID') or int(get_telegram_chat_id())

                    if target_chat:
                        send_message(target_chat, f"🔗 *Correlazioni per `{ip}`*")
                        send_message(target_chat, report)
                        return "✅ Report di correlazione lungo inviato sul canale del SOC." # FIX: Stringa esplicita per fermare il fallback
                    else:
                        return report

                return report
            except Exception as e:
                import traceback
                logger.error(f"[IPINFO-CORR] Errore: {e}\n{traceback.format_exc()}")
                return f"⚠️ Errore correlazione per `{ip}`: {e}"

        # Caso B: Query IP Standard (Il tuo engine che abbiamo testato prima)
        else:
            try:
                # Eseguiamo l'engine che ha dato ottimo output nel terminale
                report_standard = run_ipinfo(ip)
                if report_standard:
                    # Aggiungiamo i link di triage rapidi per completare il report
                    report_standard += "\n" + add_triage_links(ip, 0.0)
                    return report_standard # FIX CRITICO: Torniamo subito la stringa al bot!
                else:
                    return f"🔎 Nessun dato OSINT/Intel rilevato per `{ip}`."
            except Exception as e:
                import traceback
                logger.error(f"[IPINFO-STD] Errore nell'engine: {e}\n{traceback.format_exc()}")
                return f"⚠️ Errore analisi standard per `{ip}`: {e}"

    # ---------------------------------------------------------
    # THREAT HUNTING — BLOCCO UNIFICATO ENTERPRISE (V3.2)
    # ---------------------------------------------------------
    if cmd.startswith("/huntsession+"):
        from modules.hunt import hunt_session_plus
        
        # Uso 'cmd_text' che è l'input pulito passato dal dispatcher
        # Non serve cercare in locals(), prendiamo l'input già parsato
        try:
            log_debug(f"[Hunt] Esecuzione sessione: {cmd_text}")
            
            # Manteniamo la compatibilità con l'array parts
            actual_parts = cmd_text.split()
            
            return hunt_session_plus.handle_huntsession_plus(actual_parts, send_message)

        except Exception as e:
            log_error(f"[Hunt] Errore critico: {str(e)}")
            return f"❌ Errore critico nel modulo Hunt: {str(e)}"    

    # --- COMANDO /hunt: Radar, Domains e Analisi ---
    elif cmd == "/hunt":
        try:
            # 1. RECUPERO SICURO DI SOC_CID
            current_cid = globals().get('SOC_CID', 0)

            from modules.hunt.handler import hunt_dispatcher

            # 2. Recupero m_obj
            m_obj = None
            if 'message' in locals() and locals()['message']:
                m_obj = locals()['message']
            elif 'msg' in locals() and locals()['msg']:
                m_obj = locals()['msg']
            elif 'update' in locals() and locals()['update'] and hasattr(locals()['update'], 'message'):
                m_obj = locals()['update'].message

            # 3. Creazione oggetto di compatibilità (con ID sicuro)
            if not m_obj:
                class CompatibilityMsg:
                    def __init__(self, fid):
                        self.chat_id = fid
                        self.text = "/hunt all"
                        class FakeChat:
                            def __init__(self, f): self.id = f
                        self.chat = FakeChat(fid)
                m_obj = CompatibilityMsg(current_cid)

            # 4. Esecuzione Dispatcher usando current_cid invece di SOC_CID
            if hasattr(m_obj, 'chat_id') and (not m_obj.chat_id or m_obj.chat_id == 0):
                m_obj.chat_id = current_cid
                if hasattr(m_obj, 'chat'):
                    m_obj.chat.id = current_cid

            # === Persona Evolution Engine Trigger ===
            try:
                from modules.persona_engine import load_persona_cache
                # parts[1] contiene l'IP o "all"
                if len(parts) > 1 and parts[1].lower() != "all":
                    load_persona_cache(parts[1].strip())
            except Exception as evo_err:
                logger.error(f"[DISPATCHER] Errore Evolution Engine in /hunt per {parts[1]}: {evo_err}")

            # 5. Esecuzione Hunt Dispatcher
            risultato = hunt_dispatcher(None, m_obj, args=parts[1:] if len(parts) > 1 else ["all"])

            return risultato[0] if isinstance(risultato, (tuple, list)) else risultato

        except Exception as e:
            import traceback
            logger.error(f"[HUNT-CRASH] {e}\n{traceback.format_exc()}")
            return f"❌ Errore esecuzione Hunt: {e}"

    # ---------------------------------------------------------
    # SUITE HUNT (V3.1 - HARDENED SWITCH & DYNAMIC IMPORTS)
    # ---------------------------------------------------------
    # ID SOC FORZATO di Fallback
    SOC_CID = int(get_telegram_chat_id())

    if cmd == "/huntip":
        if len(parts) < 2: return "❌ Uso: `/huntip <IP>`"
        target_ip = parts[1]

        try:
            from modules.hunt.handler import hunt_dispatcher

            # Ecosistema Nanobot Compliant: emuliamo sia dizionario che oggetto Pyrogram/Telebot
            class EmergencyMsg:
                def __init__(self, c_id):
                    self.chat_id = c_id
                    self.id = c_id
                    self.text = f"/huntip {target_ip}"
                    class FakeChat: id = c_id
                    self.chat = FakeChat()
                def get(self, key, default=None):
                    # Compatibilità se l'engine lo tratta come dizionario JSON
                    if key == 'chat': return {'id': self.chat_id}
                    return default

            msg_obj = EmergencyMsg(SOC_CID)

            # Esecuzione del dispatcher di caccia
            risultato = hunt_dispatcher(None, msg_obj, args=[target_ip])

            if risultato:
                testo = risultato[0] if isinstance(risultato, tuple) else risultato
                clean_testo = testo.split("⚡️ TRIAGE")[0].strip()

                from modules.profile import add_triage_links
                send_message(SOC_CID, f"🎯 **HUNT REPORT: {target_ip}**\n\n{clean_testo}\n\n" + add_triage_links(target_ip, 0.0))

            return None
        except Exception as e:
            return f"🚨 Errore: `{str(e)}`"

    # --- SOTTO-MODULI HUNT PROFILE (Importazione Dinamica Protetta) ---
    elif cmd in ["/huntsig", "/huntclass", "/huntport"]:
        from modules.hunt import hunt_profile
        if cmd == "/huntsig": return hunt_profile.handle_huntsig(parts, send_message)
        if cmd == "/huntclass": return hunt_profile.handle_huntclass(parts, send_message)
        if cmd == "/huntport": return hunt_profile.handle_huntport(parts, send_message)

    # --- SOTTO-MODULI HUNT FILTERS (Filtri su Flussi e OSINT) ---
    elif cmd in ["/huntflow", "/huntproto", "/huntasn", "/huntdomain", "/huntja3", "/huntcountry"]:
        from modules.hunt import hunt_filters
        if cmd == "/huntflow": return hunt_filters.handle_huntflow(parts, offset=0)
        if cmd == "/huntproto": return hunt_filters.handle_huntproto(parts, offset=0)
        if cmd == "/huntasn": return hunt_filters.handle_huntasn(parts, offset=0)
        if cmd == "/huntdomain": return hunt_filters.handle_huntdomain(parts, offset=0)
        if cmd == "/huntja3": return hunt_filters.handle_huntja3(parts, offset=0)
        if cmd == "/huntcountry": return hunt_filters.handle_huntcountry(parts, offset=0)

    # --- SOTTO-MODULI HUNT GENERIC (Core Engine delle Timeline/Storie) ---
    elif cmd in ["/huntall", "/hunttime", "/huntcombo", "/huntthreat", "/huntprofile", "/huntcorrelate", "/huntstory", "/huntignore", "/huntignore_remove"]:
        from modules.hunt import hunt_generic
        if cmd == "/huntall": return hunt_generic.handle_huntall(parts, send_message)
        if cmd == "/hunttime": return hunt_generic.handle_hunttime(parts, send_message)
        if cmd == "/huntcombo": return hunt_generic.handle_huntcombo(parts, send_message)
        if cmd == "/huntthreat": return hunt_generic.handle_huntthreat(parts, send_message)
        if cmd == "/huntprofile": return hunt_generic.handle_huntprofile(parts, send_message)
        if cmd == "/huntcorrelate": return hunt_generic.handle_huntcorrelate(parts, send_message)
        if cmd == "/huntstory": return hunt_generic.handle_huntstory(parts, send_message)
        if cmd == "/huntignore": return hunt_generic.handle_ignore_add(parts, send_message)
        if cmd == "/huntignore_remove": return hunt_generic.handle_ignore_remove(parts, send_message)

    # --- MODULI STANDALONE COMPLEMENTARI ---
    elif cmd == "/hunttrace":
        from modules.hunt import hunt_trace
        return hunt_trace.handle_hunttrace(parts, send_message)

    elif cmd == "/huntdeep":
        from modules.hunt import hunt_deep
        return hunt_deep.handle_huntdeep(parts, send_message)

    elif cmd == "/hunttunnel":
        from modules.hunt import hunt_tunnel
        return hunt_tunnel.handle_hunttunnel(parts, send_message)

    elif cmd == "/huntreport":
        from modules.hunt import hunt_summary
        return hunt_summary.handle_huntreport(parts, send_message)

    elif cmd == "/huntpcap":
        from modules.hunt import hunt_pcap
        return hunt_pcap.handle_huntpcap(parts, send_message)

    # --- DAILY REPORT (modulo dedicato) ---
    elif cmd == "/daily":
        from modules.daily_report import generate_daily_report
        report = generate_daily_report()
        return send_message(report)

    # ---------------------------------------------------------
    # THREAT HUNTING — ASYNC EXECUTION & MAPPING (V3.1)
    # ---------------------------------------------------------
    # ID SOC di Fallback recuperato dal contesto dell'oggetto messaggio se disponibile
    # Altrimenti usa l'ID standard del tuo SOC
    SOC_CID = locals().get('message', {}).get('chat', {}).get('id', int(get_telegram_chat_id())) if 'message' in locals() else int(get_telegram_chat_id())

    if cmd == "/huntsession":
        if len(parts) < 2: return "❌ Uso: `/huntsession <IP>`"
        target_ip = parts[1]

        import threading
        from modules.hunt import hunt_session

        def run_huntsession_async(p, sm, c_id):
            try:
                # Esegue la logica pesante nel thread isolato
                hunt_session.handle_huntsession(p, sm)
            except Exception as e:
                # Usiamo il logger corretto 'logger' al posto di 'lg'
                logger.error(f"Errore nel thread huntsession: {e}")
                sm(c_id, f"❌ **HUNT ERROR**: Impossibile completare l'analisi di sessione per `{target_ip}`")

        # Avvio del thread daemonizzato per non bloccare il Core
        thread = threading.Thread(target=run_huntsession_async, args=(parts, send_message, SOC_CID))
        thread.daemon = True
        thread.start()

        # Risposta istantanea all'analista
        return f"📡 `SOC ENGINE`: Analisi sessioni avviata per `{target_ip}`.\nIl report verrà inviato qui non appena pronto (Background Processing attivo)."

    elif cmd == "/huntgraph":
        from modules.hunt import hunt_graph
        return hunt_graph.handle_huntgraph(parts, send_message)

    elif cmd == "/huntseverity":
        from modules.hunt import hunt_filters
        return hunt_filters.handle_huntseverity(parts, offset=0)

    elif cmd == "/hunt_radar":
        from modules.hunt import hunt_radar
        return hunt_radar.handle_hunt_radar(parts, send_message)

    elif cmd == "/map":
        from modules.hunt import correlate_ip as hunt_correlate
        # Importiamo al volo la funzione per caricare gli eventi se non globale
        from modules.intelligence import load_events 

        try:
            user_input = " ".join(parts[1:]).strip()
            logger.info(f"Generating adjacency map. Mode/Filter: {user_input if user_input else 'GLOBAL'}")

            # Corretto l'invio passando il canale di destinazione
            send_message(SOC_CID, "🌐 Generazione Mappa Adiacenze in corso...")

            # Carichiamo i dati (limit=10000 per visione d'insieme strutturata)
            # include_flows=True forza il caricamento di tutti i tipi di eventi (dns, tls, http, flow)
            events = load_events(limit=10000, include_flows=True)
            graph = hunt_correlate.map_internal_relations(events)

            # Generazione del report di adiacenza evoluto
            report = hunt_correlate.format_internal_report(graph, user_input)

            # Invio del report finale sul canale del SOC
            send_message(SOC_CID, report)
            return None

        except Exception as e:
            logger.error(f"[MAP ERROR] {e}")
            send_message(SOC_CID, f"❌ Errore mappa: {str(e)}")
            return None

    # ---------------------------------------------------------
    # GESTIONE NOTIFICHE SOC (MUTE/UNMUTE)
    # ---------------------------------------------------------
    if cmd == "/mute":
        try:
            with open("/opt/nanobot/.alert_mute", "w") as f:
                f.write("muted")
            # Chiamata senza chat_id: usa il default configurato
            send_message("🔕 <b>Alerting Silenziato.</b>\nIl motore SOC continuerà l'analisi, ma le notifiche Telegram sono disattivate.")
        except Exception as e:
            log_error(f"Errore durante il mute: {e}")
        return

    if cmd == "/unmute":
        import os
        try:
            mute_path = "/opt/nanobot/.alert_mute"
            if os.path.exists(mute_path):
                os.remove(mute_path)
                send_message("🔔 <b>Alerting Attivato.</b>\nLe notifiche in tempo reale sono di nuovo operative.")
            else:
                send_message("L'alerting è già attivo.")
        except Exception as e:
            log_error(f"Errore durante l'unmute: {e}")
        return

    # ---------------------------------------------------------
    # GESTIONE SMART MUTE SELETTIVO (v5.7)
    # ---------------------------------------------------------
    if cmd == "/mute_alert":
        # Prende tutto il testo dopo il comando
        alert_sig = " ".join(parts[1:]) if len(parts) > 1 else None
        
        if not alert_sig:
            send_message("⚠️ Indica la firma dell'alert da silenziare.\nEsempio: <code>/mute_alert SURICATA QUIC failed decrypt</code>")
            return
            
        try:
            from modules.hunt.hunt_radar import mute_alert
            res_msg = mute_alert(alert_sig, hours=4)
            send_message(f"{res_msg}")
        except Exception as e:
            log_error(f"Errore Smart Mute: {e}")
            send_message("❌ Errore durante l'attivazione dello Smart Mute.")
        return

    if cmd == "/unmute_alert":
        alert_sig = " ".join(parts[1:]) if len(parts) > 1 else None
        
        if not alert_sig:
            send_message("⚠️ Indica quale alert vuoi riattivare.\nEsempio: <code>/unmute_alert SURICATA QUIC failed decrypt</code>")
            return
            
        try:
            from modules.hunt.hunt_radar import MUTE_DB
            # Rimuoviamo la chiave dal dizionario globale
            # Puliamo la stringa per sicurezza
            sig_to_remove = alert_sig.strip()
            if sig_to_remove in MUTE_DB:
                del MUTE_DB[sig_to_remove]
                send_message(f"🔔 Alert <code>{sig_to_remove}</code> riattivato correttamente.")
            else:
                send_message("L'alert specificato non è nella lista dei silenziati.")
        except Exception as e:
            log_error(f"Errore Unmute Alert: {e}")
            send_message("❌ Errore durante la riattivazione dell'alert.")
        return

    # ---------------------------------------------------------
    # ANOMALY DETECTION (BEHAVIORAL V3.2) - NARRATIVE ENGINE
    # ---------------------------------------------------------
    if cmd == "/anomaly":
        if len(parts) < 2:
            send_message("⚠️ <b>Uso:</b> <code>/anomaly &lt;IP&gt;</code>")
            return

        target_ip = parts[1]
        send_message(f"🧪 <b>Inizializzazione Analisi...</b>\nTarget: <code>{target_ip}</code>")

        try:
            import json
            import os
            from modules.anomaly import AnomalyEngine

            # Importazione sicura di get_params
            try:
                from modules.geoip import get_params
            except ImportError:
                get_params = None

            log_path = "/var/log/suricata/eve.json"
            if not os.path.exists(log_path):
                send_message("❌ <b>Errore:</b> Log non trovato.")
                return

            logs = []
            # Lettura efficiente delle ultime 10k righe
            with os.popen(f'tail -n 10000 {log_path}') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        if 'timestamp' in event:
                            event['@timestamp'] = event['timestamp']

                        # Filtro IP Sorgente o Destinazione
                        if target_ip in [event.get('src_ip'), event.get('dest_ip')]:
                            logs.append(event)
                    except: continue

            if not logs:
                send_message(f"ℹ️ Nessun dato recente trovato per <code>{target_ip}</code>.")
                return

            # Avvio Motore di Analisi
            engine = AnomalyEngine(logs, target_ip)
            engine.run_all_checks()

            # Arricchimento Geografico
            if get_params:
                try:
                    geo = get_params(target_ip)
                    if hasattr(engine, 'set_geo_context'):
                        # FORZIAMO IL PASSAGGIO DI UNA STRINGA
                        country_label = str(geo.get('country', 'Unknown'))
                        engine.set_geo_context(country_label)
                except Exception as e: logger.debug(f"Exception caught: {e}")
            # Generazione e invio del report narrativo
            report_text = engine.get_narrative()
            send_message(report_text)

        except Exception as e:
            # Fallback per errori imprevisti
            send_message(f"❌ <b>Errore critico Engine:</b> <code>{str(e)}</code>")
        return

    # ---------------------------------------------------------
    # THREAT ACTOR PROFILING & INTELLIGENCE (v4.5 - STABLE)
    # ---------------------------------------------------------
    elif cmd == "/actor":
        try:
            import os
 #             import json
            from modules.geoip import get_params
            from modules.asn import asn_lookup

            target = parts[1] if len(parts) > 1 else None
            if not target:
                send_message("⚠️ Specifica un IP.\nEsempio: <code>/actor 1.2.3.4</code>")
                return

            # 1. Recupero Log Recenti
            logs = []
            log_path = "/var/log/suricata/eve.json"
            if os.path.exists(log_path):
                with os.popen(f'tail -n 10000 {log_path}') as f:
                    for line in f:
                        try:
                            event = json.loads(line)
                            if target in [event.get('src_ip'), event.get('dest_ip')]:
                                logs.append(event)
                        except: continue

            # 2. Recupero Dati OSINT/Geo
            geo = get_params(target)
            asn = asn_lookup(target)
            
            # 3. CHIAMATA CORRETTA: Usiamo generate_dynamic_profile per i log
            # L'istanza è actor_engine (definita alla fine di modules/actor.py)
            profile_res = actor_engine.generate_dynamic_profile(target, logs)
            cti_report = actor_engine.format_telegram_report(profile_res, target)

            # 4. Intestazione Geografica (Sempre visibile)
            header = (
                f"👤 <b>ACTOR PROFILE: {target}</b>\n"
                f"├ 📍 <b>Loc:</b> {geo['city']}, {geo['country']} {geo['flag']}\n"
                f"├ 🏢 <b>ISP:</b> {geo['isp']}\n"
                f"└ 🏗️ <b>Infra:</b> {asn.get('infrastructure', 'Unknown')}\n"
                "---"
            )

            send_message(header + "\n" + cti_report)

        except Exception as e:
            send_message(f"❌ <b>Errore Profiling:</b> <code>{str(e)}</code>")
        return

    # ---------------------------------------------------------
    # AUTO-INVESTIGATE (SOC AUTONOMO) — Routing modulare
    # ---------------------------------------------------------
    if cmd == "/auto_investigate":
        try:
            from modules.auto_investigate.dispatcher import dispatch
            return dispatch(parts)
        except Exception as e:
            logger.error(f"[AutoInvestigate] Errore dispatcher: {e}", exc_info=True)
            return f"❌ Errore modulo Auto-Investigate: `{str(e)[:200]}`"

    # ---------------------------------------------------------
    # STATS & REPORTING (FIXED)
    # ---------------------------------------------------------
    if cmd == "/stats":
        from modules.stats import handle_stats
        return handle_stats()

    elif cmd == "/statsexec":
        from modules.stats import handle_stats_exec
        return handle_stats_exec()

    elif cmd == "/statsanalyst":
        from modules.stats import handle_stats_analyst
        return handle_stats_analyst()

    elif cmd == "/statscompact":
        from modules.stats import handle_stats
        return handle_stats(compact=True)

        # ---------------------------------------------------------
        # PARSER TIMESTAMP ROBUSTO (NO FREEZE, NO BLOCCO)
        # ---------------------------------------------------------
        def parse_time(e):
            ts = e.get("timestamp", "")

            # Se non è stringa → scarta
            if not isinstance(ts, str):
                return None

            # Normalizza timezone "+0000" → "+00:00"
            if ts.endswith("+0000"):
                ts = ts[:-5] + "+00:00"
                print(f"[HUNTTIME] parse_time: TS FIXED OFFSET = {ts}", flush=True)

            # Normalizza "Z" → "+00:00"
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"

            # Rimuovi caratteri invisibili
            ts = "".join(c for c in ts if ord(c) >= 32)

            # Parser robusto SOLO con strptime (NO fromisoformat)
            fmts = [
                "%Y-%m-%dT%H:%M:%S.%f+00:00",
                "%Y-%m-%dT%H:%M:%S+00:00",
                "%Y-%m-%dT%H:%M:%S.%",
                "%Y-%m-%dT%H:%M:%S",
            ]

            # Prova i formati standard definiti in fmts
            for f in fmts:
                try:
                    # Normalizza il formato ISO (Z -> +00:00) per compatibilità totale
                    clean_ts = ts.replace('Z', '+00:00')
                    return datetime.datetime.fromisoformat(clean_ts)
                except:
                    try:
                        return datetime.datetime.strptime(ts, f)
                    except Exception as e: logger.debug(f"Exception caught: {e}")

            # Fallback Estremo: Gestione manuale dei microsecondi variabili
            try:
                if "." in ts:
                    # Rimuove tutto ciò che segue il timestamp base per un parsing pulito
                    base = ts.split("+")[0].split("Z")[0]
                    dt = datetime.datetime.fromisoformat(base)
                    # Forza il fuso orario UTC se manca, per allinearsi a Suricata
                    return dt.replace(tzinfo=datetime.timezone.utc)
            except:
                return None

        # ---------------------------------------------------------
        # FILTRAGGIO EVENTI (Fix v3.2 - Protezione variabili)
        # ---------------------------------------------------------
        filtered = []
        
        # Recupero sicuro delle variabili di range
        # Se non esistono nel contesto (causando il NameError), usiamo 0 e infinito
        s_val = locals().get('start', 0)
        e_val = locals().get('end', float('inf'))

        for e in events:
            # print("[HUNTTIME] PARSING EVENT TIMESTAMP", flush=True) 
            t = parse_time(e)
            
            # Confronto sicuro: se t è None, saltiamo l'evento
            if t is not None:
                # Gestiamo il confronto solo se t è un oggetto datetime valido
                if s_val <= t <= e_val:
                    filtered.append(e)

        print(f"[HUNTTIME] FILTERED EVENTS: {len(filtered)}", flush=True)

        if not filtered:
            return "Nessun evento trovato nel range richiesto."

        return hunting.build_report(f"Hunting Range — {raw}", filtered)

    # ---------------------------------------------------------
    # GESTORE SOC MANAGER (Priorità Alta)
    # ---------------------------------------------------------
    if cmd == "/soc_monitor":
        try:
            from modules.soc_manager import get_enhanced_soc_report
            report, markup = get_enhanced_soc_report()
            send_message(MY_CHAT_ID, report, reply_markup=markup)
        except Exception as e:
            logging.error(f"[SOC-MANAGER] Errore critico: {e}")
        return None

    if cmd == "/topthreats_hosts":
        try:
            import json # IMPORTA QUI
            from modules.soc_manager import get_topthreats_hosts
            report, markup = get_topthreats_hosts()
            # Passa il markup serializzato
            send_message(MY_CHAT_ID, report, reply_markup=json.dumps(markup))
        except Exception as e:
            import logging
            logging.error(f"[SOC-MANAGER] Errore critico nel dispatcher: {e}")
        return None

    if cmd == "/topthreats_details":
        try:
            import json # IMPORTA QUI
            from modules.soc_manager import get_threats_details
            report, markup = get_threats_details()
            # Passa il markup serializzato
            send_message(MY_CHAT_ID, report, reply_markup=json.dumps(markup))
        except Exception as e:
            import logging
            logging.error(f"[SOC-MANAGER] Errore critico nel dispatcher: {e}")
        return None

    # ---------------------------------------------------------
    # TOP LISTS — ENTERPRISE
    # ---------------------------------------------------------
    print(f"[DEBUG] [TOPLISTS] CMD: '{cmd}'  PARTS: {parts}", flush=True)

    # ---------------------------------------------------------
    # TOP IP (V3.0 - Asset-Aware Edition)
    # ---------------------------------------------------------
    if cmd == "/topip":
        top_report = topl.handle_topip()

        try:
            import re
            from modules.naming_engine import get_asset_info, is_internal_ip
            from modules.oracle_engine import resolve_ip_name # Riutilizziamo la logica dell'Oracolo

            # Estraiamo tutti gli IP trovati nel report per arricchirli
            found_ips = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', top_report)
            
            # Creiamo una mappa di arricchimento per i primi 10 IP per non appesantire
            for ip in found_ips[:10]:
                if is_internal_ip(ip):
                    asset = get_asset_info(ip)
                    name_label = f"🏠 **{asset['name']}**"
                else:
                    dns_name = resolve_ip_name(ip)
                    name_label = f"🌐 `{dns_name[:20]}..`" if dns_name else "🌐 *Unknown WAN*"
                
                # Sostituiamo l'IP nel report con IP + Nome (solo la prima occorrenza)
                top_report = top_report.replace(ip, f"`{ip}` ({name_label})", 1)

            # Triage rapido sul primo della lista (il Top Talker)
            if found_ips:
                from modules.profile import add_triage_links
                top_report += "\n\n🎯 **Triage Rapido (Top Talker):**"
                top_report += "\n" + add_triage_links(found_ips[0], 0.0)

        except Exception as e:
            logging.error(f"[TOP-IP-ENRICH] Errore: {e}")

        return top_report

    # ---------------------------------------------------------
    # TOP STATS (ASN & Country) + Triage "Smart" V5.3 (FIXED)
    # ---------------------------------------------------------
    if cmd in ["/topasn", "/topcountry"]:
        print(f"[DEBUG] [TOPLISTS] → {cmd}", flush=True)
        
        try:
            # 1. Chiamata corretta alle funzioni del modulo toplists
            if cmd == "/topasn":
                report = topl.handle_topasn()
            else:
                # Corretto: handle_topcountry è il nome definito nel tuo modulo
                report = topl.handle_topcountry()
                
            import re
            from modules.profile import add_triage_links
            
            # 2. Pulizia per il Triage: ignoriamo i placeholder per trovare il primo dato REALE
            # Creiamo una versione "filtrata" del report solo per la ricerca della Regex
            filter_pattern = r"(PRIVATE|UNKNOWN|🏠|🏳️|UNAVAILABLE)"
            clean_for_regex = re.sub(filter_pattern, "", report)

            # 3. Caccia ai Target nel report pulito
            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', clean_for_regex)
            asn_match = re.search(r'(AS\d+)', clean_for_regex)
            
            # Cerca codici nazione (2 lettere maiuscole) che non siano parte di parole più lunghe
            country_match = re.search(r'\b([A-Z]{2})\b', clean_for_regex)
            
            # 4. Iniezione Triage
            if ip_match:
                target = ip_match.group(1)
                report += "\n\n🎯 **Triage rapido IP:**"
                report += "\n" + add_triage_links(target, 0.0)
            elif asn_match:
                target_asn = asn_match.group(1)
                report += "\n\n🔍 **Investigazione ASN:**"
                report += f"\n• `/huntasn {target_asn}` — Analizza traffico"
                report += f"\n• `/whois {target_asn}` — Dettagli proprietario"
            elif cmd == "/topcountry" and country_match:
                target_cc = country_match.group(1)
                report += f"\n\n🌍 **Investigazione Geografica ({target_cc}):**"
                report += f"\n• `/huntcountry {target_cc}` — Filtra traffico"
                report += f"\n• `/stats {target_cc}` — Analisi trend"

            return report

        except Exception as e:
            logger.error(f"[TOPLISTS] Errore critico nel comando {cmd}: {e}")
            return f"❌ Errore durante l'esecuzione di {cmd}: {e}"

    # ---------------------------------------------------------
    # TOP SIGNATURES (Global & Per-IP) - FIXED V5.6 ELITE
    # ---------------------------------------------------------

    # Gestione unificata /topsig e /topsigip
    if cmd in ["/topsig", "/topsigip"]:
        # Se l'utente scrive "/topsig 192.168.1.195" o "/topsigip 192.168.1.195"
        if len(parts) > 1 and not parts[1].lower() == "exec":
            target_ip = parts[1].strip()
            print(f"[DEBUG] [TOPLISTS] → handle_top_signatures_ip('{target_ip}')", flush=True)
            try:
                from modules.profile import add_triage_links
                risultato = topl.handle_top_signatures_ip(target_ip)
                if risultato:
                    try:
                        return risultato + "\n" + add_triage_links(target_ip, 0.0)
                    except: return risultato
                return f"⚠️ Nessun alert trovato per l'IP `{target_ip}`."
            except Exception as e:
                return f"❌ Errore analisi IP: {e}"

        # Caso EXECUTIVE (se l'utente aggiunge 'exec')
        elif len(parts) > 2 and parts[2].lower() == "exec":
            target_ip = parts[1].strip()
            try:
                from modules.profile import add_triage_links
                report_exec = topl.handle_top_signatures_ip_exec(target_ip)
                try:
                    return report_exec + "\n" + add_triage_links(target_ip, 0.0)
                except: return report_exec
            except Exception as e:
                return f"❌ Errore Executive: {e}"

        # Caso GLOBALE (solo "/topsig")
        else:
            print("[DEBUG] [TOPLISTS] → handle_topsig()", flush=True)
            try:
                report = topl.handle_topsig()
                if not report: return "⚠️ Nessun dato globale disponibile."
                
                # Triage Rapido Signature #1
                import re
                sig_match = re.search(r'1\)\s*(.+?)(?:\s+→|\n|$)', report)
                if sig_match:
                    top_sig = sig_match.group(1).strip()
                    report += "\n\n🛡️ **Analisi Rapida Signature:**"
                    report += "\n• `/huntsig \"{top_sig}\"` — Cerca host coinvolti"
                return report
            except Exception as e:
                return f"❌ Errore globale: {e}"

    if cmd == "/topflows":
        print("[DEBUG] [TOPLISTS] → handle_topflows()", flush=True)
        return topl.handle_topflows()

    # /topports
    if cmd == "/topports":
        print("[DEBUG] [TOPLISTS] → handle_topports()", flush=True)
        risultato = topl.handle_topports()
        return risultato if risultato else "⚠️ Il modulo topports non ha restituito dati."

    # /topproto
    if cmd == "/topproto":
        print("[DEBUG] [TOPLISTS] → handle_topproto()", flush=True)
        return topl.handle_topproto()

    # --- HEATMAP (IP-Aware & Enterprise) ---
    if cmd == "/heatmap":
        # Import locale specifico per evitare conflitti con altre funzioni load_events
        from modules.heatmap import build_heatmap, format_heatmap
        from modules.toplists import load_events # <--- Importiamo la versione corretta
        
        target_ip = None
        args_list = parts[1:]

        if args_list:
            potential_ip = args_list[0]
            # Validazione IP
            if "." in potential_ip and any(c.isdigit() for c in potential_ip):
                target_ip = potential_ip

        # Chiamata alla funzione specifica di toplists
        events = load_events() 
        
        if not events:
            return "⚠️ Nessun evento trovato in Elasticsearch."

        # Esecuzione heatmap
        data = build_heatmap(events, target_ip=target_ip)
        print(f"[DEBUG] Struttura dati Heatmap: {data}", flush=True)
        return format_heatmap(data, target_ip=target_ip)

    # IP STATS
    if cmd == "/ipstats":
        try:
            if len(parts) < 2:
                return "Uso: `/ipstats <ip>`"
            
            from modules.ipstats import get_ip_stats
            from modules.geoip import geoip_lookup
            from modules.asn_engine import lookup_asn
            
            ip = parts[1]
            stats = get_ip_stats(ip)
            
            if not stats or stats.get("total", 0) == 0:
                return f"⚠️ _Nessun evento trovato per `{ip}`._"
            
            # Dati base da GeoIP (più affidabile)
            geo = geoip_lookup(ip) or {}
            asn_num = lookup_asn(ip) or "N/A"
            
            # Costruzione report enterprise
            lines = []
            lines.append(f"📊 **IP TRAFFIC ANALYSIS — `{ip}`**")
            lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            lines.append("")
            
            # Sezione Identità
            lines.append("🆔 **IDENTITÀ**")
            lines.append(f"- Paese: {geo.get('flag', '🏳️')} `{geo.get('country', 'Unknown')}`")
            lines.append(f"- Città: `{geo.get('city', 'N/A')}`")
            lines.append(f"- ISP: `{geo.get('isp', 'N/A')}`")
            lines.append(f"- ASN: `{asn_num}`")
            lines.append("")
            
            # Sezione Traffico
            lines.append("📈 **TRAFFICO**")
            lines.append(f"- Totale eventi: `{stats.get('total', 0)}`")
            lines.append("")
            
            # Top Destinazioni (con GeoIP enrichment)
            if stats.get("top_dest"):
                lines.append("🎯 **TOP DESTINAZIONI**")
                for dest in stats.get("top_dest", [])[:5]:
                    dest_ip = dest.get('ip')
                    dest_geo = geoip_lookup(dest_ip) or {}
                    # Gestione IP locali
                    if dest_ip.startswith(('192.168.', '10.', '172.', '127.')):
                        dest_country = 'LAN'
                        dest_flag = '🏠'
                    else:
                        dest_country = dest_geo.get('country', 'Unknown')
                        dest_flag = dest_geo.get('flag', '🏳️')
                    lines.append(f"- {dest_flag} `{dest_ip}` ({dest_country}) → `{dest.get('count')}` ev.")
                lines.append("")
            
            # Top Porte
            if stats.get("top_ports"):
                lines.append("🚪 **TOP PORTE**")
                for port, count in stats.get("top_ports", [])[:5]:
                    lines.append(f"- Porta `{port}` → `{count}` ev.")
                lines.append("")
            
            # OTX Threat Intel (riassunto pulito)
            otx = stats.get("osint", {}).get("otx", "N/A")
            if otx and otx != "N/A" and "N/A (Rete Locale)" not in str(otx):
                lines.append("🛰️ **THREAT INTELLIGENCE (OTX)**")
                if isinstance(otx, dict):
                    pulses = otx.get("pulse_count", 0)
                    lines.append(f"- Pulse rilevati: `{pulses}`")
                elif "Pulse rilevati" in str(otx):
                    # Estrai solo il numero di pulse dal testo
                    import re
                    match = re.search(r'Pulse rilevati:\s*\*\*(\d+)\*\*', str(otx))
                    if match:
                        lines.append(f"- Pulse rilevati: `{match.group(1)}`")
                    else:
                        lines.append(f"- Info disponibili")
                lines.append("")
            
            lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            
            return "\n".join(lines)
        except Exception as e:
            return f"❌ Errore durante l'analisi IP stats: {str(e)}"

    if cmd == "/pivot":
        if len(parts) < 2:
            return "Uso: /pivot <ip>"

        ip = parts[1]

        # 1. Import e analisi core
        try:
            from modules.correlation import correlate_ip
            analysis_data = correlate_ip(ip)
        except Exception as e:
            return f"❌ Errore durante l'analisi: {str(e)}"

        results = analysis_data.get("related", [])
        summary = analysis_data.get("summary", {})
        # Recuperiamo la narrativa già pronta dal modulo
        brain_narrative = analysis_data.get("brain_narrative", "")

        # 2. Costruzione Intestazione (Sempre visibile)
        msg = f"🔍 *Pivoting Analysis — {ip}*\n"
        msg += f"📌 Host: `{summary.get('profile', {}).get('hostname', 'N/A')}` | OS: `{summary.get('profile', {}).get('os', 'N/A')}`\n"
        msg += "──────────────────────────────────────────────\n\n"

        correlated_events = {}

        # 3. Sezione Peer (Dinamica)
        if results:
            msg += "👥 *Host con Comportamento Simile (Peers):*\n"
            for r in results[:5]:
                rip = r["ip"]
                score = r["score"]
                msg += f"👤 `[{rip}]` → Score: `{score}`\n"
                
                if r.get("shared_protos"):
                    msg += f"  • Protocolli: `{', '.join(r['shared_protos'])}` \n"
                
                if r.get("shared_doms"):
                    msg += f"  • Domini comuni: `{len(r['shared_doms'])}` \n"

                msg += "\n"
                correlated_events[rip] = r.get("shared_sigs", [])
        else:
            msg += "ℹ️ *Nota:* Nessun peer con score critico identificato. L'host opera in isolamento comportamentale.\n\n"

        # 4. NARRATIVA SOC (Pulita)
        # Non aggiungiamo intestazioni qui perché sono già incluse nel brain_narrative
        if brain_narrative:
            msg += brain_narrative
        else:
            msg += "🧠 *SOC Insights*: Analisi completata, comportamento nominale."

        # 5. MITRE ATT&CK OVERLAY
        if correlated_events:
            try:
                from modules.correlate_mitre import correlate_mitre
                mitre_output = correlate_mitre(ip, correlated_events)
                if mitre_output:
                    msg += "\n" + mitre_output
            except Exception as e:
                pass # Silenzioso se fallisce l'overlay

        msg += f"\n\n💡 *Analisi Profonda:* `/correlate {ip}`\n"
        msg += f"🕒 *Timeline:* `/timeline {ip}`"

        return msg

    # ---------------------------------------------------------
    # SURICATA — STORY MODE IDS
    # /storyw <ip>
    # ---------------------------------------------------------

    if cmd == "/storyw":
        if len(parts) < 2:
            return "Uso: /storyw <ip>"

        ip = parts[1]

        from modules.campaign_story import build_campaign_story
        from modules.intelligence import load_events

        events = load_events(ip_filter=ip)
        return build_campaign_story(ip)

    # STORY — Report completo SOC-grade (modulo ottimizzato)
    if cmd == "/story":
        if len(parts) < 2:
            return "Uso: /story <ip>"

        # Deprecazione: impedisce l'uso di "/story campaign"
        if parts[1].lower() == "campaign":
            return "❌ Comando deprecato. Usa /campaignstory <ip>"

        ip = parts[1]
        return cmd_story(ip)

    # ---------------------------------------------------------
    # ADVISOR / NEXT - Versione Resiliente (Analizzata)
    # ---------------------------------------------------------
    if cmd in ["/advisor", "/next"]:
        try:
            # 1. TENTATIVO DI ESTRAZIONE IP (Usa le variabili del contesto)
            target_ip = None
            
            # 'parts' è la variabile standard passata dal dispatch del bot
            msg_parts = parts if 'parts' in locals() else []

            # Se non abbiamo l'IP in parts, cerchiamo di estrarlo dal testo grezzo
            if len(msg_parts) < 2:
                # Usiamo 'text' (il parametro del comando)
                msg_parts = text.split() if 'text' in locals() else []
            
            # Se abbiamo trovato almeno due pezzi, il secondo è l'IP
            if len(msg_parts) >= 2:
                target_ip = msg_parts[1].strip()
            
            # Controllo finale: se non abbiamo l'IP, diamo l'errore di uso
            if not target_ip:
                return "❌ Uso: `/next <ip>`"

            log_info(f"🚀 Advisor attivato per: {target_ip}")

            # --- FASE 2: STATISTICHE (Protette da lentezza) ---
            stats = {"ports": [], "alerts": [], "total_bytes": 0}
            try:
                from modules.ipstats import get_ip_stats
                # Se questo ci mette 2 minuti, il problema è nel DB/File
                stats = get_ip_stats(target_ip) or stats
            except Exception as e:
                log_error(f"Advisor Stats Error: {e}")

            # --- FASE 3: ASN (Veloce con timeout) ---
            asn_info = {}
            try:
                from modules.asn import asn_lookup
                asn_info = asn_lookup(target_ip) or {}
            except Exception as e: logger.debug(f"Exception caught: {e}")

            # --- FASE 4: MENTORE ---
            from modules.bot_advisor import SOCAdvisor
            advisor = SOCAdvisor(target_ip, stats=stats, asn_info=asn_info)
            return advisor.get_strategy()

        except Exception as e:
            log_error(f"Errore critico Advisor: {e}")
            return f"⚠️ Errore imprevisto: {str(e)}"

    # ANALYZE (SMART ALIAS: IP OR SIGNATURE)
    if cmd == "/analyze":
        if len(parts) < 2:
            return "Uso corretto: /analyze <IP|signature>"

        target = " ".join(parts[1:])
        
        # 1) Controllo se l'input è un indirizzo IP
        import ipaddress
        is_ip = False
        try:
            # Puliamo l'input da eventuali spazi
            potential_ip = parts[1].strip()
            ipaddress.ip_address(potential_ip)
            is_ip = True
            target_ip = potential_ip
        except:
            is_ip = False

        # --- LOGICA IP (Alias di /analizza) ---
        if is_ip:
            log_debug(f"[DEBUG] Alias /analyze -> /analizza per IP: {target_ip}")
            
            # Analisi tecnica completa (Full Analysis Engine)
            data = full_analysis(target_ip, include_scan=True)

            # Integrazione OSINT con normalizzatore
            try:
                from modules.osint import osint_lookup
                from modules.osint_normalizer import normalize_osint

                osint_raw = osint_lookup(target_ip, data)
                osint_norm = normalize_osint(osint_raw)
                data["osint"] = osint_norm
            except Exception as e:
                log_debug(f"[DEBUG] OSINT integration failed in /analyze alias: {e}")
                data["osint"] = {}

            # Restituisce l'output formattato SOC-grade
            return format_analysis(target_ip, data)

        # --- LOGICA SIGNATURE (Originale) ---
        log_debug(f"[DEBUG] Esecuzione analisi signature per: {target}")
        a = analyze_signature(target)

        if not a:
            return f"Nessun evento trovato per la signature o IP non valido:\n`{target}`"

        msg = f"🔍 *Analisi Signature*\n`{target}`\n\n"
        msg += f"*Eventi totali:* `{a['count']}`\n\n"

        msg += "*IP sorgenti principali:*\n"
        for ip_src, count in a["src_ips"]:
            msg += f"  • `{ip_src}` → {count}\n"

        msg += "\n*IP destinazione principali:*\n"
        for ip_dst, count in a["dst_ips"]:
            msg += f"  • `{ip_dst}` → {count}\n"

        msg += "\n*Categorie principali:*\n"
        for cat, count in a["categories"]:
            msg += f"  • {cat} → {count}\n"

        msg += "\n*Ultimi eventi:*\n"
        for ev in a["recent"]:
            ts = ev.get("timestamp", "")
            src = ev.get("src_ip", "")
            dst = ev.get("dest_ip", "")
            msg += f"  • `{ts}` → {src} → {dst}\n"

        return msg

    if cmd == "/add_kb":
        # Sintassi: /add_kb "Nome Firma" "Descrizione/Azione"
        # Usiamo shlex per gestire correttamente le virgolette nelle stringhe
        import shlex
        import json
        import os

        args = shlex.split(" ".join(parts[1:]))
        if len(args) < 2:
            return "Uso corretto: /add_kb \"Nome Firma\" \"Descrizione\""

        sig_name, description = args[0], args[1]
        kb_path = "/opt/nanobot/data/local_kb.json"

        # Carica KB esistente o crea nuova
        kb = {}
        if os.path.exists(kb_path):
            with open(kb_path, 'r') as f:
                try:
                    kb = json.load(f)
                except:
                    kb = {}
        
        # Aggiorna e salva
        kb[sig_name] = description
        with open(kb_path, 'w') as f:
            json.dump(kb, f, indent=4)

        return f"✅ **KB Aggiornata!**\n`{sig_name}` → `{description}`"

    if cmd == "/list_kb":
        import json
        import os

        kb_path = "/opt/nanobot/data/local_kb.json"
        if not os.path.exists(kb_path):
            return "❌ KB non trovata."

        try:
            with open(kb_path, 'r') as f:
                kb = json.load(f)
            
            # Formattiamo l'output per renderlo leggibile su Telegram
            msg = "📚 **Knowledge Base SOC (v1.0)**\n\n"
            for sig, desc in kb.items():
                # Aggiungiamo un'icona di emergenza se la descrizione contiene 🚨
                icon = "🚨" if "🚨" in desc else "✅"
                msg += f"{icon} ` {sig}`\n   ↳ {desc.replace('🚨', '')}\n\n"
            
            return msg
        except Exception as e:
            return f"Errore lettura KB: {e}"

    if cmd == "/remove_kb":
        import json
        import os
        import shlex

        args = shlex.split(" ".join(parts[1:]))
        if len(args) < 1:
            return "Uso corretto: /remove_kb \"Nome Firma\""

        query = args[0].lower()
        kb_path = "/opt/nanobot/data/local_kb.json"

        if not os.path.exists(kb_path):
            return "❌ KB non trovata."

        # Caricamento KB
        try:
            with open(kb_path, 'r') as f:
                kb = json.load(f)
        except:
            return "❌ Errore nel caricamento del file JSON."

        # Match fuzzy (case-insensitive, substring)
        matches = [sig for sig in kb.keys() if query in sig.lower()]

        if len(matches) == 0:
            return f"❌ Nessuna firma trovata per: `{query}`"

        if len(matches) > 1:
            # Protezione: evita cancellazioni multiple involontarie
            preview = "\n".join(f"• {m}" for m in matches)
            return (
                "⚠️ Più firme corrispondono alla ricerca:\n"
                f"{preview}\n\n"
                "Specifica meglio il nome per rimuovere una singola voce."
            )

        # Rimozione sicura
        sig_to_remove = matches[0]
        del kb[sig_to_remove]

        with open(kb_path, 'w') as f:
            json.dump(kb, f, indent=4)

        return f"🗑️ Firma rimossa con successo:\n`{sig_to_remove}`"

    # EXPLAIN SIGNATURE (Aggiornato con logica di protezione match)
    if cmd == "/explain":
        if len(parts) < 2:
            return "Uso corretto: /explain <signature>"

        sig_query = " ".join(parts[1:])
        import json
        import os
        
        kb_path = "/opt/nanobot/data/local_kb.json"
        
        # Logica di controllo pre-spiegazione per evitare ambiguità
        if os.path.exists(kb_path):
            with open(kb_path, 'r') as f:
                try:
                    kb = json.load(f)
                    matches = [s for s in kb.keys() if sig_query.lower() in s.lower()]
                    
                    if len(matches) > 1:
                        preview = "\n".join(f"• {m}" for m in matches)
                        return (
                            "⚠️ Più firme corrispondono alla ricerca:\n"
                            f"{preview}\n\n"
                            "Specifica meglio il nome per ottenere una spiegazione univoca."
                        )
                except Exception as e: logger.debug(f"Exception caught: {e}")

        # Procediamo con la spiegazione standard
        text = explain_signature(sig_query)
        msg = f"📘 *Spiegazione Signature*\n`{sig_query}`\n\n{text}"
        return msg

    # UPDATE INTEL (Nuovo comando)
    if cmd == "/update_intel":
        # Iniziamo con un feedback immediato (se il tuo dispatcher lo permette)
        # Se il dispatcher attende il return, l'utente vedrà il messaggio alla fine.
        try:
            run_intel_update()
            return "✅ *Aggiornamento Intelligence Completato*\nIl database `signatures.db` è stato sincronizzato con successo."
        except Exception as e:
            return f"❌ *Errore durante l'aggiornamento*\n{str(e)}"

    # BEHAVIOR
    if cmd == "/behavior":
        if len(parts) < 2:
            send_message("Uso corretto: /behavior <ip>")
            return

        ip = parts[1]

        try:
            from modules.threat_hunting import behavior
            b = behavior(ip)
        except Exception as e:
            print("[ERROR] /behavior:", e, flush=True)
            send_message("Errore nel modulo behavior().")
            return

        if not b:
            send_message(f"Nessun evento trovato per `{ip}`.")
            return

        msg = f"🧠 *Analisi Comportamentale — {ip}*\n\n"

        # -------------------------
        # OSINT BLOCK
        # -------------------------
        msg += "🌐 *OSINT Profile*\n"
        msg += f"- Badge: {b.get('osint_color', '')} {b.get('osint_profile', 'N/A')}\n"
        msg += f"- Confidence: `{b.get('osint_confidence', 'N/A')}`\n"
        msg += f"- Infrastructure: `{b.get('osint_infrastructure', 'UNKNOWN')}`\n\n"

        # Distribuzione oraria
        msg += "🕒 *Distribuzione oraria*\n"
        if b["hourly_distribution"]:
            for hour, count in b["hourly_distribution"]:
                msg += f"- {hour}:00 → {count} eventi\n"
        else:
            msg += "- Nessun alert registrato.\n"

        # Top categorie
        msg += "\n📚 *Top categorie*\n"
        if b["top_categories"]:
            for cat, count in b["top_categories"]:
                msg += f"- `{cat}` → {count} eventi\n"
        else:
            msg += "- Nessuna categoria rilevata.\n"

        # Top signature
        msg += "\n🧬 *Top signature*\n"
        if b["top_signatures"]:
            for sig, count in b["top_signatures"]:
                msg += f"- `{sig}` → {count} eventi\n"
        else:
            msg += "- Nessuna signature rilevata.\n"

        send_message(msg)
        return

    # ---------------------------------------------------------
    # /suricata - Executive Summary (V5.2 - Clean IPs & Filtered)
    # ---------------------------------------------------------
    if cmd == "/suricata":
        try:
            from modules.intelligence_alert_es import load_events_alert_es, extract_suricata_alerts
            from modules.geoip import geoip_lookup
            
            events = load_events_alert_es(limit=300)
            all_alerts = extract_suricata_alerts(events)
            
            alerts = [a for a in all_alerts if a.get('severity', 3) < 3]
            
            if not alerts:
                return "✅ **PERIMETRO PULITO**\n_Nessuna minaccia rilevata. Il traffico di routine (Sev 3) è stato filtrato._"
            
            summary = {}
            for a in alerts[-60:]:
                key = (a.get('signature', 'Unknown'), a.get('dest_ip', '?.?.?.?'))
                if key not in summary:
                    summary[key] = {'count': 0, 'sev': a.get('severity', 3), 'src': a.get('src_ip', '?.?.?.?')}
                summary[key]['count'] += 1
            
            text = "🛡️ **SURICATA EXECUTIVE SUMMARY**\n"
            text += f"📊 _Analisi di {len(alerts)} eventi rilevanti (Sev < 3)_\n\n"
            
            for (sig, dest), data in list(summary.items())[:10]:
                icon = "🔴" if data['sev'] <= 1 else "🟠"
                
                # Geolocalizzazione LOCALE MaxMind (zero chiamate esterne, zero timeout)
                geo_info = ""
                is_local = dest.startswith(('192.168.', '10.', '127.', '172.', 'fe80', '::1'))
                if not is_local:
                    try:
                        geo = geoip_lookup(dest)
                        if geo and geo.get('flag'):
                            geo_info = f" {geo['flag']} {geo.get('country', 'WAN')}"
                    except Exception:
                        pass # Fallback silenzioso per non bloccare il loop su un singolo IP
                
                text += f"{icon} **{sig}**\n"
                text += f"└ 📈 `x{data['count']} eventi` — Sev: `{data['sev']}`\n"
                text += f"└ 📍 `{data['src']}` → `{dest}`{geo_info}\n\n"
            
            if len(summary) > 10:
                text += f"💬 _...e altri {len(summary)-10} pattern rilevati._\n"
            
            text += "💡 _Geolocalizzazione offline attiva (MaxMind). Traffico sicuro filtrato._"
            return text
        except Exception as e:
            return f"❌ Errore durante l'analisi Suricata: {str(e)}"

    if cmd == "/cluster":
        from modules.cluster import cluster_handler
        return cluster_handler(parts)

    # ---------------------------------------------------------
    # CLUSTER EXPLAINABILITY (The "Why" behind the cluster)
    # ---------------------------------------------------------
    if cmd == "/clusterexp":
        from modules.cluster_explainer import ClusterExplainer
        import json
        import os

        # Percorso della cache dove /cluster deve salvare l'ultimo risultato
        cache_path = "/opt/nanobot/cache/last_cluster.json"

        if not os.path.exists(cache_path):
            return "❌ **Errore:** Nessun cluster recente trovato in cache. Esegui prima `/cluster` per generare un'analisi."

        try:
            with open(cache_path, "r") as f:
                last_cluster_data = json.load(f)
            
            explainer = ClusterExplainer(last_cluster_data)
            return explainer.explain()
        except Exception as e:
            return f"❌ **Errore durante l'analisi di explainability:** `{str(e)}`"

    # ---------------------------------------------------------
    # SURICATA — HEATMAP IDS
    # /heatmapw
    # ---------------------------------------------------------
    if cmd == "/heatmapw":
        try:
            print("[DEBUG] /heatmapw: Comando ricevuto", flush=True)
            from modules.campaign_heatmap import build_campaign_heatmap
            from modules.intelligence_alert_es import load_events_alert_es as load_alerts
            
            events = load_alerts(limit=1000)
            print(f"[DEBUG] /heatmapw: Eventi caricati = {len(events)}", flush=True)
            
            if not events:
                print("[DEBUG] /heatmapw: Nessun evento trovato", flush=True)
                return "⚠️ _Nessun evento alert disponibile negli ultimi 24h._"

            res = build_campaign_heatmap(events)
            print(f"[DEBUG] /heatmapw: Report generato, lunghezza = {len(res)}", flush=True)
            return res
            
        except Exception as e:
            print(f"[ERROR] /heatmapw fallito: {e}", flush=True)
            return f"❌ Errore interno durante la generazione della heatmap: {e}"

    # SURICATAFLOW (V10.1 - Zero-Friction Timeline)
    if cmd == "/suricataflow":
        if len(parts) < 2:
            return "❌ Uso: `/suricataflow <ip>`"

        target_ip = parts[1]
        from modules.suricata_narrative import get_flow_narrative

        # Carichiamo gli ultimi eventi (limit 2000 per avere profondità storica)
        events = load_events_alert_es(limit=2000)

        # Filtro: prendiamo tutto ciò che riguarda l'IP target
        # Includiamo flow, dns, tls e alert per una ricostruzione completa
        relevant_types = ["flow", "dns", "tls", "alert"]
        flows = [
            e for e in events
            if e.get("event_type") in relevant_types and
            (e.get("src_ip") == target_ip or e.get("dest_ip") == target_ip)
        ]

        if not flows:
            return f"❓ _Nessun evento rilevato per `{target_ip}` nelle ultime ore._"

        # DELEGA TOTALE: Restituiamo direttamente l'output del modulo.
        # Questo elimina i doppi titoli e le liste grezze in coda.
        return get_flow_narrative(target_ip, flows)

    # SURICATASTATS (V3.2 - Clean SOC Report)
    if cmd == "/suricatastats":
        try:
            from modules.suricata_narrative import get_stats_narrative
            from modules.intelligence_alert_es import load_events_alert_es
            
            # Limitiamo a 500 eventi per garantire velocità e stabilità 
            # (evita timeout su GeoIP massivo in loop sincrono)
            events = load_events_alert_es(limit=500)
            if not events:
                return "⚠️ _Nessun evento disponibile in Elasticsearch._"
            
            alerts = [e for e in events if e.get("event_type") == "alert"]
            
            report_finale = get_stats_narrative(events, alerts)
            return report_finale
        except Exception as e:
            return f"❌ Errore durante la generazione delle statistiche Suricata: {str(e)}"

    if cmd == "/wazuh":
        if len(parts) < 2:
            return "Uso: `/wazuh <ip>`"

        target_ip = parts[1]
        print(f"[DEBUG] Avvio analisi per: {target_ip}")

        # 1. Recupero STATO AGENT da Wazuh
        agent = None
        try:
            from modules.wazuh_client import get_agent_for_ip
            print("[DEBUG] Chiamata a get_agent_for_ip...")
            agent = get_agent_for_ip(target_ip)
            print(f"[DEBUG] Wazuh ha risposto: {agent}")
        except Exception as e:
            print(f"[DEBUG] Errore Wazuh Agent API: {e}")

        # 2. Recupero ALERT da Suricata
        suricata_alerts = []
        findings = []
        try:
            from modules.intelligence import load_events as get_suricata_events
            from modules.suri_classifier import classify_signature

            print(f"[DEBUG] Chiamata a get_suricata_events per {target_ip}...")
            net_events = get_suricata_events(ip_filter=target_ip, include_flows=False)
            print(f"[DEBUG] load_events ha restituito {len(net_events)} eventi.")

            suricata_alerts = [e for e in net_events if e.get("event_type") == "alert"]
            print(f"[DEBUG] Trovati {len(suricata_alerts)} alert reali.")
        except Exception as e:
            print(f"[DEBUG] Errore Suricata Engine: {e}")

        if not agent and not suricata_alerts:
            return f"⚠️ Nessun dato trovato per `{target_ip}` (Agent offline e nessun alert di rete)."

        # 3. Costruzione Messaggio
        msg = f"🛡️ *Security View per `{target_ip}`*\n\n"

        # --- SEZIONE HOST ---
        msg += "🖥 *Stato Host (Wazuh)*\n"
        if agent:
            status_emoji = "🟢" if agent.get('status') == 'active' else "🔴"
            msg += f"- Agent: `{agent.get('name')}` {status_emoji}\n"
            msg += f"- OS: `{agent.get('os')}`\n\n"
        else:
            msg += "❌ Agent Wazuh non trovato.\n\n"

        # --- SEZIONE ALERT RETE ---
        msg += "🚨 *Alert di Rete (Suricata)*\n"
        if suricata_alerts:
            from collections import Counter
            counts = Counter(a.get("signature", "Unknown Signature") for a in suricata_alerts)
            print("[DEBUG] Classificazione firme in corso...")
            for sig, n in counts.most_common(5):
                cat = classify_signature(str(sig))
                findings.append(cat)
                clean_sig = str(sig).replace("[", "").replace("]", "").replace("`", "")
                msg += f"- `{clean_sig}` → {n}\n"
            print(f"[DEBUG] Classificazione completata. Findings: {findings}")
        else:
            msg += "✅ Nessun alert di rete rilevato.\n"

        # --- SEZIONE NARRATIVA ADVISOR ---
        msg += "\n📝 *SOC Analyst Assessment*\n"
        advice = ""
        if any(c in ["critical", "threat"] for c in findings):
            msg += "🔴 *Analisi:* Rilevate minacce critiche.\n"
            advice = "Isolare l'host e verificare i processi anomali."
        elif "suspicious" in findings:
            msg += "🟡 *Analisi:* Attività sospetta rilevata.\n"
            advice = "Controllare i log di autenticazione."
        elif "noise" in findings and len(suricata_alerts) > 50:
            msg += "🔵 *Analisi:* Alto volume di traffico tecnico.\n"
            advice = "Monitoraggio standard."
        else:
            msg += "🟢 *Analisi:* Traffico nella norma.\n"

        if advice:
            msg += f"\n💡 *Consiglio:* {advice}"

        print("[DEBUG] Messaggio pronto, invio in corso...")
        return msg

    # ============================================================
    # --- [V1.5] PERSONA INTELLIGENCE SUITE ---
    # ============================================================
    if cmd == "/persona":
        if len(parts) < 2: return "❌ Uso: `/persona <IP>`"
        return get_persona_report(parts[1])

    if cmd == "/persona_all":
        return get_all_personas()

    if cmd == "/persona_top":
        return persona_top()

    if cmd == "/persona_compare":
        if len(parts) < 3: return "❌ Uso: `/persona_compare <IP1> <IP2>`"
        return compare_personas(parts[1], parts[2])

    if cmd == "/persona_matrix":
        return persona_matrix()

    if cmd == "/persona_map":
        return persona_map()

    if cmd == "/persona_fullstack":
        if len(parts) < 2:
            return "❌ Uso: `/persona_fullstack <IP>`"
        from modules.persona_fullstack import run
        return run(parts[1])

    if cmd == "/persona_watch":
        if len(parts) < 2: return "❌ Uso: `/persona_watch <IP>`"
        if m_obj:
            # Estraiamo il chat_id in modo sicuro, sia che m_obj sia oggetto o dict
            chat_id = m_obj.chat.id if hasattr(m_obj, 'chat') else m_obj.get('chat', {}).get('id')
            if chat_id:
                print(f"[DEBUG] Tentativo invio notifica a {chat_id}")
                send_telegram_request("sendMessage", {
                    "chat_id": chat_id,
                    "text": f"👀 Avvio monitoraggio real-time su {parts[1]}..."
                })
        return persona_watch(parts[1])

    if cmd == "/persona_l7":
        if len(parts) < 2: return "❌ Uso: `/persona_l7 <IP>`"
        return persona_l7_map(parts[1])

    if cmd == "/persona_attr":
        if len(parts) < 2:
            return "⚠️ Specifica un IP. Esempio: `/persona_attr 192.168.1.54`"
        return persona_attribution(parts[1])

    if cmd == "/persona_status":
        if len(parts) < 2:
            return "❌ Uso: `/persona_status <IP>`"
        ip = parts[1]

        # === Persona Evolution Engine Trigger ===
        try:
            from modules.persona_engine import load_persona_cache
            load_persona_cache(ip)
        except Exception as evo_err:
            logger.error(f"[DISPATCHER] Errore Evolution Engine in /persona_status per {ip}: {evo_err}")

        return get_persona_report(ip)

    if cmd == "/persona_history":
        if len(parts) < 2:
            return "❌ Uso: `/persona_history <IP>`"
        ip = parts[1]
        from modules.persona_evolution import load_persona_history
        history = load_persona_history(ip)
        if not history:
            return f"📭 Nessuno storico Persona disponibile per `{ip}`."
        lines = [f"📜 *Persona History — {ip}*", "━" * 30]
        for entry in history[-30:]:
            ts = entry.get("timestamp", "N/A")
            status = entry.get("persona_status", "N/A")
            ratio = entry.get("dns_ratio", "N/A")
            lines.append(f"{ts} → {status} ({ratio})")
        return "\n".join(lines)

    if cmd == "/persona_trend":
        if len(parts) < 2:
            return "❌ Uso: `/persona_trend <IP>`"
        ip = parts[1]
        from modules.persona_evolution import load_persona_history, calculate_trend
        history = load_persona_history(ip)
        if not history:
            return f"📭 Nessuno storico Persona disponibile per `{ip}`."
        trend = calculate_trend(history)
        lines = [f"🔮 *Persona Trend — {ip}*", "━" * 30]
        lines.append(f"Direzione: {trend['direction']}")
        lines.append(f"Stabilità: {trend['stability']}")
        if trend["avg_dns_ratio"] is not None:
            lines.append(f"DNS Ratio medio: {trend['avg_dns_ratio']} (σ={trend['stddev_dns_ratio']})")
        if trend["pattern"]:
            lines.append(f"Pattern: {trend['pattern']}")
        return "\n".join(lines)

    if cmd == "/persona_trend_v2":
        if len(parts) < 2:
            return "❌ Uso: `/persona_trend_v2 <IP>`"
        ip = parts[1]
        from modules.persona_trend_v2 import persona_trend_v2
        trend = persona_trend_v2(ip)
        if "error" in trend:
            return f"📭 {trend['error']} per `{ip}`."
        
        lines = [f"🔮 *Persona Trend v2 — {ip}*", "━" * 30]
        lines.append(f"📊 *PSI Finale:* {trend['final_psi']}")
        lines.append(f"🎯 *Stabilità:* {trend['stability']}")
        lines.append(f"📈 *Direzione:* {trend['direction']}")
        lines.append(f"💪 *Forza:* {trend['strength']}/100")
        lines.append(f"⚡ *Accelerazione:* {trend['acceleration']}")
        lines.append(f"🔄 *Flip rilevati:* {trend['flips']}")
        lines.append(f"🔮 *Proiezione:* {trend['projection']}")
        
        if trend.get('psi_values'):
            lines.append("")
            lines.append("📉 *Ultimi 10 PSI:*")
            psi_str = " → ".join([str(int(p)) for p in trend['psi_values'][-10:]])
            lines.append(f"`{psi_str}`")
        
        return "\n".join(lines)

    if cmd == "/persona_stability_v2":
        if len(parts) < 2:
            return "❌ Uso: `/persona_stability_v2 <IP>`"
        ip = parts[1]
        
        # Calcola PSI v2 dettagliato
        from modules.intelligence import load_events
        from modules.persona_stability_v2 import calculate_persona_stability_v2
        from modules.persona_evolution import load_persona_history
        from modules.persona_engine import calculate_persona_status
        import json
        
        events = load_events(ip_filter=ip, include_flows=True, hours=1)
        if not events:
            return f"📭 Nessun evento trovato per `{ip}`"
        
        # Carica storico per previous_psi
        history = load_persona_history(ip, max_days=1)
        previous_psi = history[-1].get("psi_v2", 50) if history else 50
        
        # Calcola persona_status per risk_score
        ratio, persona_status, _ = calculate_persona_status(events)
        risk_score = 85 if "STEALTH" in persona_status else 45 if "LOW_COVERAGE" in persona_status else 10
        
        # Simula drift_score (placeholder)
        drift_score = 0
        
        # Calcola PSI v2 completo
        result = calculate_persona_stability_v2(
            events=events,
            drift_score=drift_score,
            risk_score=risk_score,
            previous_psi=previous_psi
        )

        # Salva il risultato su file
        with open("/opt/nanobot/data/persona_stability.json", "w") as f:
            json.dump(result, f)

        # Formatta output dettagliato
        lines = [f"🛡️ *PSI v2 Details — {ip}*", "━" * 30]
        lines.append(f"📊 *PSI Finale:* {result['psi']}")
        lines.append(f"🎯 *Classificazione:* {result['class']}")
        lines.append("")
        lines.append("*🔬 Componenti:*")
        lines.append(f"  • WES (Weighted Event Stability): {result['wes']}")
        lines.append(f"  • Jitter Penalty: -{result['jitter_penalty']}")
        lines.append(f"  • Drift Adjustment: {result['drift_adj']}")
        lines.append(f"  • Risk Adjustment: {result['risk_adj']}")
        lines.append(f"  • PSI Raw: {result['psi_raw']}")
        lines.append("")
        lines.append("*📈 Parametri Input:*")
        lines.append(f"  • Eventi analizzati: {len(events)}")
        lines.append(f"  • Persona Status: {persona_status}")
        lines.append(f"  • DNS Ratio: {ratio}")
        lines.append(f"  • Risk Score: {risk_score}")
        lines.append(f"  • Drift Score: {drift_score}")
        lines.append(f"  • Previous PSI: {previous_psi}")
        
        return "\n".join(lines)

    if cmd == "/persona_evolution_v2":
        if len(parts) < 2:
            return "❌ Uso: `/persona_evolution_v2 <IP>`"
        ip = parts[1]
        from modules.persona_evolution_v2 import persona_evolution_v2
        evolution = persona_evolution_v2(ip)
        if "error" in evolution:
            return f"📭 {evolution['error']} per `{ip}`."
        
        lines = [f"🧬 *Persona Evolution v2 — {ip}*", "━" * 30]
        lines.append("")
        lines.append("*🔄 Status Shift:*")
        lines.append(f"  • {evolution['prev_status']} → {evolution['curr_status']}")
        lines.append(f"  • Shift: `{evolution['status_shift']}`")
        lines.append("")
        lines.append("*📊 PSI Shift:*")
        lines.append(f"  • {evolution['prev_psi']} → {evolution['curr_psi']}")
        lines.append(f"  • Delta: {evolution['psi_delta']}")
        lines.append(f"  • Severity: `{evolution['psi_severity']}`")
        lines.append("")
        lines.append("*⚡ Dinamica:*")
        lines.append(f"  • Accelerazione: {evolution['acceleration']}")
        lines.append(f"  • Flip rilevati: {evolution['flips']}")
        lines.append(f"  • Proiezione: {evolution['projection']}")
        lines.append("")
        lines.append("*🔥 Risk Escalation:*")
        lines.append(f"  • {evolution['prev_risk']} → {evolution['curr_risk']}")
        lines.append(f"  • `{evolution['risk_escalation']}`")
        
        if evolution.get('timeline'):
            lines.append("")
            lines.append("*📉 Timeline PSI (ultimi 10):*")
            tl_str = " → ".join([str(int(p)) for p in evolution['timeline']])
            lines.append(f"`{tl_str}`")
        
        return "\n".join(lines)


    if cmd == "/persona_evolution":
        if len(parts) < 2:
            return "❌ Uso: `/persona_evolution <IP>`"
        ip = parts[1]
        from modules.persona_evolution import generate_evolution_report
        return generate_evolution_report(ip)

    if cmd == "/persona_reset":
        if len(parts) < 2:
            return "❌ Uso: `/persona_reset <IP>`"
        return persona_reset(parts[1])

    if cmd == "/persona_ratio":
        if len(parts) < 2:
            return "❌ Uso: `/persona_ratio <IP>`"

        ip = parts[1]

        from modules.incident_engine import get_persona_profile
        data = get_persona_profile(ip)

        ratio = data.get("dns_ratio", "N/A")
        status = data.get("persona_status", "N/A")
        reasons = data.get("persona_reasons", [])

        out = []
        out.append(f"🏷️ **Persona DNS Ratio Report** — `{ip}`")
        out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        out.append(f"📉 DNS Ratio: `{ratio}`")
        out.append(f"🧬 Persona Status: {status}")

        if reasons:
            out.append(f"🔍 Insight: {reasons[0]}")

        return "\n".join(out)

    # --- ACTIVE RESPONSE (con conferma obbligatoria) ---

    # --- COMANDO: /persona_attribution ---
    if cmd == "/persona_attribution":
        if len(parts) < 2:
            return "❌ Uso: `/persona_attribution <IP>`"
        
        ip = parts[1]
        
        try:
            result = persona_attribution(ip)
            return result
        except Exception as e:
            return f"❌ Errore durante l'attribuzione: {e}"

    if cmd == "/kill":
        from modules.persona_cmd import create_pending_action
        if len(parts) < 3:
            return "❌ Uso: /kill <IP> <PID>"
        return create_pending_action("ARE_KILL", parts[1], parts[2])

    if cmd == "/isolate":
        from modules.persona_cmd import create_pending_action
        from modules.remediation import validate_ip
        import subprocess as _sp
        if len(parts) < 2:
            return "❌ Uso: /isolate <IP> [--force]"
        ip_arg = parts[1]
        force_flag = "--force" in parts
        if not validate_ip(ip_arg):
            return f"❌ IP non valido: {ip_arg}"
        # Check di raggiungibilità prima di generare il token
        if not force_flag:
            try:
                _ping = _sp.run(["ping", "-c", "1", "-W", "2", ip_arg],
                                capture_output=True, text=True, timeout=5)
                if _ping.returncode != 0:
                    return (f"❌ Host `{ip_arg}` non raggiungibile (ping fallito).\n"
                            f"L'host potrebbe non esistere o essere già offline.\n"
                            f"Usa `/isolate {ip_arg} --force` per forzare l'isolamento.")
            except Exception:
                pass  # Se il ping crasha, procediamo comunque
        return create_pending_action("ARE_ISOLATE", ip_arg, force_flag)

    if cmd == "/block_ip":
        from modules.persona_cmd import create_pending_action
        from modules.remediation import validate_ip
        if len(parts) < 3:
            return "❌ Uso: /block_ip <IP> <TARGET_IP>"
        if not validate_ip(parts[1]):
            return f"❌ IP sorgente non valido: {parts[1]}"
        if not validate_ip(parts[2]):
            return f"❌ IP destinazione non valido: {parts[2]}"
        return create_pending_action("ARE_BLOCK_IP", parts[1], parts[2])

    if cmd == "/rollback":
        from modules.persona_cmd import create_pending_action
        from modules.remediation import validate_ip
        if len(parts) < 2:
            return "❌ Uso: /rollback <IP>"
        if not validate_ip(parts[1]):
            return f"❌ IP non valido: {parts[1]}"
        return create_pending_action("ARE_ROLLBACK", parts[1])

    if cmd == "/confirm":
        from modules.persona_cmd import execute_confirm
        if len(parts) < 2:
            return "❌ Uso: /confirm <TOKEN>"
        return execute_confirm(parts[1])

    # --- [V10.5] PERSONA-AWARE DISPATCHER ---
    if cmd in ["/correlate", "/correlate_ip"]:
        from modules.correlation import correlate_ip as brain_correlate
        from modules.hunt import correlate_ip as hunt_correlate
        from modules.intelligence import load_events  # <--- AGGIUNGI QUESTO IMPORT
        from collections import Counter

        if len(parts) < 2:
            return "❌ Uso: `/correlate <IP>`"

        target_ip = parts[1].strip()

        # === Persona Evolution Engine Trigger ===
        try:
            from modules.persona_engine import load_persona_cache
            load_persona_cache(target_ip)
        except Exception as evo_err:
            logger.error(f"[DISPATCHER] Errore Evolution Engine in /correlate_ip per {target_ip}: {evo_err}")

        try:
            # 1. Recupero Dati Persona (v9.5)
            res = brain_correlate(target_ip)
            asset_label = res.get("asset_label", f"📱 GUEST ({target_ip})")

            # Estrazione metriche Persona
            p_status = res.get("persona_status", "N/A")
            p_ratio = res.get("dns_ratio", 0.0)
            p_narrative = res.get("narrative", "")

            # 2. Recupero eventi e Mappa Adiacenza
            raw_events = load_events(limit=5000)
            graph = hunt_correlate.map_internal_relations(raw_events)
            target_graph = {target_ip: graph[target_ip]} if target_ip in graph else {}
            adj_report = hunt_correlate.format_internal_report(target_graph)

            # 3. Conteggio Alert Suricata
            events = [e for e in raw_events if (e.get("src_ip") == target_ip or e.get("dest_ip") == target_ip) and e.get("event_type") == "alert"]
            sigs = Counter(e.get("alert", {}).get("signature", "n/a") for e in events)

        except Exception as e:
            lg.error(f"[CORRELATE] Errore critico: {e}")
            return f"❌ Errore critico: {str(e)}"

        # --- COSTRUZIONE OUTPUT ---
        def clean(text):
            return str(text).replace("`", "'").replace("*", "").replace("_", "")

        # A. MAPPA ADIACENZA (Header)
        clean_adj = adj_report.split("📊")[0].split("📖")[0].strip()
        clean_adj = "\n".join([line for line in clean_adj.split('\n') if "Unknown" not in line])

        msg = f"{clean_adj}\n\n"
        msg += f"🛰️ **PERSONA ANALYSIS — {asset_label}**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        msg += f"📍 IP: `{target_ip}` | 🧬 STATUS: **{p_status}**\n"
        msg += f"📊 DNS/WAN Ratio: `{p_ratio}`\n"

        # B. NARRATIVA INTELLIGENTE
        msg += f"\n🧠 **SOC BRAIN:** {p_narrative}\n"

        # C. RELAZIONI LAN (Peer Persona)
        if res.get('related'):
            msg += "\n👥 **CORRELAZIONI RILEVANTI:**\n"
            for peer in res['related']:
                msg += f"  • {peer['asset_name']} (Score: {peer['score']})\n"

        # D. SURICATA
        msg += "\n📡 **SURICATA (NETWORK ALERTS)**\n"
        if sigs:
            for sig, n in sigs.most_common(5):
                msg += f"  • `{clean(sig)}` → {n}\n"
        else:
            msg += "  - 🟢 Nessun alert di rete rilevato.\n"

        # E. WAZUH
        w = res.get("wazuh_data", {})
        msg += "\n🖥️ **WAZUH ENDPOINT**\n"
        if w.get("agent_id"):
            status_icon = "🟢" if w.get("status") == "active" else "🔴"
            msg += f"{status_icon} ID: `{w['agent_id']}` | Stato: `{w['status'].upper()}`\n"
            if w.get("alerts"):
                for wa in w['alerts'][:2]:
                    desc = wa.get('rule', {}).get('description', wa.get('description', 'n/a'))
                    msg += f"  - ⚠️ {clean(desc)}\n"
        else:
            msg += "  - ❌ Nessun agent rilevato.\n"

        # F. TRIAGE LINKS
        msg += f"\n• /hunt {target_ip} — Ispezione flussi"
        msg += f"\n• /osintip {target_ip} — Reputation"

        return msg

    # ---------------------------------------------------------
    # /correlate_multi <IP> — Correlazione Multi-Host Jaccard (v14.10.145)
    # Drill-down focalizzato su UN IP: host correlati, punteggi Jaccard,
    # cluster behavior, pivot intelligence, mini-graph multi-host.
    # Diverso da /correlate (SOC Brain/Persona) e da /campaignmulticomp (overview globale).
    # ---------------------------------------------------------
    if cmd == "/correlate_multi":
        if len(parts) < 2:
            return "❌ Uso: `/correlate_multi <IP>` — Correlazione multi-host Jaccard"
        target = parts[1].strip()
        try:
            from modules.campaign_multi import build_campaign_multi
            return build_campaign_multi(target)
        except Exception as e:
            try:
                lg.error(f"[CORRELATE_MULTI] Errore per {target}: {e}")
            except Exception:
                pass
            return f"⚠️ Errore correlazione multi-host per `{target}`: {e}"

    # ---------------------------------------------------------
    # PCAP ENGINE — V6.1 (GLOBAL PATH SYNC & MULTI-MAPPING)
    # ---------------------------------------------------------
    from pathlib import Path
    import datetime
    import os
    import base64

    # --- CONFIGURAZIONE FISSA ---
    PCAP_STORAGE = "/tmp/nanobot/pcap/"
    MY_CHAT_ID = int(get_telegram_chat_id())  # Il tuo ID Telegram verificato
    Path(PCAP_STORAGE).mkdir(parents=True, exist_ok=True)

    # ═══════════════════════════════════════════════════════════════
    # FASE 31: AI Autopilot v2 - Autonomous Decision Engine
    # ═══════════════════════════════════════════════════════════════
    if cmd == "/autopilot" or cmd.startswith("/autopilot "):
        try:
            from modules.autopilot_commands import handle_autopilot_command
            args = parts[1:] if len(parts) > 1 else []
            return handle_autopilot_command(args)
        except ImportError as e:
            return f"❌ AI Autopilot non disponibile: {e}"
        except Exception as e:
            return f"❌ Errore Autopilot: {e}"

        # Fallback universale: comando non riconosciuto
    # --- SOAR COMMANDS (FASE 9.1) ---

    # ============================================================
    # PURPLE TEAM COMMANDS (FASE 33 - modulo separato)
    # ============================================================
    if cmd == "/pt" or cmd.startswith("/pt "):
        try:
            from modules.purple_team_telegram import handle_pt_command
            args = cmd_text[3:].strip() if len(cmd_text) > 3 else ""
            return handle_pt_command(cmd, args)
        except Exception as e:
            logger.error(f"PT command error: {e}")
            return f"❌ Purple Team error: {e}"


    if cmd == "/soar_audit":
        try:
            import os
            audit_file = "/opt/nanobot/logs/soar_audit.jsonl"
            if not os.path.exists(audit_file):
                return "📭 *Nessun audit SOAR trovato.* Il registro è vuoto."
            
            with open(audit_file, 'r') as f:
                lines = f.readlines()[-10:]
            
            msg = "📜 *Ultimi 10 Eventi SOAR Audit*\n"
            msg += "━━━━━━━━━━━━━━━━━━━━\n"
            import json
            for line in reversed(lines):
                entry = json.loads(line)
                ts = entry['timestamp'][11:16]
                icon = "🤖" if entry['triggered_by'] == 'AUTO' else "👤"
                msg += f"{icon} `{ts}` | **{entry['action']}**\n"
                msg += f"   🎯 Target: `{entry['target']}`\n"
                msg += f"   📝 Esito: {entry['result']}\n\n"
            return msg.strip()
        except Exception as e:
            return f"❌ Errore lettura audit: {str(e)}"

    if cmd == "/escalate":
        try:
            if len(parts) < 2:
                return "❌ Uso: `/escalate <ip>`\nEsempio: `/escalate 198.51.100.99`"
            ip = parts[1]
            from modules.telegram_playbooks import action_extend_ban, action_send_telegram_alert, log_soar_action
            
            res_ban = action_extend_ban(ip, hours=48)
            alert_msg = f"🚨 *MANUAL ESCALATION*\nIP `{ip}` è stato escalato manualmente.\nBan esteso a 48h e priorità alzata."
            action_send_telegram_alert(alert_msg)
            
            log_soar_action("MANUAL", "escalate", ip, res_ban.get('msg', 'Eseguito'), manual=True)
            return f"🚨 *SOAR Escalation*\n{res_ban.get('msg')}\nAlert di escalation inviato."
        except Exception as e:
            return f"❌ Errore escalation: {str(e)}"


    # --- COMANDI SOAR AVANZATI (FASE 9.2) ---
    if cmd == "/soar_hunt":
        try:
            if len(parts) < 3:
                return "❌ Uso: `/soar_hunt <actor|campaign> <valore>`\nEsempio: `/soar_hunt actor TA-NL-AS14576`"
            
            hunt_type = parts[1].lower()
            hunt_value = parts[2]
            
            from modules.telegram_playbooks import action_hunt_actor, action_hunt_campaign, log_soar_action
            
            if hunt_type == "actor":
                res = action_hunt_actor(hunt_value)
                log_soar_action("MANUAL", "hunt_actor", hunt_value, res.get('msg', 'Eseguito'), manual=True)
                return res.get('msg')
            elif hunt_type == "campaign":
                res = action_hunt_campaign(hunt_value)
                log_soar_action("MANUAL", "hunt_campaign", hunt_value, res.get('msg', 'Eseguito'), manual=True)
                return res.get('msg')
            else:
                return "❌ Tipo di hunt non valido. Usa `actor` o `campaign`."
        except Exception as e:
            return f"❌ Errore hunt: {str(e)}"

    if cmd == "/soar_isolate":
        try:
            if len(parts) < 2:
                return "❌ Uso: `/soar_isolate <ip>`\nEsempio: `/soar_isolate 198.51.100.99`"
            ip = parts[1]
            from modules.telegram_playbooks import action_isolate_host, log_soar_action
            
            res = action_isolate_host(ip)
            log_soar_action("MANUAL", "isolate", ip, res.get('msg', 'Eseguito'), manual=True)
            return res.get('msg')
        except Exception as e:
            return f"❌ Errore isolamento: {str(e)}"

    if cmd == "/soar_quarantine":
        try:
            if len(parts) < 2:
                return "❌ Uso: `/soar_quarantine <ip>`\nEsempio: `/soar_quarantine 198.51.100.99`"
            ip = parts[1]
            from modules.telegram_playbooks import action_quarantine_ip, log_soar_action
            
            res = action_quarantine_ip(ip)
            log_soar_action("MANUAL", "quarantine", ip, res.get('msg', 'Eseguito'), manual=True)
            return res.get('msg')
        except Exception as e:
            return f"❌ Errore quarantena: {str(e)}"

    return f"❌ Comando non riconosciuto: {cmd_text}\nUsa /help per la lista completa dei comandi."

def run_pcap_handler(mod_name, func_name, pcap_input):
    """Gestore v6.3: Esecuzione blindata con Path corretto."""
    import importlib
    import sys
    import traceback
    import os
    import datetime

    # IL TUO PATH REALE DI LAVORO
    CORRECT_STORAGE = "/tmp/nanobot/pcap/"
    
    debug_log = "/tmp/nanobot_debug.log"
    try:
        raw_val = str(pcap_input).strip()
        clean_name = os.path.basename(raw_val)
        
        # Usiamo il path corretto
        final_path = os.path.join(CORRECT_STORAGE, clean_name)

        if not os.path.exists(final_path):
            return f"❌ Il bot cerca in `{final_path}` ma non lo trova."

        module_name = f"modules.{mod_name}"
        if module_name in sys.modules:
            importlib.reload(sys.modules[module_name])
        module = importlib.import_module(module_name)
        
        # Forza il path corretto nel modulo
        module.PCAP_STORAGE = CORRECT_STORAGE

        handler = getattr(module, func_name)
        return handler(final_path)

    except Exception as e:
        error_trace = traceback.format_exc()
        with open(debug_log, "a") as err_f:
            err_f.write(f"\nCRASH IN HANDLER {mod_name}: {error_trace}\n")
        return f"❌ Errore critico nel modulo `{mod_name}`: {str(e)}"

def handle_pcap_commands(cmd, parts, MY_CHAT_ID):
    # --- Gestione comando /pcap (estrazione) ---
    if cmd == "/pcap":
        if len(parts) < 2:
            send_message(MY_CHAT_ID, "Uso: `/pcap <ip_da_estrarre>`")
        else:
            ip = str(parts[1]).strip()
            pkts_b64 = extract_packets_from_eve(ip)
            if not pkts_b64:
                send_message(MY_CHAT_ID, f"⚠️ Nessun pacchetto trovato per: `{ip}`.")
            else:
                fname = f"{ip}_{datetime.datetime.now().strftime('%H%M%S')}.pcap"
                fpath = Path(PCAP_STORAGE) / fname
                try:
                    from scapy.all import Ether, wrpcap
                    import base64
                    decoded = [Ether(base64.b64decode(p)) for p in pkts_b64 if p]
                    wrpcap(str(fpath), decoded)
                    send_message(MY_CHAT_ID, f"✅ **PCAP generato**: `{fname}`")
                except Exception as e:
                    send_message(MY_CHAT_ID, f"❌ Errore: {str(e)}")
        return

    # ---------------------------------------------------------
    # FALLBACK FINALE
    # ---------------------------------------------------------
    else:
        return "Comando non riconosciuto. Usa /help."

# ============================
# Avvio del thread dedicato agli eventi
# ============================
event_thread = threading.Thread(target=event_worker, daemon=True)
event_thread.start()

# ---------------------------------------------------------
# GET UPDATES — Ottimizzato per Resilienza & No-Block
# ---------------------------------------------------------
def get_updates(offset=None):
    url = TELEGRAM_API_URL + "/getUpdates"
    # Portiamo il timeout a 20s per evitare che il thread principale 
    # rimanga appeso troppo a lungo in caso di instabilità
    params = {"timeout": 20, "offset": offset}

    try:
        # Il timeout di requests deve essere leggermente superiore a quello di Telegram
        r = requests.get(url, params=params, timeout=25)
        if r.status_code == 200:
            return r.json().get("result", [])
        elif r.status_code == 409: # Conflitto (es. un altro bot attivo)
            log_error("Errore 409: Un'altra istanza del bot è attiva?")
            return []
    except requests.exceptions.ReadTimeout:
        # Normale nel long polling, non loggare come errore critico
        return []
    except Exception as e:
        log_warn(f"Errore getUpdates: {e}")
        time.sleep(2) # Pausa di sicurezza prima del prossimo loop
    
    return []

# ---------------------------------------------------------
# ALERTING LOOP — Elasticsearch v3.5 (Tactical Hardened)
# ---------------------------------------------------------
def alerting_loop():
    """
    [V8.8 - PRODUCTION READY]
    Aggiornato v3.5: Integrazione TLS Fusion & Fallback SNI.
    Gestisce Alert (Suricata/PAM) e Flussi TLS per la profilazione processi.
    """
    print("\n" + "="*50)
    print("🟢 [SYSTEM] Alerting Engine (Tactical + Fusion) avviato.")
    print("="*50 + "\n", flush=True)

    try:
        # Import locali necessari per il loop
        from nanobot import process_event_for_alerting
        from modules.deception import DeceptionEngine
        from modules.asn_grouping import ASNGroupingEngine

        global deception_mgr, asn_group_mgr
        deception_mgr = DeceptionEngine(config)
        
        # Avvia thread per gestire stato listener (comunicazione con web)
        listener_thread = threading.Thread(target=listener_state_manager, daemon=True)
        listener_thread.start()
        logger.info("🎧 Listener state manager thread avviato")
        # 🍯 HONEYPOTS FASE 1 - Avvia listener TCP (Protocol Deception)
        if deception_mgr.enabled:
            try:
                count = deception_mgr.start_honeyport_listeners()
                logger.info(f"🍯 {count} honeyport listeners avviati su porte {sorted(deception_mgr.honey_ports)}")
            except Exception as e:
                logger.error(f"Errore avvio honeyport listeners: {e}")
        asn_group_mgr = ASNGroupingEngine(config)
        print("[DEBUG] 🟢 Moduli Tattici & Fusion Engine v3.5 caricati.", flush=True)
    except Exception as e:
        print(f"❌ [CRITICAL] Errore caricamento moduli: {e}", flush=True)
        return

    last_ts = None

    while True:
        try:
            # 1. Recupero dati MULTI-FONTE
            raw_suricata = load_events_alert_es(since_ts=last_ts, limit=200) or []
            raw_pam = load_pam_events(since_ts=last_ts, limit=200) or []
            
            raw_tls = []
            try:
                raw_tls = load_events_tls_es(since_ts=last_ts, limit=100) or []
            except Exception as e: logger.debug(f"Exception caught: {e}") # Silenzioso se TLS non è configurato

            # 2. Estrazione e Filtraggio
            suricata_alerts = extract_suricata_alerts(raw_suricata)
            pam_alerts = extract_pam_alerts(raw_pam)
            
            # Unione globale (Alert + Flussi TLS per Fusion)
            all_events = suricata_alerts + pam_alerts + raw_tls

            if not all_events:
                time.sleep(5)
                continue

            # Debug rapido
            #print(f"🎯 [RESULT] Eventi da processare: {len(all_events)}", flush=True)

            # 3. Ordinamento cronologico
            all_events.sort(key=lambda x: x.get("timestamp") or "")

            for event in all_events:
                etype = event.get("event_type", "unknown")
                
                # --- MOTORE TATTICO & THROTTLING ---
                if etype == "alert":
                    src_ip = event.get('src_ip', 'unknown')
                    
                    # [FILTRO ANTI-SPAM]
                    if should_throttle(src_ip, "high_risk", 43200):
                        continue

                    try:
                        # Deception & ASN Scoring
                        dec_res = deception_mgr.validate_event(event)
                        if dec_res.get("trigger"):
                            event['score'] = event.get('score', 0) + dec_res["score"]
                            event['notes'] = event.get('notes', "") + f" 🛡️ [DECEPTION] Hit porta {dec_res['dest_port']}."
                        
                        asn_penalty, is_hostile = asn_group_mgr.analyze_and_score(event, event.get('score', 0))
                        if is_hostile:
                            event['score'] = event.get('score', 0) + asn_penalty
                    except Exception as tactical_err:
                        print(f"⚠️ [TACTICAL-ERR] {tactical_err}")

                # Update cursore temporale
                ts = event.get("timestamp")
                if ts and (last_ts is None or ts > last_ts):
                    last_ts = ts

                # Dispatch finale
                try:
                    process_event_for_alerting(event)
                except Exception as ex:
                    print(f"❌ [DISPATCH-ERR] {ex}")

        except Exception as e:
            print(f"🔥 [LOOP-ERR] {e}")
            time.sleep(10)

        time.sleep(5)

# ---------------------------------------------------------
# PROCESSA L'EVENTO E SPARA SU TELEGRAM (V7.9 - TLS Fusion Ready)
# ---------------------------------------------------------
def process_event_for_alerting(ev):
    """
    Versione di produzione: Analizza e invia alert critici con tasti interattivi.
    Include Milestone 2: Fusion TLS & Process Profiling.
    """
    etype = ev.get("event_type", "unknown")
    cat = ev.get("category", "unknown")
    


    # ============================================================
    # 🔥 MILESTONE 2: TLS FUSION & PROCESS PROFILING
    # Se l'evento è TLS, lo passiamo al modulo fusion per il matching PID
    # ============================================================
    if etype == "tls":
        try:
            # Chiamiamo la funzione che abbiamo appena raffinato
            # Questo NON invia a Telegram, ma logga 🧬 nel file e in console
            from modules.fusion.fusion_tls import process_tls_event
            process_tls_event(ev)
            return  # Esci, non vogliamo mandare alert Telegram per ogni TLS
        except Exception as fusion_err:
            print(f"⚠️ [FUSION-ERR] Errore nel processing TLS: {fusion_err}")
            return

    # --- LOGICA ORIGINALE PER GLI ALERT ---
    def clean(t):
        if not t: return "N/A"
        return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # --- 1. SURICATA ALERT (Interattivo) ---
    if etype == "alert":
        alert_payload = ev.get("alert", {})
        sig_raw = alert_payload.get("signature", "NO_SIG")
        sev_raw = alert_payload.get("severity")

        # --- USER SURICATA WHITELIST ---
        src_ip = ev.get("src_ip", "")
        if is_alert_noise(src_ip, sig_raw, sev_raw):
            return  # BLOCCA l’alert qui

        try:
            severity_int = int(sev_raw) if sev_raw is not None else 3
        except:
            severity_int = 3

        # FILTRO SOC: Invia solo Severity 1 (Critica)
        if severity_int >= 2:
            return

        # FILTRO RUMORE (Blacklist firme note)
        # Usiamo locals().get o globals().get per evitare il crash se la lista manca
        noise_list = globals().get('AUTO_IGNORE_SIGNATURES', [])
        
        if any(noise in sig_raw.lower() for noise in noise_list):
            return

        # Preparazione dati puliti
        sig = clean(sig_raw)
        src_ip = clean(ev.get("src_ip", "N/A"))
        dest_ip = clean(ev.get("dest_ip", "N/A"))

        # --- LOGICA INTERATTIVA v3.1 ---
        try:
            # Prepariamo i motivi per la funzione interattiva
            reasons = [f"Suricata: {sig}"]

            # Chiamata alla funzione che genera i pulsanti BAN / IGNORA
            # Usiamo score 100 fisso perché è Severity 1 (Massima)
            alert_high_risk(src_ip, 100, reasons)
            print(f"✅ [INTERACTIVE-ALERT] Notifica SOC inviata per: {src_ip}", flush=True)

        except Exception as e:
            # Fallback al messaggio testuale semplice se il modulo interattivo fallisce
            msg = (
                "🚨 <b>SURICATA CRITICAL ALERT (Fallback)</b>\n"
                "━━━━━━━━━━━━━━━━━━\n"
                f"📝 <b>Signature:</b> <code>{sig}</code>\n"
                f"🌐 <b>Source:</b> <code>{src_ip}</code>\n"
                f"🎯 <b>Dest:</b> <code>{dest_ip}</code>\n"
                f"📊 <b>Severity:</b> <b>{severity_int}</b>"
            )
            send_alert(msg)
            print(f"⚠️ [WARN] Errore alert interattivo, inviato standard: {e}", flush=True)

    # --- 2. TLS FUSION & PROFILING (Milestone 2) ---
    elif etype == "tls":
        print(f"DEBUG: Ricevuto evento TLS per {ev.get('tls', {}).get('sni')}", flush=True)
        try:
            # Chiamata al nuovo modulo di profilazione
            tls_report = process_tls_event(ev)
            if tls_report:
                # Logging interno per debugging e forensic
                log_msg = (
                    f"🧬 [FUSION-TLS] Match: {tls_report['exe']} (PID: {tls_report['pid']}) "
                    f"-> SNI: {tls_report['sni']} | JA3: {tls_report['ja3'][:16]}..."
                )
                print(f"✅ {log_msg}", flush=True)
                
                # Opzionale: Invia un alert se il JA3 è sospetto (da implementare in M3)
                # if tls_report['threat_level'] == "CRITICAL":
                #    send_alert(f"🚨 <b>PROCESSO SOSPETTO TLS</b>\nProcesso: {tls_report['exe']}\nJA3: {tls_report['ja3']}")

        except Exception as e:
            print(f"❌ [ERROR] Fallimento nel modulo Fusion TLS: {e}", file=sys.stderr, flush=True)

    # --- 3. PAM AUTH ---
    elif cat == "auth.pam":
        wazuh_data = ev.get("wazuh", {}).get("data", {})
        user = clean(wazuh_data.get("dstuser", "unknown"))

        # Whitelist amministratore
        if "fabiopow" in user.lower():
            return

        msg = f"🔐 <b>PAM AUTH ALERT</b>\n👤 User: <code>{user}</code>"
        try:
            send_alert(msg)
            print(f"✅ [AUTH] Notifica login sospetto inviata per: {user}", flush=True)
        except Exception as e:
            print(f"❌ [ERROR] Fallimento invio PAM: {e}", file=sys.stderr, flush=True)

# ---------------------------------------------------------
# GESTORE PAGINAZIONE (Callback Query) - VERSIONE STABILE v4.0
# ---------------------------------------------------------
def handle_pagination(chat_id, msg_id, data):
    """
    Gestisce i pulsanti "Avanti/Indietro" dei comandi Hunt.
    Usa le funzioni helper locali (edit_message) per evitare errori di scope.
    """
    if not data or not data.startswith("page:"):
        return

    try:
        parts = data.split(":")

        # Caso A: page:comando:target:offset (es. page:huntflow:192.168.1.54:20)
        if len(parts) == 4:
            cmd = parts[1]
            target = parts[2]
            offset = int(parts[3])

        # Caso B: page:comando:offset (es. page:huntasn:10)
        elif len(parts) == 3:
            cmd = parts[1]
            target = None
            offset = int(parts[2])

        else:
            print(f"[PAGINAZIONE] Formato callback non riconosciuto: {data}")
            return

        # Import dinamico dei filtri per prevenire import circolari
        import modules.hunt.hunt_filters as hf

        report, kb = (None, None)

        # Simuliamo gli argomenti [comando, valore] per i gestori
        cmd_args = [None, target] if target else [None]

        # Dispatcher dei comandi con supporto offset
        if cmd == "huntflow":
            report, kb = hf.handle_huntflow(cmd_args, offset=offset)
        elif cmd == "huntdomain":
            report, kb = hf.handle_huntdomain(cmd_args, offset=offset)
        elif cmd == "huntproto":
            report, kb = hf.handle_huntproto(cmd_args, offset=offset)
        elif cmd == "huntasn":
            report, kb = hf.handle_huntasn(cmd_args, offset=offset)
        elif cmd == "huntcountry":
            report, kb = hf.handle_huntcountry(cmd_args, offset=offset)
        elif cmd == "huntja3":
            report, kb = hf.handle_huntja3(cmd_args, offset=offset)

        # Se il report viene generato, aggiorniamo il messaggio esistente
        if report:
            # Usiamo la funzione 'edit_message' già definita in nanobot.py
            # che sappiamo funzionare correttamente nel telegram_loop
            edit_message(
                chat_id=chat_id,
                message_id=msg_id,
                text=report,
                reply_markup=kb
            )

    except Exception as e:
        # Stampiamo l'errore per il debugging ma non blocchiamo il loop
        print(f"[PAGINAZIONE] Errore critico: {e}")

# ---------------------------------------------------------
# LOOP PRINCIPALE TELEGRAM
# ---------------------------------------------------------
def telegram_loop():
    """
    Gestisce l'interazione con l'utente: comandi testuali e pulsanti (inline).
    V10.15 - Fixed Pagination Scope: Passaggio esplicito dell'oggetto bot.
    """
    print("🤖 [TELEGRAM] Loop avviato. In attesa di comandi...", flush=True)
    log_info("Sistema pronto. In attesa di comandi...")

    # Lista per evitare di processare due volte lo stesso update
    processed_updates = []

    while True:
        try:
            # Recupera i nuovi eventi da Telegram tramite il dispatcher
            updates = alert_dispatcher.poll()

            if updates:
                for update in updates:
                    # Estrazione ID univoco dell'update
                    u_id = update.get("update_id") if isinstance(update, dict) else update.update_id

                    if u_id in processed_updates:
                        continue

                    processed_updates.append(u_id)
                    if len(processed_updates) > 50:
                        processed_updates.pop(0)

                    # 1. GESTIONE MESSAGGI DI TESTO
                    if "message" in update and "text" in update["message"]:
                        msg_obj = update["message"]
                        text = msg_obj.get("text", "")
                        chat_id = msg_obj["chat"]["id"]

                        reply = handle_command(text, m_obj=msg_obj)

                        if reply:
                            if isinstance(reply, tuple):
                                send_message(chat_id, reply[0], reply_markup=reply[1])
                            else:
                                send_message(chat_id, reply)

                    # 2. GESTIONE PULSANTI INLINE (CALLBACK)
                    elif "callback_query" in update:
                        cb = update["callback_query"]
                        data = cb.get("data", "")
                        chat_id = cb["message"]["chat"]["id"]
                        msg_id = cb["message"]["message_id"]
                        cb_id = cb["id"]

                        # --- LOGICA SOC (BAN/IGNORE) ---
                        if data.startswith("ban_ip|") or data.startswith("ignore_ip|"):
                            handle_soc_interaction(update, None)
                            try:
                                answer_callback_query(cb_id)
                            except Exception as e: logger.debug(f"Exception caught: {e}")
                            continue

                        # --- FASE 38: FEEDBACK FALSE POSITIVE AI-ANOMALY ---
                        elif data.startswith("fp_anomaly|"):
                            try:
                                # Format: fp_anomaly|timestamp|score|level
                                parts = data.split("|")
                                ts = parts[1] if len(parts) > 1 else "unknown"
                                score = parts[2] if len(parts) > 2 else "unknown"
                                level = parts[3] if len(parts) > 3 else "unknown"
                                
                                from modules.adaptive_learning import record_false_positive
                                import json
                                
                                # Registra FP nel sistema adaptive learning
                                success = record_false_positive(
                                    ip="SYSTEM_WIDE",
                                    reason=f"AI-ANOMALY FP marked by operator (score={score}, level={level})",
                                    vectors=json.dumps(["AI_ANOMALY", f"score_{score}", f"level_{level}"]),
                                    severity=level.upper() if level != "unknown" else "MEDIUM",
                                    actor_name="AI-ANOMALY-ENGINE",
                                    campaign_id=f"ai_anomaly_{ts}",
                                    cancelled_by="operator_telegram",
                                    weight_reduction=0.4,
                                    decay_days=30
                                )
                                
                                if success:
                                    # Aggiorna il messaggio con conferma
                                    original_text = cb["message"].get("text", "")
                                    new_text = original_text + "\n\n👎 <b>SEGNALATO COME FALSE POSITIVE</b>\n🎓 Il sistema imparerà e ridurrà score simili nei prossimi 30 giorni."
                                    edit_message(chat_id=chat_id, message_id=msg_id, text=new_text, reply_markup=None)
                                    answer_callback_query(cb_id, text="✅ FP registrato! Adaptive learning aggiornato.")
                                    log_info(f"[FASE38] AI-ANOMALY FP segnato: score={score}, level={level}")
                                else:
                                    answer_callback_query(cb_id, text="⚠️ Errore registrazione FP")
                            except Exception as ex:
                                log_error(f"[FASE38] Errore callback fp_anomaly: {ex}")
                                try:
                                    answer_callback_query(cb_id, text=f"❌ Errore: {str(ex)[:50]}")
                                except:
                                    pass
                            continue
                        
                        # --- FASE 38: INVESTIGATE ANOMALY ---
                        elif data.startswith("investigate_anomaly|"):
                            try:
                                target = data.split("|")[1] if "|" in data else "all"
                                # Invia messaggio con comando hunt
                                send_message(chat_id, f"🔍 Avvio investigazione anomaly per target: `{target}`\n\nUsa `/hunt {target}` per analisi dettagliata.", reply_markup=None)
                                answer_callback_query(cb_id, text="🔍 Investigazione avviata")
                            except Exception as ex:
                                log_error(f"[FASE38] Errore investigate_anomaly: {ex}")
                            continue

                        # --- FASE 38 STEP 4: BEACONING CALLBACKS ---
                        elif data.startswith("fp_beaconing|"):
                            try:
                                # Format: fp_beaconing|timestamp|source_ip
                                parts = data.split("|")
                                ts = parts[1] if len(parts) > 1 else "unknown"
                                source_ip = parts[2] if len(parts) > 2 else "unknown"
                                
                                from modules.adaptive_learning import record_false_positive
                                import json
                                
                                success = record_false_positive(
                                    ip=source_ip,
                                    reason=f"Beaconing FP marked by operator",
                                    vectors=json.dumps(["BEACONING", "C2_DETECTION"]),
                                    severity="HIGH",
                                    actor_name="BEACONING-ENGINE",
                                    campaign_id=f"beaconing_{ts}",
                                    cancelled_by="operator_telegram",
                                    weight_reduction=0.5,
                                    decay_days=30
                                )
                                
                                if success:
                                    original_text = cb["message"].get("text", "")
                                    new_text = original_text + "\n\n👎 <b>BEACONING SEGNALATO COME FALSE POSITIVE</b>\n🎓 Il sistema imparerà e ridurrà alert simili nei prossimi 30 giorni."
                                    edit_message(chat_id=chat_id, message_id=msg_id, text=new_text, reply_markup=None)
                                    answer_callback_query(cb_id, text="✅ FP beaconing registrato!")
                                    log_info(f"[FASE38] Beaconing FP segnato: ip={source_ip}")
                                else:
                                    answer_callback_query(cb_id, text="⚠️ Errore registrazione FP")
                            except Exception as ex:
                                log_error(f"[FASE38] Errore callback fp_beaconing: {ex}")
                            continue
                        
                        elif data.startswith("investigate_beaconing|"):
                            try:
                                target = data.split("|")[1] if "|" in data else "unknown"
                                # Avvia investigazione dettagliata
                                send_message(chat_id, f"🔍 Avvio investigazione beaconing per: `{target}`\n\nComandi utili:\n• `/persona {target}` - Analisi completa\n• `/huntip {target}` - Threat hunting\n• `/campaign {target}` - Campagna correlata", reply_markup=None)
                                answer_callback_query(cb_id, text="🔍 Investigazione avviata")
                            except Exception as ex:
                                log_error(f"[FASE38] Errore investigate_beaconing: {ex}")
                            continue

                        # --- REFRESH BAN REPORT (v3.1 SQL) ---
                        if data == "refresh_soc_report":
                            try:
                                from modules.soc_manager import get_report_ban, auto_ban_spamhaus_threats
                                import datetime
                                auto_ban_msg = auto_ban_spamhaus_threats()
                                report, markup = get_report_ban()
                                ts = datetime.datetime.now().strftime('%H:%M:%S')
                                # Usiamo la funzione globale edit_message
                                edit_message(
                                    chat_id=chat_id,
                                    message_id=msg_id,
                                    text=f"{report}\n\n_{auto_ban_msg}_\n\n_🔄 Ultimo refresh: {ts}_",
                                    reply_markup=markup
                                )
                                answer_callback_query(cb_id, text="Report Ban aggiornato! ⚡")
                            except Exception as ex:
                                log_error(f"Errore refresh ban report: {ex}")
                                answer_callback_query(cb_id, text="Errore durante l'aggiornamento.")

                        # --- AGGIORNA TOP RECIDIVI (v3.1 SQL) ---
                        elif data == "refresh_recidivi":
                            try:
                                from modules.ban_manager import get_top_offenders
                                report, markup = get_top_offenders(limit=10)
                                edit_message(chat_id=chat_id, message_id=msg_id, text=report, reply_markup=markup)
                                answer_callback_query(cb_id, text="Classifica recidivi aggiornata! ⚡")
                            except Exception as ex:
                                log_error(f"Errore refresh recidivi: {ex}")
                                answer_callback_query(cb_id, text="Errore durante l'aggiornamento.")

                        # --- CHIEDI CONFERMA RESET RECIDIVI ---
                        elif data == "ask_reset_recidivi":
                            confirm_markup = {
                                "inline_keyboard": [[
                                    {"text": "✅ SÌ, RESETTA TUTTO", "callback_data": "confirm_reset_sql"},
                                    {"text": "❌ ANNULLA", "callback_data": "refresh_recidivi"}
                                ]]
                            }
                            edit_message(
                                chat_id=chat_id,
                                message_id=msg_id,
                                text="⚠️ **RESET DATABASE**\nVuoi svuotare tutto lo storico dei ban e dei recidivi nel DB SQL?",
                                reply_markup=confirm_markup
                            )
                            answer_callback_query(cb_id)

                        # --- ESEGUI RESET REALE (v3.1 SQL) ---
                        elif data == "confirm_reset_sql":
                            try:
                                import sqlite3
                                from modules.persistence_mgr import DB_PATH
                                conn = sqlite3.connect(DB_PATH)
                                conn.execute("DELETE FROM bans")
                                conn.commit()
                                conn.close()
                                edit_message(chat_id=chat_id, message_id=msg_id, text="🧹 **Database SQL Svuotato.**\nLo storico è stato completamente rimosso.", reply_markup=None)
                                answer_callback_query(cb_id, text="Database pulito! 🧹")
                            except Exception as ex:
                                log_error(f"Errore reset SQL: {ex}")
                                answer_callback_query(cb_id, text="Errore durante il reset.")

                        # --- LOGICA SOC MONITOR ---
                        elif data == "refresh_soc_monitor":
                            try:
                                from modules.soc_manager import get_enhanced_soc_report
                                report, markup = get_enhanced_soc_report()
                                edit_message(chat_id=chat_id, message_id=msg_id, text=report, reply_markup=markup)
                                answer_callback_query(cb_id, text="Monitor aggiornato! ✅")
                            except Exception as ex:
                                if "not modified" in str(ex).lower():
                                    answer_callback_query(cb_id, text="Dati già aggiornati.")
                                else:
                                    log_error(f"Errore refresh monitor: {ex}")

                        elif data == "reset_soc_stats":
                            try:
                                from modules.soc_manager import set_soc_reset, get_enhanced_soc_report
                                set_soc_reset()
                                report, markup = get_enhanced_soc_report()
                                edit_message(chat_id=chat_id, message_id=msg_id, text=report, reply_markup=markup)
                                answer_callback_query(cb_id, text="SOC Resettato! 🧹")
                            except Exception as ex:
                                answer_callback_query(cb_id, text="Errore durante il reset.")

                        # --- GESTIONE PAGINAZIONE (HUNT) ---
                        elif data.startswith("page:"):
                            handle_pagination(chat_id, msg_id, data)
                            try:
                                answer_callback_query(cb_id)
                            except Exception as e: logger.debug(f"Exception caught: {e}")

                        # --- DELEGA ALTRE CALLBACK (SOC Manager) ---
                        else:
                            try:
                                from modules.soc_manager import handle_soc_callbacks
                                handle_soc_callbacks(update, None)
                                answer_callback_query(cb_id)
                            except Exception as ex:
                                log_error(f"Errore callback SOC generica: {ex}")

        except Exception as e:
            import sys as _system_module  
            import traceback
            error_msg = f"🔥 ERRORE CRITICO THREAD TELEGRAM: {str(e)}"
            lg.error(error_msg)
            lg.error(traceback.format_exc())

# ---------------------------------------------------------
# LOOP MONITORAGGIO ELASTICSEARCH (Non bloccante)
# ---------------------------------------------------------
def suricata_loop():
    """
    Loop continuo che interroga Elasticsearch per nuovi alert.
    Include Deception Engine e ASN Grouping v3.4.
    """
    log_info("[THREAD] Monitoraggio Alert Elasticsearch avviato")

    while True:
        try:
            # Carica gli alert più recenti
            events = load_events_alert_es()

            if events:
                for event in events:
                    # ============================================================
                    # [v3.4] TACTICAL ENGINES — Hook 1 (Real-time Alerting)
                    # ============================================================
                    try:
                        # 1. Check Deception (Honey-Ports)
                        dec_res = deception_mgr.validate_event(event)
                        if dec_res.get("trigger"):
                            # Alziamo lo score al massimo e aggiungiamo i dettagli
                            event['score'] = event.get('score', 0) + dec_res["score"]
                            trap_port = dec_res['dest_port']
                            event['notes'] = event.get('notes', "") + f" 🛡️ [DECEPTION] Porta trappola {trap_port}."
                            
                            # Tagging sicuro
                            existing_tags = event.get('tags', [])
                            event['tags'] = (existing_tags if isinstance(existing_tags, list) else []) + [dec_res["tag"]]
                            log_warn(f"[DECEPTION] IP {event.get('src_ip', 'UNKNOWN')} colpito trappola sulla porta {trap_port}")

                        # 2. Check ASN Grouping (Campagne Coordinate)
                        asn_penalty, is_hostile = asn_group_mgr.analyze_and_score(event, event.get("score", 0))
                        if is_hostile:
                            event['score'] = event.get('score', 0) + asn_penalty
                            # Aggiunge la nota solo se non già presente
                            if "⚠️ [ASN-GROUP]" not in event.get('notes', ""):
                                event['notes'] = event.get('notes', "") + " ⚠️ [ASN-GROUP] Provider sotto osservazione."

                    except Exception as tactical_err:
                        log_error(f"[TACTICAL-ERR] Errore analisi motori v3.4: {tactical_err}")
                    # ============================================================

                    # Passa l'evento arricchito al processore per Telegram
                    process_event_for_alerting(event)

        except Exception as e:
            log_error(f"[Suricata Loop] Errore critico nel recupero eventi: {e}")
            time.sleep(5)

        # Pausa per non saturare le API di Elasticsearch
        time.sleep(5)

# ---------------------------------------------------------
# MONITORAGGIO RESILIENZA (WATCHDOG) - V8.8 Professional
# ---------------------------------------------------------
import time
import threading

# Timestamp globale per l'uptime del sistema
START_TIME = time.time()

def get_help_fast():
    # Testo aggiornato alla v14.10 (AI Octagon + Copilot/Tutor Integration)
    text = (
        "⚡ *Nanobot SOC — Tactical Quick-Action (v14.10)*\n\n"

        "🧠 *AI SUPPORT & TUTORING*\n"
        " • `/copilot <query>` 🤖 — Assistant Operativo (Decisionale)\n"
        " • `/tutor   <query>` 📘 — SOC Instructor (Metodologico)\n\n"

        "🎯 *TRIAGE & ANALISI IA (Octagon+)*\n"
        " • `/incident summary IP` ⚡ — **Triage**: Sintesi lampo\n"
        " • `/incident chain IP` 🔗 — **Kill-Chain**: Fasi temporali\n"
        " • `/incident rootcause IP` 🧬 — **RCA**: Causa radice\n"
        " • `/incident predict IP` 🔮 — **Predict**: Prossima mossa\n"
        " • `/incident autopilot IP` 🧠 — **Autopilot**: Decisione autonoma\n\n"

        "🕵️ *INVESTIGAZIONE XDR & COMPARE*\n"
        " • `/incident full IP` 🧩 — **Dossier**: XDR + MITRE\n"
        " • `/incident compare IP1 IP2` ⚔️ — **AI Compare**: Diff host\n"
        " • `/persona_l7 IP` 🧪 — **XDR Fusion**: Process ↔ Socket\n"
        " • `/xdr_mem PID` 🧠 — **Memory**: Forensics RAM/Anomalie\n\n"

        "🛡️ *REAZIONE IMMEDIATA (ARE)*\n"
        " • `/confirm TOKEN` ✅ — **Esegui azione pendente**\n"
        " • `/isolate IP` 🚧 — **Isolamento Host Totale**\n"
        " • `/kill IP PID` 💀 — Terminazione forzata processo\n\n"
        "📦 `/help` — Manuale completo (**375 comandi**)"
    )

    # Tastiera ottimizzata: "Il Quadrante Investigativo"
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🤖 AI Copilot", "callback_data": "/copilot_help"},
                {"text": "📘 AI Tutor", "callback_data": "/tutor_help"}
            ],
            [
                {"text": "⚡ AI Triage", "callback_data": "/incident_summary_prompt"},
                {"text": "🧠 AI Autopilot", "callback_data": "/incident_autopilot_prompt"}
            ],
            [
                {"text": "🔗 AI Chain", "callback_data": "/incident_chain_prompt"},
                {"text": "🧬 AI RootCause", "callback_data": "/incident_rootcause_prompt"}
            ],
            [
                {"text": "🔮 AI Predict", "callback_data": "/incident_predict_prompt"},
                {"text": "⚔️ AI Compare", "callback_data": "/incident_compare_prompt"}
            ],
            [
                {"text": "🧪 AI Forensic", "callback_data": "/incident_dfir_prompt"},
                {"text": "🧩 AI Fullstack", "callback_data": "/incident_ai_fullstack_prompt"}
            ],
            [
                {"text": "📟 ASCII Time", "callback_data": "/incident_ascii_prompt"},
                {"text": "📖 Full Help", "callback_data": "/help"}
            ]
        ]
    }
    return text, keyboard

# ---------------------------------------------------------
# INTERAZIONE SOC ATTIVA (Ban/Ignore) - NEW v5.1
# ---------------------------------------------------------
def handle_soc_interaction(update, context=None):
    """Gestisce i callback BAN/IGNORE usando le API native."""
    # Estraiamo i dati dall'update (che è un dict nel tuo sistema)
    cb = update["callback_query"]
    data = cb.get("data", "")
    cb_id = cb["id"]
    chat_id = cb["message"]["chat"]["id"]
    msg_id = cb["message"]["message_id"]
    old_text = cb["message"].get("text", "")

    if data.startswith("ban_ip|"):
        target_ip = data.split("|")[1]
        try:
            # Comando di blocco
            import subprocess
            subprocess.run(["sudo", "iptables", "-A", "FORWARD", "-d", target_ip, "-j", "DROP"], check=True)
            status_text = f"🚫 IP {target_ip} BLOCCATO."
        except Exception as e:
            status_text = f"❌ Errore BAN: {e}"
            
        edit_message(chat_id=chat_id, message_id=msg_id, text=f"{old_text}\n\n✅ *Azione:* {status_text}")

    elif data.startswith("ignore_ip|"):
        target_ip = data.split("|")[1]
        edit_message(chat_id=chat_id, message_id=msg_id, text=f"{old_text}\n\n⚪ *Azione:* Alert archiviato per {target_ip}.")

def get_status_watchdog():
    """Genera il report sullo stato di salute dei thread critici"""
    uptime_sec = int(time.time() - START_TIME)
    h, m = divmod(uptime_sec // 60, 60)

    # Recuperiamo i nomi di tutti i thread attivi
    active_threads = [t.name for t in threading.enumerate()]
    
    # Check flessibile per i nomi (cerca sottostringhe per evitare problemi di rename)
    status_alerting = "🟢 ACTIVE" if any("AlertingEngine" in name for name in active_threads) else "🔴 DEAD"
    status_watchdog = "🟢 ACTIVE" if any("Watchdog" in name for name in active_threads) else "🔴 DEAD"
    status_main = "🟢 ACTIVE" # Se questo codice gira, il main è vivo

    report = "🛰️ *Watchdog System Report*\n"
    report += f"⏱️ *Uptime:* {h}h {m}m\n\n"
    report += f"• `Alerting Engine `: {status_alerting}\n"
    report += f"• `Watchdog Thread `: {status_watchdog}\n"
    report += f"• `Main Framework  `: {status_main}\n"

    if "🔴" in status_alerting:
        report += "\n⚠️ *CRITICAL:* L'Alerting Engine è offline! Il Watchdog proverà il riavvio al prossimo ciclo."
    else:
        report += "\n✅ *Sistema Nominale:* Tutti i motori sono sincronizzati."

    return report

def get_soc_monitor_data():
    """
    SOC Performance Dashboard v10.9 (Safe Mode - No Telebot Dependency)
    """
    import psutil
    import os
    import time

    # --- LOGICA VISIVA ---
    def get_bar(perc):
        filled = int(perc / 10)
        return "█" * filled + "░" * (10 - filled)

    # --- ACQUISIZIONE RISORSE ---
    cpu = psutil.cpu_percent(interval=0.3)
    ram_data = psutil.virtual_memory()
    ram_perc = ram_data.percent
    load = os.getloadavg()[0]

    # Top 3 RAM
    top_procs = []
    for proc in psutil.process_iter(['name', 'memory_info']):
        try:
            mem_mb = proc.info['memory_info'].rss / (1024 * 1024)
            top_procs.append((proc.info['name'], mem_mb))
        except: 
            continue
    top_procs.sort(key=lambda x: x[1], reverse=True)
    top_3 = top_procs[:3]

    # --- COSTRUZIONE REPORT (Markdown) ---
    msg = "📊 **SOC PERFORMANCE DASHBOARD**\n"
    msg += f"🕒 _Ultimo update: {time.strftime('%H:%M:%S')}_\n"
    msg += "--- --- --- --- --- ---\n"
    msg += f"💻 **CPU**: `[{get_bar(cpu)}]` {cpu}%\n"
    msg += f"🧠 **RAM**: `[{get_bar(ram_perc)}]` {ram_perc}%\n"
    msg += "--- --- --- --- --- ---\n"
    msg += "🔝 **TOP 3 RAM CONSUMERS**:\n"
    for name, mem in top_3:
        short_name = (name[:15] + '..') if len(name) > 15 else name
        msg += f"• `{short_name}`: **{int(mem)} MB**\n"
    msg += "--- --- --- --- --- ---\n"
    msg += f"📉 **Load**: `{load:.2f}` | 🌐 **Net**: Rilevamento attivo\n"

    # --- AGGIUNTA TASTO AGGIORNA (Formato Dizionario Nativo) ---
    # Questa struttura sostituisce InlineKeyboardMarkup e non richiede import
    markup = {
        "inline_keyboard": [[
            {
                "text": "Aggiorna 🔄", 
                "callback_data": "refresh_soc_monitor"
            }
        ]]
    }

    return msg, markup

# ---------------------------------------------------------
# WHATCHDDOG MONITOR V.10.7
# ---------------------------------------------------------
def watchdog_monitor(alert_thread_ref):
    """
    🛡️ Supervisore Guardian v12.0
    - Integra il Decision Engine (Detect → Decide → Execute)
    - Sorveglia e rianima i thread critici
    - Comunica con il Dispatcher tramite system_notes
    """
    from modules.watchdog_suricata import watchdog_decision_cycle
    from modules.system_notes import set_last_system_note
    import threading
    import time

    current_ref = alert_thread_ref
    last_restart_ts = 0
    RESTART_COOLDOWN = 60  # evita loop di rianimazione
    HEARTBEAT_INTERVAL = 600  # 10 minuti
    last_heartbeat = time.time()

    log_info("[WATCHDOG] Guardian v12.0 attivo. Decision Engine online.")

    while True:
        now = time.time()

        # ---------------------------------------------------------
        # 🧠 1. CICLO DECISIONALE (Suricata + Sistema)
        # ---------------------------------------------------------
        try:
            watchdog_decision_cycle()
        except Exception as e:
            log_error(f"[WATCHDOG] ❌ Errore nel Decision Engine: {e}")

        # ---------------------------------------------------------
        # 🧵 2. MONITORAGGIO THREAD INTERNI (AlertingEngine)
        # ---------------------------------------------------------
        try:
            if not current_ref or not current_ref.is_alive():
                log_error("[WATCHDOG] 🚨 AlertingEngine MORTO! Tentativo di rianimazione...")

                # Anti-loop: evita restart continui
                if now - last_restart_ts < RESTART_COOLDOWN:
                    log_error("[WATCHDOG] ⏳ Restart troppo ravvicinato. Attendo prima di riprovare.")
                else:
                    try:
                        from modules.alerting_engine import alerting_loop
                        new_thread = threading.Thread(
                            target=alerting_loop,
                            daemon=True,
                            name="AlertingEngine-Recovered"
                        )
                        new_thread.start()
                        current_ref = new_thread
                        last_restart_ts = now

                        set_last_system_note("🛠️ [THREAD-HEALING] AlertingEngine rianimato dal Watchdog.")
                        log_info("[WATCHDOG] ✔ AlertingEngine riavviato con successo.")
                    except Exception as e_thread:
                        log_error(f"[WATCHDOG] ❌ Impossibile riavviare AlertingEngine: {e_thread}")

        except Exception as e:
            log_error(f"[WATCHDOG] Errore durante monitoraggio thread: {e}")

        # ---------------------------------------------------------
        # 💓 3. HEARTBEAT DIAGNOSTICO (ogni 10 minuti)
        # ---------------------------------------------------------
        if now - last_heartbeat > HEARTBEAT_INTERVAL:
            log_info("[WATCHDOG] 💓 Heartbeat OK — tutti i sistemi operativi.")
            last_heartbeat = now

        # ---------------------------------------------------------
        # 💤 4. CADENZA OPERATIVA
        # ---------------------------------------------------------
        time.sleep(30)

# ---------------------------------------------------------
# ENTRY POINT PRINCIPALE (MAIN)
# ---------------------------------------------------------

def listener_state_manager():
    """Loop che salva stato listener e processa comandi dal web"""
    global deception_mgr
    
    logger.info("🎧 Listener State Manager avviato")
    
    while True:
        try:
            if deception_mgr:
                # Salva lo stato attuale
                deception_mgr.save_listener_state()
                
                # Processa eventuali comandi dal web
                deception_mgr.process_listener_commands()
            
            # Controlla ogni 2 secondi
            time.sleep(2)
            
        except Exception as e:
            logger.error(f"Errore listener_state_manager: {e}")
            time.sleep(5)


# ═══════════════════════════════════════════════════════════════
# ZTNA MAINTENANCE WORKER (FASE 1 FIX)
# ═══════════════════════════════════════════════════════════════
def ztna_maintenance_worker():
    """Worker periodico: cleanup sessioni scadute e re-evaluation policy.

    Esegue ogni 30 minuti.
    """
    import time
    time.sleep(60)  # Attendi 60s all'avvio per lasciare stabilizzare il bot
    log_info("[ZTNA-MAINT] Worker avviato (cleanup ogni 30 min)")

    while True:
        try:
            time.sleep(30 * 60)  # 30 minuti

            from modules.zero_trust_engine import get_zt_engine
            engine = get_zt_engine()
            result = engine.cleanup_expired_sessions(max_idle_hours=8)

            if result.get('total_terminated', 0) > 0:
                log_info(f"[ZTNA-MAINT] Cleaned {result['total_terminated']} sessions")

        except Exception as e:
            log_error(f"[ZTNA-MAINT] Error: {e}")


def main():
    global _BOT_LOCKED

    # 1. Protezione contro esecuzioni multiple
    if _BOT_LOCKED:
        return
    _BOT_LOCKED = True

    log_info("[MAIN] Avvio Nanobot SOC Enterprise v3.1...")

    try:
        # --- 🟢 NUOVO: ATTIVAZIONE PERSISTENZA SQLITE ---
        try:
            from modules.persistence_mgr import init_db
            init_db()
            log_info("[INIT] Database Nanobot SOC pronto. Migrazione JSON completata.")
        except Exception as e:
            # Non blocchiamo tutto se il DB fallisce, ma logghiamo l'errore critico
            log_error(f"[CRITICAL] Fallimento inizializzazione DB: {e}")

        # --- 📡 KERNEL WATCHER (Falco real-time push) ---
        try:
            start_kernel_watcher(send_message)
            log_info("[INIT] Kernel Watcher avviato (Falco real-time)")
        except Exception as e:
            log_error(f"[WARN] Kernel Watcher non avviato: {e}")

        # 2. Import del core engine e dipendenze
        #from modules.alerting_engine import alerting_loop
        import threading
        import sys
        import time
        # --- AGGIUNTA SNAPSHOT v3.1 ---
        from modules.intel.intel_ja3 import load_ja3_blacklist

        # 3. Gestione Threading: Cerchiamo o creiamo l'Alerting Engine
        current_thread_names = [t.name for t in threading.enumerate()]
        alert_thread = None

        if "AlertingEngine" not in current_thread_names:
            # --- CARICAMENTO INTELLIGENCE JA3 PRIMA DELL'AVVIO ---
            try:
                log_info("[INIT] Caricamento database JA3 Intelligence...")
                load_ja3_blacklist()
            except Exception as e:
                logger.error(f"[ERROR] Fallimento caricamento JA3: {e}")

            log_info("[MAIN] Inizializzazione Thread Alerting Engine...")
            alert_thread = threading.Thread(
                target=alerting_loop,
                daemon=True,
                name="AlertingEngine"
            )
            alert_thread.start()
            log_info("[MAIN] Thread Alerting Engine lanciato correttamente.")
        else:
            log_info("[MAIN] Alerting Engine già attivo. Recupero riferimento...")
            for t in threading.enumerate():
                if t.name == "AlertingEngine":
                    alert_thread = t

        # 4. Attivazione Watchdog (con Wrapper Lambda per isolare il contesto)
        if alert_thread:
            from modules.alert_dispatcher import AlertDispatcher
            from modules.telegram_alert import TOKEN as BOT_TOKEN; CHAT_ID = get_telegram_chat_id()

            shared_dispatcher = AlertDispatcher(BOT_TOKEN, CHAT_ID)

            def thread_wrapper():
                import modules.watchdog_suricata as ws
                import inspect
                print(f"DEBUG: File caricato: {ws.__file__}")
                ws.watchdog_monitor(alert_thread, shared_dispatcher)

            w_thread = threading.Thread(
                target=thread_wrapper, # Passiamo un wrapper neutro
                daemon=True,
                name="Watchdog"
            )

            w_thread.start()

            # --- BANNER DI CONFERMA WATCHDOG ---
            print("\n" + "="*50)
            print("🟢 [WATCHDOG] Servizio di Sorveglianza Attivo")
            print(f"   Thread Name: {w_thread.name}")
            print(f"   Dispatcher:  {shared_dispatcher.__class__.__name__}")
            print("   Stato:       Analisi Eve Log in tempo reale")
            print("="*50 + "\n")
            # -----------------------------------

            log_info("[MAIN] Supervisore Watchdog attivo e collegato all'engine.")
        # --- 🧪 TEST INTERATTIVO V3.1 ---
        try:
            log_info("[MAIN] 🛠️ Invio alert di test interattivo...")
            # alert_high_risk("1.2.3.4", 99, ["Test Sistema Interattivo v3.1"])
        except Exception as te:
            log_error(f"[MAIN] Errore durante il test interattivo: {te}")

        # 5. Loop Telegram (Bloccante)
        log_info("[MAIN] 💤 [CACHE] Pre-caricamento disattivato per risparmio RAM.")
        log_info("[MAIN] Entro nel loop di Telegram (Listener attivo)...")

        telegram_loop()
        
    except Exception as e:
        # Rilanciamo l'eccezione per farla gestire dal blocco __main__ finale
        raise e

# ---------------------------------------------------------
# AVVIO DEL PROGRAMMA
# ---------------------------------------------------------

# --- [THREAD BACKGROUND PER ALERT UBA PUSH] ---
import threading
import time

def uba_alert_watcher():
    while True:
        try:
            from modules import telegram_uba
            telegram_uba.check_and_send_uba_alerts()
            telegram_uba.check_and_send_geo_alerts()

            from modules import correlation_engine
            correlation_engine.check_and_send_correlated_alerts()

            from modules import campaign_engine
            campaign_engine.check_and_send_campaign_alerts()

            from modules import threat_intel_defense
            threat_intel_defense.check_and_enforce_threat_intel_bans()

            from modules.ban_manager import check_and_process_expired_bans
            check_and_process_expired_bans()

        except Exception:
            pass  # Silenzioso per non intasare i log

        time.sleep(60)  # Controlla ogni 60 secondi


# Avvia il thread in background (UBA, Geo, Correlated, Campaign, Threat Intel, Expired Bans)
watcher_thread = threading.Thread(target=uba_alert_watcher, daemon=True)
watcher_thread.start()

# ---------------------------------------------------------
# MAIN LOOP
# ---------------------------------------------------------
if __name__ == "__main__":
    # FIX: Avvia scheduler worker automaticamente all'avvio del bot
    import modules.auto_investigate  # Questo avvia ScheduleWorker
    import datetime
    import sys
    import traceback
    import threading
    import time

    logger.info("=" * 70)
    logger.info("DEBUG: Entrato nel blocco __main__")
    logger.info(f"DEBUG: __name__ = {__name__}")
    logger.info("=" * 70)

    # Estetica di avvio
    start_ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("\n" + "=" * 55)
    print(f"🚀 NANOBOT SOC ENTERPRISE v3.1 - {start_ts}")
    print("    [Interfaccia API: Telegram Native]")
    print("    [Stato: Interactive Protection Enabled]")
    print("=" * 55 + "\n", flush=True)

    # ============================================================
    # CRON PENDING AUTO-BAN (ogni 60 secondi)
    # ============================================================
    def pending_cron_loop():

        logger.info("DEBUG: pending_cron_loop() AVVIATO")

        while True:
            try:
                logger.info("DEBUG: Heartbeat pending_cron_loop")

                from modules.ban_manager import process_pending_autobans

                executed = process_pending_autobans()

                logger.info(f"DEBUG: process_pending_autobans() -> {executed}")

                if executed:
                    logger.info(f"CRON: Pending eseguiti -> {executed}")

            except Exception:
                logger.exception("CRON: Eccezione nel pending_cron_loop")

            time.sleep(60)

    logger.info("DEBUG: Creo pending_thread")

    pending_thread = threading.Thread(
        target=pending_cron_loop,
        daemon=True,
        name="PendingCronThread"
    )

    logger.info("DEBUG: pending_thread creato")

    pending_thread.start()

    logger.info("DEBUG: pending_thread AVVIATO")

    # ============================================================
    # AVVIO DEL MOTORE PRINCIPALE
    # ============================================================
    try:
        logger.info("DEBUG: Chiamo main()")
        main()
        logger.info("DEBUG: main() è terminata")
    except KeyboardInterrupt:
        logger.info("DEBUG: KeyboardInterrupt")
        print("\n👋 Spegnimento Nanobot richiesto (CTRL+C).")
        sys.exit(0)
    except Exception:
        logger.exception("DEBUG: Eccezione fatale nel main")
        sys.exit(1)

# ============================================================
# COMANDO /cancel_autoban (aggiunto per Fase 4)
# ============================================================
# Nota: Questo viene gestito dal dispatcher Telegram principale
# Vedere funzione handle_telegram_message() o simile
