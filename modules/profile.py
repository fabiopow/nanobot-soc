import sys
import os
import re
import json
import math
import logging
import ipaddress
from datetime import datetime, timedelta
from modules.net_utils import classify_ip
import modules.net_utils as net_utils
import sqlite3
from collections import Counter
# from datetime import datetime, timedelta

# 1. Saniamo l'entropia sfruttando il modulo intelligence_v2 (già presente nel tuo ecosistema)
from modules.intelligence_v2 import calculate_shannon_entropy as calc_entropy
from modules.intelligence_v2 import calculate_shannon_entropy as analyze_dns_entropy

# === FIX BASELINE PROTOCOL ===
# Importiamo la funzione reale dell'engine

# Inizializza il logger per questo modulo
logger = logging.getLogger("nanobot")

# 1. CORE & ASSETS (Modulo neutro per rompere i loop)
from modules.assets import get_asset_role

# 2. SERVIZI ESTERNI

# 3. ENGINES (Nota: Se questi causano ancora loop, andranno spostati in import locali)
from modules.naming_engine import get_asset_info
from modules.intelligence_v2 import IntelligenceV2

intel = IntelligenceV2()
intel_v2 = IntelligenceV2()

try:
    from modules.mitre import map_signature_to_mitre as get_mitre_info
except ImportError:
    def get_mitre_info(x): return "N/D"

# 1. FORZA IL PATH
if '/opt/nanobot' not in sys.path:
    sys.path.append('/opt/nanobot')

# 2. LOGGER
logger = logging.getLogger("nanobot")

# 3. IMPORT MODULI LOCALI CON FALLBACK
try:
    from modules.ban_manager import is_whitelisted as check_wl
    from modules.suri_classifier import classify_signature
    from modules.asn import asn_lookup
    
    # IMPORTANTE: Se correlation.py causa ancora "Circular Import", 
    # questi due vanno spostati dentro le funzioni dove servono.
    

except ImportError as e:
    logger.error(f"❌ Errore critico import in profile.py: {e}")
    # Se il modulo narrative è pronto, scommenta qui sotto
    # from modules.narrative_engine import generate_narrative

    logger.info("✅ Moduli Profile V8.9 caricati (Correlation bridge active).")

except ImportError as e:
    # Errore fatale: stampiamo e usciamo.
    print(f"🚨 ERRORE CRITICO CARICAMENTO MODULI IN PROFILE: {e}")
    sys.exit(1)

def is_whitelisted(ip_or_domain):
    """Wrapper di sicurezza per controllare whitelist locali e di sistema"""
    # Se è un IP, controlliamo il ban_manager
    try:
        if ipaddress.ip_address(str(ip_or_domain)):
            return check_wl(ip_or_domain)
    except:
        pass
    # Se è un dominio, logica fallback o check_wl se la supporta
    return check_wl(ip_or_domain)
# ----------------------------------------
# import math
from statistics import mean, stdev
# from collections import Counter

def calculate_dns_depth(queries, timestamps):
    """
    Analisi avanzata del battito DNS (Beaconing & Encoding)
    [FIX] Riduzione falsi positivi: soglie più stringenti
    """
    if not queries:
        return {"dns_risk": 0, "flags": []}

    flags = []
    # 1. Analisi Entropia (DGA Detection)
    def get_entropy(s):
        if not s:
            return 0
        prob = [count/len(s) for count in Counter(s).values()]
        return -sum(p * math.log2(p) for p in prob)

    # 2. Analisi Beaconing (Coefficient of Variation) - SOGLIE PIÙ STRINGENTI
    freq_score = 0
    unique_queries = len(set(queries))
    
    # Beaconing significativo solo se:
    # - Almeno 50 query DNS
    # - Almeno 10 query uniche (non è solo refresh)
    # - CV < 0.1 (molto regolare, non 0.2)
    if len(timestamps) >= 50 and unique_queries >= 10:
        diffs = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
        avg_diff = mean(diffs)
        if avg_diff > 0:
            cv = stdev(diffs) / avg_diff
            if cv < 0.1:  # Soglia più stringente (era 0.2)
                freq_score = 30
                flags.append("BEACONING-DETECTED")

    # 3. Analisi Encoding (Base64/Hex) - SOGLIA PIÙ ALTA
    encoding_hits = 0
    for q in queries:
        label = q.split('.')[0]
        if len(label) > 30 and all(c in "abcdefABCDEF0123456789" for c in label):
            encoding_hits += 1

    if encoding_hits > 5:  # Era 3, ora 5 per ridurre falsi positivi
        flags.append("ENCODED-PAYLOADS")

    return {
        "dns_risk": freq_score + (len(flags) * 20),
        "flags": flags,
        "avg_entropy": mean([get_entropy(q) for q in queries[:10]]) if queries else 0
    }

def should_suppress_alert(alert_msg, host_ip, count):
    """
    [V1.2] Noise Reduction per Traffico Multimediale (Kodi/IPTV).
    """
    # Firme tipiche del traffico streaming degradato
    NOISY_SIGNATURES = [
        "SURICATA STREAM ESTABLISHED packet out of window",
        "SURICATA STREAM ESTABLISHED invalid ack",
        "SURICATA STREAM SHUTDOWN RST invalid ack",
        "SURICATA STREAM CLOSEWAIT FIN out of window"
    ]
    
    # Target: Se l'alert è nel catalogo rumore e viene da Kodi (.54)
    if any(sig in alert_msg for sig in NOISY_SIGNATURES):
        if host_ip == "192.168.1.54":
            # Silenziamo se è un volume massivo in breve tempo (tipico buffering)
            return True 
            
        # [Opzionale] Silenzia anche se la destinazione è una CDN nota (Akamai/EdgeCast)
        # if is_known_cdn(dest_ip): return True

    return False

def get_traffic_scope(src_ip, dest_ip):
    """
    [V10.0 Hardened] Classifica la portata del traffico usando net_utils centralizzato.
    """
    from modules.net_utils import is_self_traffic, is_broadcast, is_router, is_internal_traffic
    
    try:
        # 1. Elimina il rumore (Loopback, Self e Broadcast)
        if is_self_traffic(src_ip, dest_ip) or is_broadcast(dest_ip):
            return "SELF-TRAFFIC"

        # 2. Identifica i Router/Gateway
        if is_router(dest_ip):
            return "INFRASTRUCTURE"

        # 3. Distingue tra LAN ed Internet
        if is_internal_traffic(dest_ip):
            return "INTERNAL-ONLY"
        
        return "EXTERNAL"
    except Exception:
        return "UNKNOWN"

# --- [INIZIO LOGICA TIMELINE V3.8] ---
import datetime as dt_module
# from collections import Counter

class TimelineAggregator:
    def __init__(self):
        self.domain_map = {
            'api.themoviedb.org': '📺 STREAMING (Metadata)',
            'netflix.com': '📺 STREAMING (Netflix)',
            'plex.tv': '📺 STREAMING (Plex)',
            'windowsupdate.com': '🛠️ SYSTEM_UPDATE',
            'icloud.com': '☁️ CLOUD_SYNC',
        }

    def get_semantic_label(self, event):
        # 1. Estrazione Pulita (Protezione NoneType V3.0)
        app_p = (event.get('app_proto') or event.get('proto') or 'FLOW').upper()
        dest_ip = event.get('dest_ip', '')
        dns_data = event.get('dns') or {}
        tls_data = event.get('tls') or {}
        domain = dns_data.get('rrname') or tls_data.get('sni') or ""
        
        # 2. Check Asset Critico (Il cuore della Fase 2)
        asset_role = get_asset_role(dest_ip)
        
        if event.get('alert'):
            return f"🚨 ALERT: {event['alert'].get('category', 'Threat')}"

        # 3. Logica di Etichettatura Intelligente
        # Se punta a un asset critico, cambia la narrativa
        if asset_role:
            if app_p in ['SMB', 'RDP', 'SSH', 'RPC']:
                return f"⚠️ ADMIN_ACCESS ({asset_role})"
            return f"🏢 TO_CRITICAL_ASSET ({asset_role})"

        # Mapping domini conosciuti
        for d_key, label in self.domain_map.items():
            if d_key in str(domain).lower(): return label

        # Riconoscimento Protocolli con distinzione LAN/WAN
        is_internal = False
        try: is_internal = ipaddress.ip_address(dest_ip).is_private
        except: pass

        if app_p == 'SMB' or event.get('dest_port') in [445, 139]:
            return "📂 LAN_LATERAL_MOVE" if is_internal else "⚠️ EXFILTRATION (SMB)"
            
        if app_p == 'DNS' or event.get('dest_port') == 53:
            if not is_internal and len(str(domain)) > 45: return "🔎 DNS_TUNNELING"
            return "🔎 DISCOVERY (DNS)"

        if app_p == 'TLS' or event.get('dest_port') == 443:
            return "🔐 INTRA-LAN ENCRYPTED" if is_internal else "🔒 ENCRYPTED WEB"

        return f"🔄 {app_p}"

    def aggregate_events(self, events, window_seconds=60):
        """Aggrega eventi simili in finestre temporali e filtra il rumore interno"""
        aggregated = []
        if not events: return aggregated

        # --- [FILTRO RUMORE V9.1 HARDENED] ---
        filtered_events = []
        self_noise_count = 0
        for e in events:
            if not isinstance(e, dict): continue
            
            src, dst = e.get('src_ip'), e.get('dest_ip')
            # Esclusione chirurgica traffico interno/loopback
            if src == dst or src in ["127.0.0.1", "::1"] or dst in ["127.0.0.1", "::1"]:
                self_noise_count += 1
                continue
            filtered_events.append(e)

        # Se sono rimasti solo eventi interni, restituiamo il conteggio speciale
        if not filtered_events:
            return [{"label": "INTERNAL_NOISE", "count": self_noise_count, "special": True}]

        # Ordinamento temporale per aggregazione corretta
        sorted_events = sorted(filtered_events, key=lambda x: x.get('timestamp', ''))
        current_bucket = None

        for e in sorted_events:
            label = self.get_semantic_label(e)
            ts_str = e.get('timestamp', '').replace('Z', '+00:00')
            try:
                ts = dt_module.datetime.fromisoformat(ts_str)
            except:
                ts = dt_module.datetime.now()

            # Logica di Aggregazione (Bucket)
            if current_bucket and current_bucket['label'] == label and \
               (ts - current_bucket['start_time']).total_seconds() < window_seconds:
                current_bucket['count'] += 1
                current_bucket['end_time'] = ts
            else:
                if current_bucket:
                    aggregated.append(current_bucket)
                current_bucket = {
                    'label': label, 
                    'start_time': ts, 
                    'end_time': ts, 
                    'count': 1,
                    'sample_event': e # Salviamo un campione per estrarre IP/Porte dopo
                }

        if current_bucket:
            aggregated.append(current_bucket)

        # Inseriamo il riassunto del traffico interno come primo elemento della lista
        if self_noise_count > 0:
            summary_bucket = {
                'label': f"🔄 INTERNAL | ⚙️ {self_noise_count} eventi di servizio (Aggregati/Nascosti)",
                'count': 1,
                'special': True # Flag per la logica di stampa
            }
            aggregated.insert(0, summary_bucket)

        return aggregated

# --- [INIZIO UTILITY TRIAGE V5.2] ---
def add_triage_links(ip: str, score: float = 0.0) -> str:
    """
    Restituisce ESCLUSIVAMENTE i link di approfondimento.
    """
    links = [
        f"• `/hunt {ip}` — Ispezione flussi",
        f"• `/correlate_ip {ip}` — Analisi relazioni",
        f"• `/osintip {ip}` — Reputation OSINT",
        f"• `/whois {ip}` — Info proprietario"
    ]

    # Soglia dinamica per il link di BAN (Score normalizzato 0-10 o 0-100)
    if score >= 7.0 or score >= 70.0:
        links.append(f"• 🚨 `/ban {ip}` — **Blocco SOC**")

    return "\n".join(links)

# --- [MITRE ATT&CK MAPPING V2.1 + ENGINE V8.7] ---
MITRE_MAP = {
    # 1. RECONNAISSANCE & DISCOVERY
    "DNS Query": ("Discovery", "T1046 (DNS Recon)"),
    "NTP": ("Discovery", "T1213 (System Time)"),
    "ET SCAN": ("Discovery", "T1046 (Service Scanning)"),
    "Nmap": ("Discovery", "T1046 (Service Scanning)"),
    "Internal Scanner Detect": ("Discovery", "T1046 (Service Scanning)"),
    "Portscan": ("Discovery", "T1046 (Network Service Scanning)"),
    "STUN": ("Discovery", "T1016 (System Network Config)"),

    # 2. INITIAL ACCESS & EXPLOITATION
    "SQL Injection": ("Initial Access", "T1190 (Exploit App)"),
    "Cross-Site Scripting": ("Initial Access", "T1190 (Exploit App)"),
    "XSS": ("Initial Access", "T1190 (Exploit App)"),
    "Path Traversal": ("Initial Access", "T1190 (Exploit App)"),
    "Shellcode": ("Initial Access", "T1203 (Exploitation for Client Execution)"),
    "STREAM ESTABLISHED": ("Reconnaissance", "T1595 (Active Scanning/TCP Anomalies)"),

    # 3. EXECUTION & PERSISTENCE
    "Adware": ("Execution", "T1204 (User Execution)"),
    "Powershell": ("Execution", "T1059.001 (Command and Scripting Interpreter)"),
    "WMI": ("Execution", "T1047 (Windows Management Instrumentation)"),
    "Successful SSH Login": ("Persistence", "T1078.003 (Valid Accounts)"),
    "Scheduled Task": ("Persistence", "T1053 (Scheduled Task/Job)"),

    # 4. PRIVILEGE ESCALATION
    "Privilege Escalation": ("Privilege Escalation", "T1548.003 (Sudo/PAM)"),
    "Sudo Command Execution": ("Privilege Escalation", "T1548 (Abuse of Elevation)"),
    "SUID": ("Privilege Escalation", "T1548.001 (Setuid and Setgid)"),

    # 5. CREDENTIAL ACCESS
    "FTP Brute-Force": ("Credential Access", "T1110 (Brute Force)"),
    "SSH Brute Force": ("Credential Access", "T1110 (Brute Force)"),
    "POST /login": ("Credential Access", "T1110 (Brute Force)"),
    "Credential Access: Brute Force": ("Credential Access", "T1110.001 (Password Guessing)"),
    "Suspicious Auth Attempt": ("Credential Access", "T1110 (Unauthorized Attempt)"),

    # 6. LATERAL MOVEMENT
    "SMB": ("Lateral Movement", "T1021.002 (SMB Shares)"),
    "RDP": ("Lateral Movement", "T1021.001 (Remote Desktop)"),
    "RPC": ("Lateral Movement", "T1021.003 (Distributed RPC)"),
    "PsExec": ("Lateral Movement", "T1570 (Lateral Tool Transfer)"),

    # 7. COMMAND AND CONTROL (C2)
    "QUIC failed decrypt": ("Command and Control", "T1071.001 (Encrypted Web)"),
    "TLS handshake failure": ("Command and Control", "T1573 (Encrypted Channel)"),
    "TLS invalid record type": ("Command and Control", "T1071 (Application Layer Protocol)"),
    "JA3 Hash": ("Command and Control", "T1071 (Application Layer Protocol)"),
    "Telegram API": ("Command and Control", "T1102 (Web Service)"),
    "DGA": ("Command and Control", "T1568.002 (Domain Generation Algorithms)"),
    "Cobalt Strike": ("Command and Control", "T1071 (C2 Beacon)"),

    # 8. EXFILTRATION & IMPACT
    "QUIC": ("Exfiltration", "T1048 (Exfiltration over QUIC)"),
    "Data Leak": ("Exfiltration", "T1048 (Exfiltration Over Alt Protocol)"),
    "Policy": ("Exfiltration", "T1020 (Automated Exfiltration)"),
    "Cryptocurrency Mining": ("Impact", "T1496 (Resource Hijacking)"),
    "Ransomware": ("Impact", "T1486 (Data Encrypted for Impact)")
}

MITRE_SCENARIOS = {
    "Discovery": "- *Scenario*: Fase di scansione. Tentativo di mappatura della superficie d'attacco.",
    "Initial Access": "- *Scenario*: Tentativo di exploit diretto verso servizi esposti.",
    "Credential Access": "- *Scenario*: Attacco alle credenziali in corso (Brute-force).",
    "Lateral Movement": "- *Scenario*: Movimento laterale rilevato. L'host sta tentando di propagarsi internamente.",
    "Command and Control": "- *Scenario*: Comunicazione C2. Rischio di controllo remoto persistente.",
    "Exfiltration": "- *Scenario*: Possibile esfiltrazione di dati in corso via protocolli non standard.",
    "Impact": "- *Scenario*: Attività distruttiva o Cryptomining in corso."
}

def calculate_confidence(filtered_events):
    """
    [V5.3] Calcola l'affidabilità del profilo basata sul rapporto Segnale/Rumore.
    Corretto l'accesso al payload Suricata e migliorata la logica dei fattori.
    """
    if not filtered_events:
        return 100, ["No data"]

    # 1. Definiamo i pattern di rumore (Hardware offloading e anomalie protocollo non ostili)
    NOISE_PATTERNS = ["invalid checksum", "invalid record type", "stream established"]

    total_alerts = len(filtered_events)
    noise_count = 0
    
    for e in filtered_events:
        # Suricata mette la signature dentro l'oggetto 'alert'
        alert_data = e.get("alert")
        if isinstance(alert_data, dict):
            sig = str(alert_data.get("signature") or "").lower()
            if any(p in sig for p in NOISE_PATTERNS):
                noise_count += 1

    # 2. Calcolo dei "Veri Alert"
    real_alerts_count = max(0, total_alerts - noise_count)

    # 3. Logica di Scoring dinamica (Uso di elif per evitare sovrascritture errate)
    confidence = 100
    if real_alerts_count > 200:
        confidence = 35
    elif real_alerts_count > 50:
        confidence = 60
    elif noise_count > total_alerts * 0.8: # Se l'80% è rumore, caliamo la fiducia
        confidence = 80

    # 4. Generazione Insight per l'analista
    factors = []
    if noise_count > 0:
        perc_noise = (noise_count / total_alerts) * 100
        if perc_noise > 50:
            factors.append(f"High Network Noise ({perc_noise:.1f}%)")
    
    if real_alerts_count > 100:
        factors.append("Massive Alert Volume (Signal Heavy)")
    elif real_alerts_count == 0 and total_alerts > 0:
        factors.append("Traffic is 100% Structural/Noise")

    return confidence, factors

def calculate_pattern_stability(current_protos, current_domains, history):
    """
    [V3.8] Calcola la deriva comportamentale con protezione dai picchi di rumore.
    """
    if not history or history.get("observations", 0) < 5:
        # Se abbiamo pochi dati, non possiamo garantire stabilità
        return 0.5, "Learning Phase"

    # Trasformiamo in set e limitiamo il confronto per evitare diluizione dello score
    hist_protos = set(history.get("top_protocols", []))
    hist_domains = set(history.get("top_domains", []))
    
    # Filtriamo set vuoti per evitare ZeroDivision
    if not current_protos and not current_domains:
        return 1.0, "Silente (Stabile)"

    # Calcolo sovrapposizione (Intersection over Union logic)
    proto_match = len(current_protos & hist_protos) / len(current_protos) if current_protos else 1.0
    domain_match = len(current_domains & hist_domains) / len(current_domains) if current_domains else 1.0

    # Media pesata: i domini sono un indicatore di C2 molto più forte dei protocolli
    stability_index = (proto_match * 0.3) + (domain_match * 0.7)

    # Classificazione dinamica
    if stability_index < 0.3:
        status = "Critico (Anomalia Totale)"
    elif stability_index < 0.6:
        status = "In Evoluzione / Sospetto"
    else:
        status = "Stabile"

    return round(stability_index, 2), status

def _is_self_traffic(src, dst):
    """
    [V8.1] Riconosce traffico locale, loopback e broadcast/multicast.
    """
    import modules.net_utils as net_utils
    return net_utils.is_self_traffic(src, dst)
    if not src or not dst:
        return False

    # 1. Identità e Loopback (IPv4 & IPv6)
    if src == dst or dst in ["127.0.0.1", "::1"]:
        return True

    # 2. Localhost Names
    if dst.lower() == "localhost":
        return True

    # 3. Traffico di Rete Strutturale (Broadcast/Multicast)
    # Spesso scambiato dall'host per autodiscovery, non è traffico "esterno"
    if dst in ["255.255.255.255", "ff02::1", "ff02::c"]:
        return True

    return False

def _is_noise_address(ip):
    """
    [V5.2] Rilevamento rumore con supporto dual-stack (IPv4/IPv6).
    """
    if not ip or not isinstance(ip, str):
        return True

    # Check rapidi string-based
    if ip in ["127.0.0.1", "::1", "0.0.0.0", "255.255.255.255"]:
        return True

    try:
        addr = ipaddress.ip_address(ip)
        # Multicast (224.0.0.0/4 o ff00::/8) e Link-Local (fe80::/10)
        return addr.is_multicast or addr.is_loopback or addr.is_link_local
    except ValueError:
        # Se non è un IP valido, lo consideriamo rumore/da scartare
        return True

def _is_ip(value: str) -> bool:
    """Check universale tramite libreria standard."""
    try:
        if not value: return False
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False

def get_ip_info(ip_str, port=None):
    """
    Utility centrale per classificare il traffico e filtrare il rumore LAN.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        
        # Filtro Servizi LAN rumorosi (mDNS, SSDP, LLMNR)
        noisy_ports = [5353, 5355, 1900]
        is_noisy = True if port and int(port) in noisy_ports else False
        
        if ip.is_private:
            return "INTERNAL", is_noisy
        elif ip.is_loopback:
            return "LOOPBACK", False
        else:
            return "EXTERNAL", False
    except:
        return "UNKNOWN", False

def _parse_time_window(token: str):
    """Parsing sicuro delle finestre temporali con fallback di sicurezza (1 ora)."""
    DEFAULT_WINDOW = timedelta(hours=1)
    if not token or not isinstance(token, str):
        return DEFAULT_WINDOW
        
    try:
        val = int(re.sub(r'[^0-9]', '', token))
        if token.endswith("m"): return timedelta(minutes=val)
        if token.endswith("h"): return timedelta(hours=val)
        if token.endswith("d"): return timedelta(days=val)
    except (ValueError, TypeError):
        pass
    return DEFAULT_WINDOW

def _parse_timestamp(ts: str):
    """
    Parsing flessibile per timestamp Suricata/EVE.
    Gestisce i microsecondi e gli offset di zona variabili.
    """
    if not ts: return None
    try:
        # Rimuoviamo eventuali frazioni di secondo troppo lunghe (>6 cifre) 
        # che rompono fromisoformat in alcune versioni di Python
        if '.' in ts:
            base, frac = ts.split('.')
            # Teniamo solo le prime 6 cifre dei microsecondi e il fuso orario
            ts = f"{base}.{frac[:6]}"
        
        # Sostituiamo la 'Z' finale con +00:00 per compatibilità ISO
        ts = ts.replace('Z', '+00:00')
        return datetime.fromisoformat(ts)
    except Exception as e:
        logger.debug(f"Timestamp parse error on {ts}: {e}")
        return None

def _calculate_infra_age(events):
    """
    [V4.0] Calcola l'età dell'infrastruttura e il Behavioral Ratio.
    Unisce la persistenza temporale alla pericolosità statistica.
    """
    if not events:
        return "N/A"

    # --- [V4.0] ANALISI COMPORTAMENTALE INTEGRATA ---
    # Calcolo inline del ratio per evitare funzioni fantasma o import circolari
    try:
        dns_events = [e for e in events if e.get("event_type") == "dns"]
        tls_events = [e for e in events if e.get("event_type") == "tls"]
        
        total_signals = len(dns_events) + len(tls_events)
        if total_signals > 0:
            # Semplice ratio basato sui protocolli core rilevati
            calc_ratio = round(len(tls_events) / total_signals, 2)
            status_ratio = "TLS_DOMINANT" if calc_ratio > 0.7 else ("DNS_DOMINANT" if calc_ratio < 0.3 else "BALANCED")
        else:
            calc_ratio = 0.0
            status_ratio = "NO_DATA"
            
        ratio_tag = f" | 📊 Ratio: {calc_ratio} ({status_ratio})"
    except Exception as e:
        logger.error(f"Errore calcolo integrato behavioral ratio: {e}")
        ratio_tag = " | 📊 Ratio: 0.0 (UNKNOWN)"

    try:
        # Logica originale di campionamento temporale
        target_events = events if len(events) < 100 else (events[:50] + events[-50:])

        tss = []
        for e in target_events:
            ts_str = e.get("timestamp")
            if ts_str:
                t = _parse_timestamp(ts_str)
                if t: tss.append(t)

        if not tss:
            return "Sconosciuta" + ratio_tag

        first_seen = min(tss)
        last_seen = max(tss)

        if last_seen < first_seen:
            first_seen, last_seen = last_seen, first_seen

        age_delta = last_seen - first_seen
        days = age_delta.days
        hours = age_delta.seconds // 3600

        # --- CLASSIFICAZIONE ANALITICA ARRICCHITA ---
        base_age = ""
        if days >= 7:
            base_age = f"{days}d {hours}h (Persistente)"
        elif days > 0:
            base_age = f"{days}d {hours}h (Consolidata)"
        elif hours >= 1:
            base_age = f"{hours}h (Effimera)"
        else:
            base_age = "Estemporanea (<1h)"

        # Restituiamo Età + Ratio
        return f"{base_age}{ratio_tag}"

    except Exception as e:
        logger.error(f"Errore calcolo infra age: {e}")
        return "Errore calcolo"

def _build_mitre_summary(events=None, indicators=None):
    """
    [V8.6] Mappa gli alert sulle Tattiche MITRE con logica di deduplicazione.
    """
    events = events if isinstance(events, list) else []
    indicators = indicators if isinstance(indicators, list) else []

    if not events and not indicators:
        return ""

    detected = {} # Tattica -> set(Tecniche)
    raw_signatures = set() # Usiamo un set per rimuovere duplicati identici all'origine

    # 1. Estrazione firme rapida
    for e in events:
        if isinstance(e, dict):
            # Priorità: firma alert > firma generica
            s = e.get("alert", {}).get("signature") or e.get("signature")
            if s: raw_signatures.add(str(s))

    for ind in indicators:
        if ind: raw_signatures.add(str(ind))

    # 2. Matching Intelligente (Case-Insensitive)
    for sig in raw_signatures:
        sig_lower = sig.lower()
        for pattern, (tactic, technique) in MITRE_MAP.items():
            if pattern.lower() in sig_lower:
                if tactic not in detected:
                    detected[tactic] = set()
                detected[tactic].add(technique)

    if not detected:
        return "📝 **Sintesi Analitica MITRE**\n- *Analisi*: Nessun pattern MITRE ATT&CK identificato nei log correnti."

    # 3. Formattazione Report
    lines = ["\n🎯 **MITRE ATT&CK Matrix Projection**"]
    for tactic in sorted(detected.keys()):
        tech_list = ", ".join(sorted(detected[tactic]))
        lines.append(f"- **{tactic}**: `{tech_list}`")

    # 4. Analisi Predittiva (Next Step)
    lines.append("\n🔮 **Analisi Predittiva (Scenario)**")
    for tactic in detected:
        if tactic in MITRE_SCENARIOS:
            lines.append(MITRE_SCENARIOS[tactic])

    return "\n".join(lines)

# import re
# from datetime import datetime

def _build_soc_narrative_v4(target, events, threat_level, delta_perc, **kwargs):
    """
    [V7.0] Narrativa SOC Evoluta - Intelligence V2 & Asset Aware.
    Integra Weighted Score, Behavioral Tags e Asset Identity.
    """
    # Recupero dati arricchiti passati tramite kwargs o calcolati
    weighted_score = kwargs.get('weighted_score', 0)
    tags = kwargs.get('tags', [])
    mitre_techs = kwargs.get('mitre_techs', [])
    
    # Identità dell'Asset (Passo 2)
    asset = get_asset_info(target)
    asset_name = asset['name']
    asset_role = asset['role']

    # 1. Analisi dei Protocolli
    raw_protos = []
    for e in events:
        p = (e.get("app_proto") or e.get("event_type") or "").lower()
        if p and p not in ["none", "flow"]: raw_protos.append(p.upper())
    protos = list(dict.fromkeys(raw_protos))[:4]

    # 2. Logica di Stato basata su Weighted Score (Evo 4)
    if weighted_score > 70:
        status_color = "🔴 CRITICA"
        trend_msg = "con rischio persistente elevato"
    elif weighted_score > 0 and weighted_score < (kwargs.get('raw_score', 0)):
        status_color = "🟡 IN DEGRADAZIONE"
        trend_msg = f"in fase di rientro (Decay attivo: {weighted_score})"
    elif asset_role in ['SECURITY-MONITOR', 'ADMIN-ACCESS']:
        status_color = "🟢 AUTORIZZATA"
        trend_msg = "coerente con i privilegi di amministrazione"
    else:
        status_color = "⚪ NOMINALE"
        trend_msg = "coerente con le baseline di traffico"

    # 3. Costruzione Tag Comportamentali
    tag_str = f"\n🧬 **Behavioral Tags:** `{'`, `'.join(tags)}`" if tags else ""

    # 4. Integrazione MITRE
    mitre_detected = []
    for t in mitre_techs:
        m = re.search(r"T\d+(\.\d+)?", str(t))
        if m: mitre_detected.append(f"**{m.group()}**")
    mitre_context = f" Rilevate tecniche MITRE: {', '.join(dict.fromkeys(mitre_detected))}." if mitre_detected else ""

    # 5. Narrativa Dinamica
    header = "📝 **SOC Analyst Assessment (V7.0)**\n"
    body = (f"L'host `{asset_name}` ({target}) mostra un'operatività {status_color}, {trend_msg}. "
            f"Canali attivi: `{', '.join(protos) if protos else 'N/D'}`.{mitre_context}")

    # Action Plan automatico
    action_plan = ""
    if weighted_score > 50:
        action_plan = "\n\n🚨 **AZIONE RACCOMANDATA**: Monitoraggio stretto. Verificare connessioni verso l'esterno."
    elif "SECURITY-MONITOR" in asset_role:
        action_plan = "\n\n✅ **NOTA**: Host di sistema, attività ignorata dai trigger di alert automatici."

    return f"{header}{body}{tag_str}{action_plan}"

def calculate_dns_anomaly(events):
    """
    [V10.1] Deep DNS Inspection & Persona Engine.
    Analisi Volumetrica, Beaconing, Entropia e Correlazione Stealth.
    """
    if not events:
        return 0.0, "Dati insufficienti", []

    dns_count = 0
    payload_traffic = 0
    dns_queries = []      # Per analisi entropia/encoding
    dns_timestamps = []   # Per analisi frequenza (CV)
    
    # [Persona Engine] Tracking per rilevamento Stealth/Direct-IP
    unique_dest_ips = set()

    # Whitelist contestuale originale v10.0
    TRUSTED_DNS_HUBS = [
        "akamai", "skycdn", "microsoft", "office", "google", "github", 
        "windowsupdate", "live.com", "powerhouse", "ddns.net", "amazonaws", 
        "cloudfront", "digicert", "sectigo"
    ]

    for e in events:
        if not isinstance(e, dict): continue

        proto = str(e.get("app_proto") or e.get("event_type") or "").lower()
        ts_str = e.get("timestamp")
        dst_ip = e.get("dest_ip")

        # --- SEZIONE A: LOGICA DNS ANALYTICS ---
        if proto == "dns" or e.get("dns") is not None:
            dns_data = e.get("dns")
            # Gestione struttura nidificata Suricata
            d_obj = dns_data[0] if isinstance(dns_data, list) and dns_data else dns_data

            if isinstance(d_obj, dict):
                query = str(d_obj.get('rrname') or d_obj.get('query') or "").lower()

                # 1. Filtro Rumore (RFC 1918 / Local)
                if any(x in query for x in ["in-addr.arpa", ".local", ".lan", ".home"]):
                    continue

                # 2. Whitelist Intelligence
                if any(trusted in query for trusted in TRUSTED_DNS_HUBS):
                    continue

                # 3. Raccolta dati per Deep Analysis (Beaconing/Entropia)
                dns_queries.append(query)
                if ts_str:
                    try:
                        # Gestione flessibile del timestamp ISO (datetime è già in cima al file)
                        dt = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                        dns_timestamps.append(dt.timestamp())
                    except (ValueError, TypeError):
                        # Ignoriamo timestamp malformati senza bloccare l'analisi
                        pass

                dns_count += 1

        # --- SEZIONE B: LOGICA PAYLOAD & PERSONA ---
        elif proto in ["tls", "http", "quic", "http3", "ssh", "ftp", "rdp", "smb"]:
            payload_traffic += 1
            # Monitoraggio IP Destinatari (escludiamo LAN per il calcolo Persona)
            if dst_ip and net_utils.is_external_traffic(dst_ip):
                unique_dest_ips.add(dst_ip)

    total = dns_count + payload_traffic

    # Safety Check per evitare falsi positivi su host inattivi
    if total < 10:
        return 0.0, "🟢 NORMALE (Volume insufficiente)", []

    # 1. Calcolo Ratio Volumetrico (Scala 0-10)
    ratio = round((dns_count / max(total, 1)) * 10, 2)

    # 2. Esecuzione Deep Analysis (Entropia e Pattern di frequenza)
    deep_analysis = {"dns_risk": 0, "flags": []}
    try:
        # Richiama la funzione a riga 84 (calculate_dns_depth)
        deep_analysis = calculate_dns_depth(dns_queries, dns_timestamps)
    except Exception as ex:
        # Fallback silente per mantenere stabilità
        pass

    reasons = deep_analysis.get("flags", [])
    deep_risk = deep_analysis.get("dns_risk", 0)

    # --- 3. CORRELAZIONE DNS PERSONA (The "Stealth" Sensor) ---
    persona_tag = "Balanced"
    
    # Caso A: L'host parla con il mondo esterno senza MAI risolvere un DNS
    if len(unique_dest_ips) > 3 and dns_count == 0:
        persona_tag = "🚨 STEALTH_C2"
        reasons.append("DIRECT_IP_COMMUNICATION")
        deep_risk += 60 # Forza il verdetto a Critico

    # Caso B: L'host ha un ratio DNS bassissimo rispetto ai flussi (probabile tunneling inverso o malware)
    elif ratio < 0.5 and payload_traffic > 50:
        persona_tag = "⚠️ LOW_COVERAGE"
        reasons.append("LOW_DNS_TO_FLOW_COVERAGE")
        deep_risk += 20

    # --- 4. LOGICA DECISIONALE FINALE ---
    # [FIX] Aggiungo check su query uniche per evitare falsi positivi
    # Il tunneling DNS ha tipicamente MOLTE query uniche (DGA), non poche query ripetute
    unique_queries = len(set(dns_queries))
    
    # Se le query uniche sono poche (< 50), NON è tunneling anche se il volume è alto
    is_real_tunneling = unique_queries >= 50
    
    # [FIX] Anche per SOSPETTO: se ratio è alto ma query uniche sono poche (< 30), è solo polling
    is_suspicious_pattern = (ratio > 3.5 and unique_queries >= 30) or deep_risk >= 40 or any("HIGH" in str(f) for f in reasons)
    
    # Integriamo Ratio, Deep Risk e Persona Verdict
    if ((ratio > 6.0 and dns_count > 25) or deep_risk >= 75) and is_real_tunneling:
        status = "🔴 CRITICO (Potential Tunneling/Exfiltration)"
    elif is_suspicious_pattern:
        status = "🟡 SOSPETTO (Anomalous Pattern)"
    elif "STEALTH" in persona_tag:
        status = f"🔴 CRITICO ({persona_tag})"
    else:
        status = "🟢 NOMINALE"

    # Se abbiamo flag, li formattiamo nello stato per il SOC
    if reasons:
        status += f" [{', '.join(set(reasons))}]"

    return ratio, status, reasons

def _build_operational_advisory(threat_level, has_mitre=False):
    """
    [V8.6] Playbook operativo con consapevolezza del contesto MITRE.
    """
    threat_str = str(threat_level).upper()
    
    # Definiamo i livelli base
    if "CRITICAL" in threat_str or "🔴" in threat_str:
        header = "🚨 **AZIONE CRITICA RICHIESTA**"
        steps = [
            "1. **Isolamento**: Disconnettere l'host dalla rete (Port-shutdown/VLAN Quarantine).",
            "2. **Forensics**: Eseguire dump della RAM per identificare malware fileless.",
            "3. **Triage**: Identificare l'IP sorgente/destinazione per blocchi perimetrali."
        ]
    elif "MEDIUM" in threat_str or "🟡" in threat_str:
        header = "⚠️ **INVESTIGAZIONE NECESSARIA**"
        steps = [
            "- Verificare la legittimità dei processi che hanno generato il traffico.",
            "- Controllare se l'utente ha privilegi amministrativi (SUDO/Admin).",
            "- Monitorare eventuali tentativi di movimento laterale (SMB/RDP)."
        ]
    else:
        header = "✅ **MONITORAGGIO ORDINARIO**"
        steps = ["- Nessuna anomalia grave. Mantenere l'osservazione standard."]

    # Aggiunta dinamica in base al MITRE
    if has_mitre and "CRITICAL" not in threat_str:
        steps.append("💡 *Nota*: Rilevate tecniche MITRE. Verificare corrispondenza con TTP note.")

    content = "\n".join(steps)
    return f"{header}\n{content}"

def _build_executive_summary(target, events, historical_data=None):
    """
    [V8.8.6] Executive Summary - INTEGRATION: Infra Age, Behavioral Ratio & OTX AlienVault
    """
    import ipaddress
    from modules.intel_extended import ti_abuseipdb, ti_virustotal
    from modules.ban_manager import is_whitelisted

    total = len(events)
    if total == 0:
        return "🧭 *Executive Summary V8.7*\n- Nessun dato disponibile per questo host."

    class_count = {}
    proto_count = {}
    dns_stats = {"total": 0, "nxdomain": 0}
    crypto_stats = {"enc": 0, "plain": 0}
    external_ips = set()

    for e in events:
        if not isinstance(e, dict): continue
        src_ip, dest_ip = e.get("src_ip"), e.get("dest_ip")

        is_internal = _is_self_traffic(src_ip, dest_ip)

        app_p = str(e.get("app_proto") or "").lower()
        ev_t = str(e.get("event_type") or "").lower()
        p = app_p if app_p else ev_t
        if p in ["none", "null", "", "flow", "alert"]: p = "tcp_flow"

        if is_internal:
            p = "self_traffic"
        else:
            if dest_ip and not _is_noise_address(dest_ip):
                try:
                    if not ipaddress.ip_address(dest_ip).is_private:
                        external_ips.add(dest_ip)
                except: pass
        proto_count[p] = proto_count.get(p, 0) + 1

        if not is_internal:
            if ev_t == "alert":
                alert_data = e.get("alert") or {}
                sig = str(e.get("signature") or alert_data.get("signature", ""))
                try:
                    cls = classify_signature(sig) or "info"
                except: cls = "info"
                class_count[cls] = class_count.get(cls, 0) + 1

            dns_data = e.get("dns")
            if dns_data:
                d_obj = dns_data[0] if isinstance(dns_data, list) else dns_data
                if isinstance(d_obj, dict):
                    dns_stats["total"] += 1
                    if d_obj.get("rcode") == 3: dns_stats["nxdomain"] += 1

            if p in ["tls", "quic", "http3", "ssh", "rdp"]: crypto_stats["enc"] += 1
            elif p == "http": crypto_stats["plain"] += 1

    osint_hits, max_osint_score = [], 0
    for ip in list(external_ips)[:3]:
        # --- 1. AbuseIPDB ---
        abuse = ti_abuseipdb(ip)
        if abuse.get("ok") and abuse.get("score", 0) > 20:
            osint_hits.append(f"⚠️ `{ip}` (AbuseScore: {abuse['score']})")
            if abuse['score'] > max_osint_score: max_osint_score = abuse['score']
            
        # --- 2. VirusTotal ---
        if max_osint_score < 80:
            vt = ti_virustotal(ip)
            if vt.get("malicious", 0) > 0:
                osint_hits.append(f"☣️ `{ip}` (VT: {vt['malicious']})")
                max_osint_score = 100

        # --- 3. OTX AlienVault (Integrazione v8.8.6) ---
        try:
            from modules.intel_otx import OTXClient
            otx_client = OTXClient()
            otx_info = otx_client.lookup_ioc(ip)
            
            if isinstance(otx_info, dict) and otx_info.get("pulse_count", 0) > 0:
                p_count = otx_info["pulse_count"]
                # Estraiamo i nomi dei primi 2 pulse per popolare l'evidenza OSINT
                p_names = [p.get("name") for p in otx_info.get("pulses", [])[:2] if p.get("name")]
                p_str = ", ".join(p_names) if p_names else "Campagna attiva"
                
                osint_hits.append(f"🛰️ `{ip}` (OTX: {p_count} Pulse — _{p_str}_)")
                
                # Se l'IP è censito su OTX, forziamo il max_osint_score per allertare il compute_threat_level
                if max_osint_score < 75:
                    max_osint_score = 75
        except Exception:
            # Resilienza assoluta: se OTX fallisce, non rompiamo l'Executive Summary
            pass

    entropy_data = analyze_dns_entropy(events)
    avg_entropy = entropy_data[0]
    current_domains_list = entropy_data[4] if len(entropy_data) > 4 else []
    nx_ratio = (dns_stats["nxdomain"] / dns_stats["total"]) if dns_stats["total"] > 0 else 0
    total_crypto = crypto_stats["enc"] + crypto_stats["plain"]
    enc_rate = (crypto_stats["enc"] / total_crypto * 100) if total_crypto > 0 else 100
    try:
        stability_val, stability_status = calculate_pattern_stability(set(proto_count.keys()), set(current_domains_list), historical_data)
    except:
        stability_val, stability_status = 0.5, "STABLE (CALC_ERR)"

    threat, indicators, f_score, is_protected = "🟢 Low - NORMAL", [], 0, False

    relevant_events = [e for e in events if e.get("app_proto") or e.get("alert")]
    enc_total = sum(1 for e in relevant_events if str(e.get("app_proto")).lower() in ["tls", "ssh", "quic"])
    enc_rate = (enc_total / len(relevant_events) * 100) if relevant_events else 100.0

    if is_whitelisted(target):
        is_protected = True
        threat = "🟢 Low (WHITELISTED)"
        indicators = ["IP in Network Whitelist"]
        class_count = {"info": 1}
        f_score = 0.0
    else:
        try:
            threat, mb_ex, indicators, f_score = compute_threat_level_profile(
                class_count=class_count,
                filtered_events=events,
                d_ratio=nx_ratio,
                avg_e=avg_entropy,
                enc_ratio=enc_rate,
                osint_score=max_osint_score,
                target_ip=target
            )
        except Exception as e:
            threat = f"UNKNOWN (ERR: {type(e).__name__})"
            f_score = 0.0

    # --- [V8.8.5] INIEZIONE INFRA AGE & RATIO ---
    infra_info = _calculate_infra_age(events)

    # --- COSTRUZIONE SUMMARY ---
    summary = [
        "🧭 **Executive Summary V8.8.6**",
        f"⏳ **Asset History**: `{infra_info}`",
        f"📝 **Activity**: `{('Active Threat' if max_osint_score > 50 or f_score > 40 else 'Standard Activity')}`",
        f"📊 **Stability**: `{'█' * int(stability_val * 10)}` ({stability_status})",
        f"⚠️ **Threat Level**: `{threat}` (Score: `{f_score:.2f}`)"
    ]

    if osint_hits:
        summary.append(f"🌐 **OSINT Evidence**: {', '.join(osint_hits)}")

    return "\n".join(summary)

# import ipaddress

def _build_soc_narrative(target, events):
    """
    [V6.9] Narrativa focalizzata sul Movimento Laterale.
    Ottimizzata per escludere self-traffic e rumore mDNS.
    """
    if not events: 
        return "📝 **SOC Analyst Assessment**\n_Analisi_: Nessun dato disponibile."

    total = len(events)
    alerts_count = 0
    high_severity_alerts = 0
    internal_dests = set()

    for e in events:
        if not isinstance(e, dict): continue

        # 1. Analisi Severity Alert
        if e.get("event_type") == "alert":
            alerts_count += 1
            # Se Suricata è configurato con priority 1 = High
            if e.get("alert", {}).get("priority") == 1:
                high_severity_alerts += 1

        # 2. Rilevamento Reconnaissance (East-West)
        dst = e.get("dest_ip")
        if dst and dst != target: # Esclude self-traffic
            try:
                ip_obj = ipaddress.ip_address(dst)
                # Filtro granulare: Privati RFC1918, NO Loopback, NO Multicast/Reserved
                if (ip_obj.is_private and 
                    not ip_obj.is_loopback and 
                    not ip_obj.is_multicast and 
                    not ip_obj.is_reserved):
                    internal_dests.add(dst)
            except ValueError:
                continue

    # 3. Logica di Valutazione
    count = len(internal_dests)
    if count > 15:
        status = f"🔴 **Internal Recon**: Mappatura rete in corso ({count} target interni)."
    elif count > 5:
        status = f"🟡 **Lateral Noise**: Attività East-West moderata ({count} target)."
    else:
        status = "🟢 **Nominal**: Traffico locale assente o limitato."

    # 4. Arricchimento Alert
    alert_focus = f"`{alerts_count}` alert totali"
    if high_severity_alerts > 0:
        alert_focus += f" (DI CUI **{high_severity_alerts} AD ALTA PRIORITÀ**)"

    return (
        "📝 **SOC Analyst Assessment**\n"
        f"- *Analisi*: {status}\n"
        f"- *Focus*: {alert_focus} su `{total}` flussi analizzati."
    )

def _calculate_dns_cipher_ratio(dns_count, cipher_count):
    """
    Standardized DNS/Cipher Ratio - Roadmap v13.0 (Oracle v9 Logic)
    Calcola il peso del traffico DNS rispetto al traffico cifrato (TLS/QUIC).
    """
    total_relevant = dns_count + cipher_count
    if total_relevant == 0:
        return 0.0, "🟢 NOMINAL"

    # Rapporto basato sul totale dei flussi analizzati
    ratio = dns_count / total_relevant
    
    # Soglie Roadmap v13.0
    if ratio > 0.80:
        status = "🔴 CRITICAL (Likely Tunneling)"
    elif ratio > 0.60:
        status = "🟠 SUSPICIOUS (High Activity)"
    elif ratio > 0.40:
        status = "🟡 WARNING (Anomalous)"
    else:
        status = "🟢 NOMINAL"
        
    return round(ratio, 2), status

def _build_behavior(events):
    """
    [V8.3] Profilo comportamentale avanzato.
    Integrazione: DNS Health Esteso (V8.3) con tracking SERVFAIL/REFUSED.
    """
    proto_count = {}
    class_count = {}
    dest_domains = {}

    # [V8.3] Inizializzazione statistiche crittografiche e DNS estese
    dns_stats = {"total": 0, "nxdomain": 0, "servfail": 0, "refused": 0}
    crypto_stats = {"enc": 0, "plain": 0}

    if not events:
        return "\n🧬 *Behavior Profile*\n🔹 Nessun dato disponibile."

    # Pattern di rumore hardware/TLS da ignorare
    NOISE_PATTERNS = ["invalid checksum", "invalid record type"]
    # Protocolli considerati sicuri/cifrati
    ENCRYPTED_PROTOS = ["tls", "quic", "http3", "ssh", "rdp"]

    for e in events:
        if not isinstance(e, dict) or not e:
            continue

        src_ip = e.get("src_ip")
        dest_ip = e.get("dest_ip")

        # --- 0. FILTRO ANTI-RUMORE & SELF-TRAFFIC ---
        alert_data = e.get("alert") or {}
        sig_from_alert = ""
        if isinstance(alert_data, dict):
            sig_from_alert = alert_data.get("signature") or ""

        sig_data = str(e.get("signature") or sig_from_alert or "")

        if any(p in sig_data.lower() for p in NOISE_PATTERNS):
            continue

        is_internal = net_utils.is_self_traffic(src_ip, dest_ip)

        # --- 1. MOTORE PROTOCOLLI & ENCRYPTION TRACKING ---
        app_p = str(e.get("app_proto") or "").lower()
        ev_t = str(e.get("event_type") or "").lower()
        p = app_p if app_p else ev_t

        http_data = e.get("http") or {}
        is_h3 = http_data.get("http3", False) if isinstance(http_data, dict) else False
        d_port = e.get("dest_port")
        transport = str(e.get("proto") or "").lower()

        if is_h3:
            p = "http3"
        elif p == "flow" and d_port == 443 and transport == "udp":
            p = "quic"

        if p in ["none", "null", "", "flow", "alert"]:
            p = "tcp_flow"

        if is_internal:
            p = "self_traffic"
        else:
            if p in ENCRYPTED_PROTOS:
                crypto_stats["enc"] += 1
            elif p == "http":
                crypto_stats["plain"] += 1

        proto_count[p] = proto_count.get(p, 0) + 1

        # --- 2. CLASSIFICAZIONE SIGNATURE ---
        if not is_internal:
            cls = "info"
            try:
                cls = classify_signature(sig_data) or "info"
            except:
                cls = "info"
            class_count[cls] = class_count.get(cls, 0) + 1

        # --- 3. ESTRAZIONE DOMINI & ANALISI DNS ESTESA (V8.3) ---
        if not is_internal:
            domain = None
            dns_data = e.get("dns")

            if dns_data:
                d_obj = dns_data[0] if isinstance(dns_data, list) and dns_data else dns_data
                if isinstance(d_obj, dict):
                    domain = d_obj.get('rrname') or d_obj.get('query') or d_obj.get('answer')
                    
                    # Analisi RCODE (Codici di errore DNS)
                    # 0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN, 5=REFUSED
                    rcode = d_obj.get("rcode")
                    if rcode is not None:
                        dns_stats["total"] += 1
                        if rcode == 3: dns_stats["nxdomain"] += 1
                        elif rcode == 2: dns_stats["servfail"] += 1
                        elif rcode == 5: dns_stats["refused"] += 1

            if not domain:
                tls_data = e.get("tls") or {}
                if isinstance(tls_data, dict):
                    domain = tls_data.get('sni')

            if domain and isinstance(domain, str):
                clean_domain = domain.lower().rstrip('.')
                if "." in clean_domain and not clean_domain.replace(".", "").isdigit():
                    dest_domains[clean_domain] = dest_domains.get(clean_domain, 0) + 1

    # --- 4. ASSEMBLAGGIO RISULTATI ---
    p_icons = {"quic": "⚡", "http3": "🌐", "dns": "🔎", "tls": "🔒", "http": "📄", "tcp_flow": "🔌", "ssh": "🔑", "rdp": "🖥️", "self_traffic": "🔄"}
    p_items = [f"{p_icons.get(p_name, '📡')}{p_name}({count})" for p_name, count in sorted(proto_count.items(), key=lambda x: x[1], reverse=True)[:5]]
    p_str = ", ".join(p_items)

    c_str = ", ".join([f"*{c}*({n})" for c, n in sorted(class_count.items(), key=lambda x: x[1], reverse=True)[:5]]) if class_count else "Dati(0) [Traffico interno/filtrato]"

    res = ["\n🧬 *Behavior Profile*", f"🔹 Protocolli: {p_str if p_str else 'N/A'}", f"🔹 Classi Alert: {c_str}"]

    # --- 4.5 KPI DINAMICI (DNS Health V8.3) ---
    if dns_stats["total"] > 0:
        total_errors = dns_stats["nxdomain"] + dns_stats["servfail"] + dns_stats["refused"]
        d_rate = (total_errors / dns_stats["total"]) * 100
        d_status = "🟢" if d_rate < 15 else "🟡" if d_rate < 40 else "🔴"
        
        # Stringa dettagliata per salute DNS
        health_str = f"📊 **DNS Health**: {d_status} {d_rate:.1f}% Errors ({total_errors}/{dns_stats['total']})"
        health_details = f"   └ NX: {dns_stats['nxdomain']} | SF: {dns_stats['servfail']} | RF: {dns_stats['refused']}"
        res.append(health_str)
        res.append(health_details)

    # Encryption Score
    total_crypto = crypto_stats["enc"] + crypto_stats["plain"]
    if total_crypto > 0:
        e_rate = (crypto_stats["enc"] / total_crypto) * 100
        e_status = "🟢" if e_rate > 85 else "🟡" if e_rate > 60 else "🔴"
        res.append(f"🔐 **Encryption Score**: {e_status} {e_rate:.1f}% (Cifrato vs Chiaro)")

    # DNS/Cipher Ratio
    ratio_val, ratio_status = _calculate_dns_cipher_ratio(dns_stats["total"], crypto_stats["enc"])
    r_icon = "🟢" if "NORMAL" in ratio_status else "🟡" if "SUSPICIOUS" in ratio_status else "🔴"
    res.append(f"🔎 **DNS/Cipher Ratio**: {r_icon} `{ratio_val}:1` ({ratio_status})")

    if dest_domains:
        top_d = ", ".join([f"`{d}`" for d, _ in sorted(dest_domains.items(), key=lambda x: x[1], reverse=True)[:5]])
        res.append(f"🌐 **Targeted Domains**: {top_d}")

    return "\n".join(res)

# import ipaddress

def _build_mini_timeline(events, target_ip, limit=10):
    """
    [V5.1] Smart Internal Mapping & Risk Engine Integration.
    Pulisce il rumore Self-Traffic/Discovery e aggrega i servizi di sistema.
    """
    header = "🕒 Protocol-Aware Timeline (Aggregated)"
    if not events:
        return f"{header}\n- _Dati non disponibili._", [], {}

    PROTO_ICONS = {
        "QUIC": "⚡", "HTTP3": "🌐", "TLS": "🔒", "SSL": "🔒",
        "DNS": "🔎", "HTTP": "📄", "FLOW": "🔌", "SSH": "🔑",
        "SMB": "📂", "RDP": "🖥️", "FTP": "📁", "MDNS": "📢", "SSDP": "📡"
    }

    NOISE_PATTERNS = ["invalid checksum", "invalid record type", "stream reassemble"]

    processed_groups = []
    massive_wan_targets = []

    # --- CONTATORI INTELLIGENCE V5.1 ---
    stats = {
        "dns_count": 0, "tls_count": 0, "total_events": 0,
        "self_events": 0, "lan_events": 0, "wan_events": 0,
        "quiet_internal_count": 0 # Counter per il mapping silenzioso
    }

    # Analizziamo un campione significativo
    for e in events[-150:]:
        if not isinstance(e, dict): continue

        # 1. FILTRO RUMORE (Signature)
        sig = str(e.get("alert", {}).get("signature") or e.get("signature") or "").lower()
        if any(p in sig for p in NOISE_PATTERNS): continue

        # 2. LOGICA PROTOCOLLI
        event_type = str(e.get("event_type", "FLOW")).upper()
        app_proto = str(e.get("app_proto", "")).upper()

        if e.get("http", {}).get("http3"):
            proto = "HTTP3"
        elif app_proto == "QUIC" or (str(e.get("proto")).upper() == "UDP" and 443 in [e.get("dest_port"), e.get("src_port")]):
            proto = "QUIC"
        else:
            proto = app_proto if (app_proto and app_proto != "FAILED") else event_type

        # --- 3. IP TAGGING & STATS (V10.1 HARDENED) ---
        # Estrazione sicura delle entry sorgente e destinazione dal log di Suricata
        src_ip = str(e.get("src_ip") or "0.0.0.0")
        dest_ip = str(e.get("dest_ip") or "0.0.0.0")

        # 1. Filtro Rumore Reale: scartiamo solo se è loopback o se l'host parla con se stesso
        if net_utils.is_self_traffic(src_ip, dest_ip) or net_utils.is_broadcast(dest_ip):
            stats["quiet_internal_count"] += 1
            stats["self_events"] += 1
            continue

        # 2. Classificazione basata sulla natura dell'IP
        ip_status = classify_ip(dest_ip) 
        is_private = ipaddress.ip_address(dest_ip).is_private

        # 3. Assegnazione Tag Forzata (Priorità alla realtà dell'IP)
        if not is_private:
            tag = "🌐 WAN"
            stats["wan_events"] += 1
        elif "ROUTER" in ip_status or dest_ip.split('.')[-1] in ['1', '254']:
            tag = "⚡ GW"
            stats["lan_events"] += 1
        else:
            tag = "🏠 LAN"
            stats["lan_events"] += 1

        # Update Ratio Stats per Risk Engine
        if proto == "DNS": stats["dns_count"] += 1
        if proto in ["TLS", "SSL", "HTTPS", "QUIC", "HTTP3"]: stats["tls_count"] += 1

        # 4. VOLUME VISUALIZER
        f = e.get("flow", {})
        bytes_t = f.get("bytes_toserver", 0) + f.get("bytes_toclient", 0)
        bucket = "██" if bytes_t > 5242880 else "⬛" if bytes_t > 1048576 else "▣" if bytes_t > 51200 else "▢" if bytes_t > 1024 else "·"

        # --- 5. DETTAGLIO EVENTO (V6.1 Ultra-Naming) ---
        asn_info = e.get("alert", {}).get("source_asn") or e.get("dest_asn")
        detail = sig if (sig and sig != "") else None
        
        if not detail:
            sni = e.get("tls", {}).get("sni")
            if sni:
                detail = f"{proto}: {sni}"
            elif proto == "DNS":
                dns = e.get("dns", {})
                d_obj = dns[0] if isinstance(dns, list) and dns else dns
                if isinstance(d_obj, dict):
                    q = (d_obj.get('rrname') or d_obj.get('query') or "").rstrip('.')
                    rcode = d_obj.get("rcode")
                    err = " [❌ NXDOMAIN]" if rcode == 3 else " [❌ ERR]" if rcode in [2, 5] else ""
                    detail = f"DNS: {q}{err}"

            # Naming Engine Fallback
            if not detail or detail == proto:
                try:
                    from modules.profile import get_friendly_name
                    friendly_target = get_friendly_name(dest_ip, asn_info)
                except:
                    friendly_target = dest_ip
                detail = f"{proto} to {friendly_target}"

        # 6. AGGREGAZIONE TEMPORALE (30s)
        display = f"{bucket} {PROTO_ICONS.get(proto, '📡')} {detail or proto}"
        ts_raw = str(e.get("timestamp", ""))
        ts_hms = ts_raw.split('T')[-1][:8] if 'T' in ts_raw else "00:00:00"

        try:
            h, m, s = map(int, ts_hms.split(':'))
            curr_sec = h * 3600 + m * 60 + s
        except:
            curr_sec = 0

        is_dup = False
        if processed_groups:
            last = processed_groups[-1]
            if last['display'] == display and last['dest_ip'] == dest_ip and abs(curr_sec - last['_sec']) < 30:
                is_dup = True

        if is_dup:
            processed_groups[-1]['count'] += 1
            processed_groups[-1]['ts'] = ts_hms
        else:
            processed_groups.append({
                'ts': ts_hms, 'tag': tag, 'display': display,
                'count': 1, 'dest_ip': dest_ip, '_sec': curr_sec
            })
            if bucket in ["██", "⬛"] and tag == "🌐 WAN":
                massive_wan_targets.append(dest_ip)

    # 7. COSTRUZIONE OUTPUT FINALE
    lines = []
    if stats["quiet_internal_count"] > 0:
        lines.append(f"- 🔄 `INTERNAL` | ⚙️ **{stats['quiet_internal_count']} eventi di servizio** (Aggregati/Nascosti)")

    for g in processed_groups[-limit:]:
        line = f"- `{g['ts']}` | {g['tag']} {g['display']}"
        if g['count'] > 1:
            line += f" **(x{g['count']})**"
        lines.append(line)

    timeline_text = header + "\n" + ("\n".join(lines) if lines else "- _Nessun evento rilevante_")

    return timeline_text, list(set(massive_wan_targets)), stats

def _build_behavioral_delta_v84(target_ip, events, baseline):
    """
    [V8.4] Delta Engine con protezione statistica (Significance Threshold).
    """
    import ipaddress

    def is_wan(ip):
        try:
            ip_obj = ipaddress.ip_address(ip)
            # Esclude privati, loopback, multicast e l'ip target
            return not (ip_obj.is_private or ip_obj.is_loopback or 
                       ip_obj.is_multicast or str(ip) == target_ip)
        except: return False

    wan_events = [e for e in events if is_wan(e.get("dest_ip", ""))]
    wan_count = len(wan_events)
    
    # 2. Logica di Significatività (V8.4)
    # Se il volume è troppo basso (< 20 eventi), non facciamo calcoli percentuali
    if wan_count < 20 and baseline < 20:
        return ("\n🧠 **Behavioral Delta**: 🟢 NOMINALE (Volume troppo basso per analisi statistica)", 0.0)

    if baseline <= 0:
        return ("\n🧠 **Behavioral Delta**: 🆕 **NEW HOST** rilevato sul perimetro WAN.", 0.0)

    delta_perc = ((wan_count - baseline) / baseline * 100)

    # 3. Decision Matrix con icone SOC
    if delta_perc > 200:
        status, icon = "🚨 **ANOMALIA CRITICA**", "🔴"
    elif delta_perc > 70:
        status, icon = "⚠️ **ATTIVITÀ SOSPETTA**", "🟡"
    else:
        status, icon = "✅ **ATTIVITÀ NOMINALE**", "🟢"

    msg = [
        "\n🧠 **Behavioral Delta Engine (WAN)**",
        f"{icon} {status}: {delta_perc:+.1f}% rispetto alla baseline.",
        f"- Attuale: `{wan_count}` | Media Storica: `{baseline:.1f}`"
    ]

    return "\n".join(msg), delta_perc

def _build_correlations_v84(ip):
    """
    [V8.4] Correlazioni Cloud-Aware.
    Gestisce IPv6 e filtra il rumore degli ASN dei grandi Content Delivery Networks.
    """
    if not ip: return ""
    lines = ["\n🔗 **Correlazioni & Relazioni IP**"]
    
    # ASN da non evidenziare come "Stesso ASN" perché troppo comuni (Cloudflare, Akamai, AWS, etc.)
    COMMON_ASNS = [13335, 20940, 16509, 15169, 16625]

    try:
        from modules.correlate import correlate_ip, asn_lookup

        corr = correlate_ip(ip)
        if not isinstance(corr, dict) or not corr.get("related"):
            return "\n🔗 **Correlazioni**: Nessuna relazione rilevata."

        target_asn_data = asn_lookup(ip)
        t_asn = target_asn_data.get("asn") if isinstance(target_asn_data, dict) else None

        related = corr.get("related", [])
        for r in related[:8]:
            if not isinstance(r, dict): continue

            rip = r.get("ip", "0.0.0.0")
            score = r.get('score', 0)
            heat = "🔥" if score > 80 else "🔸" if score > 40 else "🔹"

            r_data = asn_lookup(rip)
            note = ""

            if isinstance(r_data, dict):
                rasn = r_data.get("asn")
                rorg = (r_data.get("org") or "Unknown")[:18].strip()
                
                # Tagging Intelligente
                if t_asn and rasn == t_asn:
                    if rasn in COMMON_ASNS:
                        note = f"☁️ (Shared Cloud: {rorg})"
                    else:
                        note = f"🎯 **Infrastruttura Comune** ({rorg})"
                else:
                    note = f"({rorg})"

            # Padding flessibile per gestire IPv4 e IPv6
            lines.append(f"- {heat} `{rip:<18}` | Score: `{score:>2}` | {note}")

    except Exception:
        lines.append("- _Errore analisi correlazioni (Timeout/Rate Limit)_")

    return "\n".join(lines)

# import ipaddress

def _filter_out_noise_v62(events):
    """
    [V6.2] Blindatura con validazione IP strutturata.
    Elimina rumore multicast, broadcast, loopback e checksum invalidi.
    """
    if not isinstance(events, list):
        return []

    # IP statici di rumore (stringhe)
    noise_ips = {"127.0.0.1", "::1", "0.0.0.0", "255.255.255.255", "None"}
    clean_events = []

    for e in events:
        if not isinstance(e, dict): continue

        # Normalizzazione chiavi
        src = e.get("src_ip") or e.get("source_ip")
        dst = e.get("dest_ip") or e.get("destination_ip")

        # 1. Filtro dati mancanti o auto-comunicazione
        if not src or not dst or src == dst:
            continue

        # 2. Filtro IP statici
        if src in noise_ips or dst in noise_ips:
            continue

        # 3. Analisi IP Intelligente (ipaddress)
        try:
            # Usiamo una cache locale o check rapidi per performance
            dst_obj = ipaddress.ip_address(dst)
            
            # Scartiamo Multicast (mDNS, LLMNR, SSDP) e Reserved
            if dst_obj.is_multicast or dst_obj.is_reserved or dst_obj.is_loopback:
                continue
                
            # Scartiamo il Broadcast universale IPv4 (già in noise_ips, ma per sicurezza)
            if dst == "255.255.255.255":
                continue
        except ValueError:
            # Se l'IP è malformato, lo scartiamo
            continue

        # 4. Filtro Signature Noise (Alert non rilevanti per la sicurezza)
        sig = str(e.get("alert", {}).get("signature") or e.get("signature") or "").lower()
        if "invalid checksum" in sig or "stream reassemble" in sig:
            continue

        clean_events.append(e)

    return clean_events

def _get_baseline_stats(target_ip):
    """
    [V3.0 Hardened] Recupera baseline media e confidenza dal DB SQLite locale.
    Evoluzione della v2.1 con protezione totale anti-NoneType e import resilienti.
    """
# import os
# import sqlite3

    db_path = "/opt/nanobot/data/baseline.db"

    if not os.path.exists(db_path):
        return {"avg_events": 0.0, "observations": 0}

    try:
        # L'uso di 'with' garantisce la chiusura pulita dei descrittori del DB
        with sqlite3.connect(db_path, timeout=5) as conn:
            conn.row_factory = sqlite3.Row  # Accesso dizionatoriale per nome colonna
            cursor = conn.cursor()

            # AVG calcola la baseline reale; COUNT misura la confidenza statistica
            query = "SELECT AVG(avg_hourly) as baseline, COUNT(*) as obs FROM ip_stats WHERE ip = ?"
            cursor.execute(query, (str(target_ip),))
            row = cursor.fetchone()

            # Hardening: Verifichiamo che ci siano osservazioni E che la baseline non sia None
            if row and row['obs'] > 0 and row['baseline'] is not None:
                return {
                    "avg_events": round(float(row['baseline']), 2),
                    "observations": int(row['obs'])
                }

    except sqlite3.Error as e:
        # Log di debug asincrono senza interrompere l'analisi del profilo host
        print(f"[-] DB Error (Baseline Engine v3.0): {e}")

    # Fallback sicuro in caso di IP mai visto o DB locked
    return {"avg_events": 0.0, "observations": 0}

def _build_behavioral_delta_v58(target_ip, current_events, delta_perc, is_anomaly, is_update, is_warning=False, is_tunneling=False):
    """
    [V5.8] Ottimizzazione stringhe e protezione statistica.
    Unifica la gestione dei segni e migliora la leggibilità dei report.
    """
    # Recupero baseline (Resilienza: se _get_baseline_stats restituisce un dict, estraiamo il valore)
    stats = _get_baseline_stats(target_ip)
    baseline_avg = stats.get("avg_events", 0) if isinstance(stats, dict) else (stats or 0)
    
    current_count = len(current_events) if isinstance(current_events, list) else 0
    delta_msg = ["\n🧠 **Behavioral Delta Engine (WAN-Focused)**"]

    # 1. PRIORITÀ 0: TUNNELING
    if is_tunneling:
        delta_msg.extend([
            "🛰️ **RILEVATO SOSPETTO TUNNELING DNS**",
            "⚠️ *Alert: Possibile Esfiltrazione dati o Beaconing C2*",
            f"- Volume Query: `{current_count}` ev/periodo",
            "- Status: 🔴 **INVESTIGAZIONE IMMEDIATA**"
        ])
        return "\n".join(delta_msg)

    # 2. PRIORITÀ 1: ANOMALIE E AGGIORNAMENTI
    if is_anomaly or is_warning or is_update:
        if is_update:
            icon, label = "📦", "Manutenzione / Aggiornamenti"
        else:
            icon, label = ("🚨", "Anomalia di volume") if is_anomaly else ("⚠️", "Volume sopra media")
        
        delta_msg.append(f"{icon} **{label}**")
        delta_msg.append(f"- Attuale: `{current_count}` ev/periodo")

        if baseline_avg > 0:
            delta_msg.append(f"- Media storica: `{baseline_avg:.1f}` ev/periodo")
            # Uso f-string con segno forzato per pulizia estrema
            delta_msg.append(f"- Deviazione: **{delta_perc:+.1f}%**")
        else:
            delta_msg.append("- Baseline: 🆕 *Nuovo host (Apprendimento)*")

    # 3. PRIORITÀ 2: NOMINALE
    else:
        delta_msg.append(f"✅ **Attività nominale** (Deviazione: {delta_perc:+.1f}%)")
        delta_msg.append("- Il volume rientra nei parametri di normalità dell'host.")

    return "\n".join(delta_msg)

# import ipaddress

def _calculate_confidence_score_v60(events, baseline, target_ip, d_ratio, avg_e):
    """
    [V10.2 - SOC ALLIGNED] Risk Score Logic.
    Ribaltata la logica: partiamo da 0 (PULITO) e saliamo in base alle minacce.
    """
    risk_score = 0.0
    reasons = []

    # Domini che giustificano traffico "rumoroso"
    SAFE_UPDATE_DOMAINS = {
        "elastic.co", "ubuntu.com", "debian.org", "github.com",
        "microsoft.com", "google.com", "telegram.org", "ipinfo.io"
    }

    checksum_alerts = 0
    critical_threats = 0
    is_update_context = False
    internal_targets = set()

    for e in events:
        if not isinstance(e, dict): continue

        # 1. LATERAL MOVEMENT & UPDATE CHECK
        dst = e.get("dest_ip")
        if dst:
            try:
                dst_obj = ipaddress.ip_address(dst)
                if dst_obj.is_private and dst != target_ip:
                    internal_targets.add(dst)
            except: pass

        dns_query = str(e.get("dns", {}).get("rrname", "")).lower()
        if any(dom in dns_query for dom in SAFE_UPDATE_DOMAINS):
            is_update_context = True

        # 2. CATEGORIZZAZIONE ALERT
        if e.get("event_type") == "alert":
            sig = str(e.get("signature", "")).lower()
            cat = str(e.get("alert", {}).get("category", "")).lower()

            if "invalid checksum" in sig:
                checksum_alerts += 1
            elif any(k in cat for k in ["trojan", "malware", "exploit", "attack"]):
                critical_threats += 1

    # --- APPLICAZIONE INCREMENTALE DEL RISCHIO (SOC v3.0 Style) ---

    # A. Segnale Sporco (Checksum)
    if checksum_alerts > 0:
        # Se è un update è rumore trascurabile (2), altrimenti è un'anomalia (10)
        risk_score += 2 if is_update_context else 10
        reasons.append("Network Noise (Update)" if is_update_context else "Network Noise (Anomaly)")

    # B. Lateral Movement
    lan_count = len(internal_targets)
    if lan_count > 3:
        # Incremento rischio per scansione interna
        risk_score += 25 if lan_count < 10 else 50
        reasons.append(f"Lateral Movement ({lan_count} targets)")

    # C. Threat Level (Massima priorità)
    if critical_threats > 0:
        risk_score += 80
        reasons.append("Security Threats Detected")

    # D. Metriche Protocollo
    if d_ratio > 15:
        risk_score += 15
        reasons.append("Anomalia DNS Ratio")
    if avg_e > 6.0 and not is_update_context:
        risk_score += 10
        reasons.append("Alta Entropia (Non-Update)")

    # Finalizzazione: Cap a 100 e calcolo Label inversa
    risk_score = round(min(100.0, risk_score), 2)
    
    # Label coerente con il rischio (0-100)
    if risk_score < 15:
        label = "🟢 NOMINALE"
    elif risk_score < 45:
        label = "🟡 SOSPETTO"
    else:
        label = "🔴 CRITICO"

    return risk_score, label, reasons

def _get_mitre_projection_v66(conf_reasons, d_ratio, avg_e, events=None):
    """
    [V6.6] Mapping MITRE con raggruppamento per Kill Chain.
    Migliorata la distinzione tra Tattica e Tecnica.
    """
    projections = {} # Usiamo un dizionario {Tattica: {Tecniche}}
    reasons_flat = " ".join(conf_reasons).lower()

    # Dizionario esteso con Tattiche (Codice: (Icona, Tattica, Tecnica))
    MAP = {
        "2020123": ("🌐", "C2", "T1071.001: Web Protocols"),
        "2016141": ("🌐", "C2", "T1071.004: DNS Beaconing"),
        "2010935": ("🚀", "LATERAL", "T1021.002: SMB Admin Shares"),
        "2001219": ("🔑", "CREDENTIALS", "T1110.001: Brute Force"),
        "2010144": ("🔍", "RECON", "T1046: Network Scanning"),
        "2018959": ("📡", "EXECUTION", "T1105: Ingress Tool Transfer")
    }

    def add_proj(icon, tactic, tech):
        if tactic not in projections: projections[tactic] = set()
        projections[tactic].add(f"{icon} **{tech}**")

    # 1. Analisi SID
    if events and isinstance(events, list):
        for e in events:
            sid = str(e.get("alert", {}).get("signature_id", ""))
            if sid in MAP:
                add_proj(*MAP[sid])

    # 2. Analisi Euristica
    if d_ratio > 8.0:
        add_proj("🌐", "C2", "T1071.004: DNS Beaconing (High Ratio)")
    if "lateral" in reasons_flat:
        add_proj("🚀", "LATERAL", "T1021: Remote Services")
    if "volume" in reasons_flat and d_ratio > 5.0:
        add_proj("📦", "EXFIL", "T1048: Exfiltration over Alt Protocol")

    # 3. Formattazione Finale Raggruppata
    if not projections:
        return ["Nessuna tecnica MITRE rilevata."]

    output = []
    for tactic in sorted(projections.keys()):
        techs = " | ".join(sorted(projections[tactic]))
        output.append(f"**[{tactic}]** {techs}")
    
    return output

import socket
from functools import lru_cache
# import ipaddress

@lru_cache(maxsize=1000)
def _get_cached_asn_v62(ip):
    """Caching potenziato con gestione eccezioni specifica."""
    import modules.net_utils as net_utils
    
    # Se l'IP è un asset interno o locale, intercettalo subito senza fare query esterne
    if net_utils.is_internal_traffic(ip):
        return "Private/Internal"
        
    try:
        res = asn_lookup(ip)
        if not res or not res.get('org'):
            return "Org Sconosciuta"
        # Abbreviamo nomi troppo lunghi per mantenere il report pulito
        return res['org'][:25]
    except Exception:
        return "Lookup Fallito"

def _get_enriched_domains_v62(events, limit=5):
    """
    [V6.2] Estrazione con sanitizzazione stringhe e protezione IP progressiva.
    """
    domain_items = []
    seen_domains = set()
    socket.setdefaulttimeout(1.2) # Timeout leggermente più aggressivo

    for e in events:
        if not isinstance(e, dict): continue

        # Estrazione e pulizia nome dominio
        d_raw = e.get("dns", {}).get("rrname", "")
        if not d_raw: continue
        
        d_name = d_raw.lower().rstrip('.') # Rimuove punto finale (es. google.com.)

        # 1. FILTRO NOISE (Arpa & Local)
        if any(x in d_name for x in ("in-addr.arpa", "ip6.arpa", ".local", ".lan")):
            continue

        if d_name not in seen_domains:
            seen_domains.add(d_name)
            
            try:
                dest_ip = e.get("dest_ip")
                lookup_ip = None

                # 2. DETERMINAZIONE IP DI LOOKUP
                if dest_ip:
                    try:
                        d_obj = ipaddress.ip_address(dest_ip)
                        if not d_obj.is_private:
                            lookup_ip = dest_ip
                    except: pass

                # Se non abbiamo un IP WAN, tentiamo la risoluzione DNS
                if not lookup_ip:
                    lookup_ip = socket.gethostbyname(d_name)

                asn_org = _get_cached_asn_v62(lookup_ip)
            except Exception:
                asn_org = "IP non risolvibile"

            domain_items.append(f"• `{d_name}` — _{asn_org}_")

            if len(domain_items) >= limit:
                break

    return "\n".join(domain_items) if domain_items else "Nessun dominio WAN rilevante."

# import ipaddress

def _analyze_lateral_movement_v68(events, source_ip):
    """
    [V6.8] Analisi Movimento Laterale Avanzata.
    Unisce validazione IP scientifica, analisi fan-out e ispezione 
    Named Pipes (RPC over SMB) per rilevare tool di post-exploitation.
    """
    INTERNAL_WHITELIST = {"192.168.1.1", "192.168.1.254", "8.8.8.8", "1.1.1.1"}
    CRITICAL_PIPES = ['lsarpc', 'samr', 'svcctl', 'srvsvc', 'winreg', 'atsvc', 'epmapper']

    target_hosts = set()
    protocols = set()
    rpc_sessions = []
    checksum_errors = 0
    suspicious_score = 0

    for e in events:
        if not isinstance(e, dict): continue

        d_ip = e.get("dest_ip")
        if not d_ip: continue

        # 1. Check Hardware Offloading (Alert parsing)
        alert_msg = str(e.get("alert", {}).get("signature") or "").lower()
        if "invalid checksum" in alert_msg:
            checksum_errors += 1

        # 2. FILTRO LATERALE SCIENTIFICO
        try:
            addr = ipaddress.ip_address(d_ip)
            
            # Condizioni: Interno, Non-Self, Non-Multicast/Broadcast
            if addr.is_private and d_ip != source_ip:
                if not addr.is_multicast and d_ip not in INTERNAL_WHITELIST:
                    if not d_ip.endswith(".255"):
                        target_hosts.add(d_ip)
                        protocols.add(e.get("proto", "TCP/UDP").upper())

                        # 3. ISPEZIONE PROFONDA SMB/RPC (Named Pipes)
                        # Cerchiamo accessi a share amministrative o pipe di sistema
                        smb_data = e.get('smb', {})
                        pipe = (smb_data.get('filename') or smb_data.get('share') or "").lower()
                        
                        if any(cp in pipe for cp in CRITICAL_PIPES):
                            rpc_sessions.append(pipe)
                            suspicious_score += 20
                        elif "admin$" in pipe or "c$" in pipe or "ipc$" in pipe:
                            rpc_sessions.append(f"Share Admin: {pipe}")
                            suspicious_score += 15

        except ValueError:
            continue 

    count = len(target_hosts)

    # 4. Classificazione Dinamica (Corretta con RPC insights)
    if count == 0:
        status, desc = "🟢 NORMALE", "Isolamento LAN rispettato."
    elif count <= 3 and not rpc_sessions:
        status, desc = "🟢 NORMALE", f"Attività minima verso {count} host interni."
    elif rpc_sessions:
        status, desc = "🟡 ADMIN/RPC", f"Accesso a Pipe Critiche ({', '.join(set(rpc_sessions[:2]))}) su {count} target."
        suspicious_score += 10
    elif count <= 10:
        status, desc = "🟡 SOSPETTO", f"Pattern di Discovery rilevato su {count} target."
        suspicious_score += 15
    else:
        status, desc = "🔴 CRITICO", f"Movimento Laterale confermato: {count} target coinvolti."
        suspicious_score += 50

    hw_insight = ""
    if checksum_errors > 15:
        hw_insight = "⚡ **NIC Offloading**: Rilevati volumi hardware-processed."

    return {
        "status": status,
        "desc": desc,
        "targets": sorted(list(target_hosts)),
        "protocols": sorted(list(protocols)),
        "hw_insight": hw_insight,
        "lateral_score": min(suspicious_score, 100)
    }

def compute_threat_level_profile(class_count, filtered_events, d_ratio=0, avg_e=0, osint_score=0, target_ip=None, lateral_score=0):
    """
    [V13.0 - ORACLE v9 ENGINE]
    Analisi Context-Aware con Roadmap v13.0:
    - Loopback/Proxy Recognition
    - Standardized DNS Ratio (0.40/0.60/0.80)
    - Powerhouse Hardened & Protocol Aware
    """
    import math
# import json
# import os

    # 1. CARICAMENTO WHITELIST DINAMICA
    trust_file = "/opt/nanobot/data/whitelist.json"
    trusted_ips = []
    trusted_domains = []

    if os.path.exists(trust_file):
        try:
            with open(trust_file, 'r') as f:
                wl_data = json.load(f)
                if isinstance(wl_data, list):
                    trusted_ips = wl_data
                else:
                    trusted_ips = wl_data.get("ips", [])
                    trusted_domains = wl_data.get("domains", [])
        except:
            pass

    # A. Check IP immediato
    if target_ip and (target_ip in trusted_ips or target_ip in ["127.0.0.1", "::1"]):
        if target_ip in ["127.0.0.1", "::1"]:
            return "🟢 Low (LOOPBACK)", 0.0, ["Local Loopback Interface"], 0.0
        return "🟢 Low (WHITELISTED)", 0.0, ["IP Whitelisted"], 0.0

    # 2. INIZIALIZZAZIONE & FILTRI
    weights = {"critical": 500, "threat": 250, "suspicious": 100, "info": 1}
    raw_score = 0
    total_bytes = 0
    p2p_detected = False
    indicators = set()

    # Contatori per DNS vs TLS Ratio
    dns_queries = 0
    tls_sessions = 0
    total_flows = len(filtered_events)

    # Whitelist interna per evitare falsi positivi
    TRUSTED_HUBS = ["akamai", "skycdn", "microsoft", "office", "google", "github", "windowsupdate", "live.com", "wireguard", "telegram"]

    lan_ignore_signatures = [
        "exfiltration over quic",
        "potential corporate privacy violation",
        "executable code was detected",
        "mdns query",
        "ssdp discovery"
    ]

    # B. Identificazione Domini e Loopback detection preventiva
    current_domains = []
    for e in filtered_events:
        sni = e.get("tls", {}).get("sni") or e.get("dns", {}).get("rrname")
        if sni:
            current_domains.append(str(sni).lower())
        
        # Patch A.3: Loopback Recognition precoce
        if e.get("dest_ip") in ["127.0.0.1", "::1"]:
            indicators.add("🔵 INFO: Local Proxy/Loopback Traffic")

    is_powerhouse = any(td.lower() in d for td in trusted_domains for d in current_domains if d)

    # 3. ANALISI EVENTI (Accumulo Score & Ratio)
    for e in filtered_events:
        dest_ip = e.get("dest_ip")
        dest_port = e.get("dest_port")
        alert_data = e.get("alert", {})
        sig = str(alert_data.get("signature", "")).lower()
        proto = str(e.get("app_proto", "")).lower()
        ev_t = str(e.get("event_type", "")).lower()

        # --- LOGICA DNS VS TLS (ROADMAP V13.0) ---
        if ev_t == "dns" or proto == "dns":
            query = str(e.get("dns", {}).get("rrname", "")).lower()
            if not any(hub in query for hub in TRUSTED_HUBS):
                dns_queries += 1
                # Check Loopback DNS
                if dest_ip in ["127.0.0.1", "::1"]:
                    indicators.add("🟡 WARN: Local DNS Resolver detected")
        
        if ev_t == "tls" or proto == "tls":
            tls_sessions += 1

        # Rilevamento LAN (get_ip_info deve essere disponibile nel namespace)
        try:
            from modules.analysis import get_ip_info # Assicurati che l'import sia corretto
            dest_type, is_noisy_proto = get_ip_info(dest_ip, dest_port)
        except:
            dest_type = "EXTERNAL"
            is_noisy_proto = False

        # --- LOGICA DI ESCLUSIONE LAN ---
        if dest_type == "INTERNAL" and dest_ip not in ["127.0.0.1", "::1"]:
            if is_noisy_proto or any(ignore in sig for ignore in lan_ignore_signatures):
                continue

        # Volume Traffico
        flow = e.get('flow', {})
        total_bytes += flow.get('bytes_toserver', 0) + flow.get('bytes_toclient', 0)

        # P2P & Offensive Tools Detection
        if any(x in sig or x in proto for x in ['bittorrent', 'dht', 'peer_exchange', 'p2p']):
            p2p_detected = True

        sni_val = str(e.get("tls", {}).get("sni", "")).lower()
        ua_val = str(e.get("http", {}).get("user_agent", "")).lower()
        for t, label in {'sqlmap': 'SQLi', 'nmap': 'Scan', 'cobalt': 'C2', 'metasploit': 'Exploit'}.items():
            if t in ua_val or t in sni_val:
                indicators.add(f"🚨 CRIT: {label} tool detected")
                raw_score += 600

    # 4. CALCOLO DNS RATIO (V13.0 - Standardized 0.0 to 1.0)
    total_relevant = dns_queries + tls_sessions
    behavioral_ratio = round(dns_queries / max(total_relevant, 1), 2)

    # Soglie Roadmap v13.0
    if dns_queries > 10:
        if behavioral_ratio > 0.80:
            indicators.add(f"🛑 CRIT: DNS Tunneling Likely (Ratio {behavioral_ratio})")
            raw_score += 500
        elif behavioral_ratio > 0.60:
            indicators.add(f"🟠 SOS: High DNS Ratio (Ratio {behavioral_ratio})")
            raw_score += 300
        elif behavioral_ratio > 0.40:
            indicators.add(f"🟡 WARN: Anomalous DNS Activity (Ratio {behavioral_ratio})")
            raw_score += 150

    # 5. VOLUME & P2P EVALUATION
    mb_exchanged = round(total_bytes / (1024 * 1024), 2)
    if p2p_detected:
        indicators.add("ℹ️ P2P/Torrent activity")
        raw_score += 50
        if mb_exchanged > 1000:
            indicators.add("⚠️ Policy: High Volume P2P (>1GB)")
            raw_score += 200

    # 6. LATERAL MOVEMENT SCORE
    if lateral_score > 0:
        raw_score += (lateral_score * 8)
        if lateral_score >= 50:
            indicators.add(f"🔴 ALERT: Critical Lateral Risk ({lateral_score}%)")

    # 7. ALERT SURICATA (Pesatura Logaritmica)
    for cls, count in class_count.items():
        cls_key = str(cls).lower()
        w = weights.get(cls_key, 1)
        factor = count if cls_key == "critical" else (10 + math.log10(count) * 5 if count > 10 else count)
        raw_score += w * factor

    # 8. CONTESTO & POWERHOUSE OVERRIDE
    if avg_e > 5.2 and not is_powerhouse: 
        raw_score *= 1.25
        indicators.add("🔍 High Entropy Payloads")

    if is_powerhouse:
        raw_score *= 0.10 # Riduzione drastica per infrastruttura verificata
        indicators.add("💎 Verified Infrastructure (Trust Shield)")

    # 9. VERDETTO FINALE (Normalizzazione)
    final_score = (raw_score + (osint_score * 12)) / 100
    final_score = round(max(0, min(final_score, 100)), 2)

    if is_powerhouse and final_score < 30:
        verdict = "💎 Verified - POWERHOUSE"
    elif final_score > 80:
        verdict = "🛑 CRITICAL - INCIDENT"
    elif final_score > 50:
        verdict = "🔴 High - THREAT"
    elif final_score > 25 or (p2p_detected and mb_exchanged > 500):
        verdict = "🟡 Medium - SUSPICIOUS"
    else:
        verdict = "🟢 Low - NORMAL"

    return verdict, mb_exchanged, list(indicators), final_score

def profile_handler(parts):
    """
    [V12.1] TOTAL INTELLIGENCE ENGINE - FULL INTEGRATION
    Include: JA3/JA3S Advanced, DNS Tunneling, Anomaly Snapshot, 
    Baseline Narrative e Naming Engine.
    """
    import logging
# import json
# import os
    import traceback
    from collections import Counter
    from modules.naming_engine import get_asset_info
    from modules.intel.intel_ja3 import check_ja3_reputation

    logger = logging.getLogger("nanobot")
    intel_v2 = IntelligenceV2()

    if not isinstance(parts, list) or len(parts) < 2:
        return "❌ Uso: `/profile <IP>`"

    target_ip = parts[1].strip()
    logger.info(f"📊 [PROFILER-INTEL] Fase Integrale avviata per: {target_ip}")

    try:
        from modules.intelligence import load_events
        events = load_events(ip_filter=target_ip, include_flows=True, hours=24)
    except Exception as e:
        logger.error(f"❌ [DB ERROR]: {e}")
        return f"🚨 Errore Database: {e}"

    if not events:
        return f"ℹ️ Nessun dato recente (24h) per {target_ip}."

    try:
        # --- 1. IDENTIFICAZIONE & METRICHE CORE ---
        asset = get_asset_info(target_ip)
        # Importa la mappa se non è già presente nel file
        from modules.hunt.hunt_radar import ASSET_MAP
        display_name = ASSET_MAP.get(str(target_ip), asset.get('name', str(target_ip)))
        metrics = _get_all_metrics(events, target_ip)
        protos = metrics.get('protos_dict', {})
        timeline_text, wan_ips, stats = _build_mini_timeline(events, target_ip)
        infra_info = _calculate_infra_age(events)
        
        # Conteggi protocolli per ratio
        dns_count = sum(1 for e in events if e.get("event_type") == "dns" or e.get("app_proto") == "dns")
        tls_count = sum(1 for e in events if e.get("event_type") == "tls" or e.get("app_proto") == "tls")
        b_ratio = round(dns_count / (tls_count if tls_count > 0 else 1), 2)

        # --- 2. THREAT SCORING & ENRICHMENT ---
        verdict, mb_exchanged, indicators, final_score = compute_threat_level_profile(
            class_count=protos,
            filtered_events=events,
            d_ratio=metrics.get('d_ratio', 0),
            target_ip=target_ip,
            lateral_score=metrics.get('lateral_score', 0)
        )

        intel_data = intel_v2.enrich_profile(target_ip, {'events': events, 'score': final_score})
        weighted_score = intel_data['weighted_score']
        behavioral_tags = intel_data['behavioral_tags']

        # Filtro Trust (V10.4)
        current_top_domain = metrics.get('top_domain', "N/D").lower()
        TRUSTED_HUBS = ["akamai", "skycdn", "microsoft", "google", "office", "live.com", "wireguard"]
        if weighted_score < 20 or any(h in current_top_domain for h in TRUSTED_HUBS):
            tags_to_remove = ["DNS-EXFIL-SUSPECT", "DNS-TUNNEL"]
            behavioral_tags = [t for t in behavioral_tags if t not in tags_to_remove]
            if not behavioral_tags: behavioral_tags.append("NORMAL-BEHAVIOR")

        # --- 3. LOGICA TLS/QUIC FINGERPRINTING (DETTAGLIATA) ---
        ja3_list, ja3s_list = [], []
        for e in events:
            tls, quic = e.get('tls', {}), e.get('quic', {})
            c_val = tls.get('ja3') or quic.get('ja3')
            if isinstance(c_val, dict): c_val = c_val.get('hash')
            if c_val: ja3_list.append(c_val)
            s_val = tls.get('ja3s') or quic.get('ja3s')
            if isinstance(s_val, dict): s_val = s_val.get('hash')
            if s_val: ja3s_list.append(s_val)

        def risk_color(s): return "🔴" if s == "malicious" else "🟡" if s == "unknown" else "⚪"
        def threat_score(s): return 90 if s == "malicious" else 20 if s == "unknown" else 0

        ja3_status, res_ja3 = "N/A", "N/A"
        if ja3_list:
            m_ja3 = Counter(ja3_list).most_common(1)[0][0]
            st_c, mal_c = check_ja3_reputation(m_ja3)
            res_ja3 = f"⚠️ **{mal_c}**" if st_c == "malicious" else f"`{m_ja3[:12]}`"
            ja3_status = f"`{m_ja3}` {risk_color(st_c)} **{st_c.upper()}** ({mal_c if mal_c else 'No Info'})\n    • Score: **{threat_score(st_c)}/100** | [VT](https://www.virustotal.com/gui/search/{m_ja3})"

        ja3s_status, res_ja3s = "N/A", "N/A"
        if ja3s_list:
            m_ja3s = Counter(ja3s_list).most_common(1)[0][0]
            st_s, mal_s = check_ja3_reputation(m_ja3s)
            res_ja3s = f"⚠️ **{mal_s}**" if st_s == "malicious" else f"`{m_ja3s[:12]}`"
            ja3s_status = f"`{m_ja3s}` {risk_color(st_s)} **{st_s.upper()}** ({mal_s if mal_s else 'No Info'})\n    • Score: **{threat_score(st_s)}/100** | [VT](https://www.virustotal.com/gui/search/{m_ja3s})"

       # --- 4. COSTRUZIONE REPORT (XDR v3.1 Persona Edition) ---
        try:
            val_traffic = float(mb_exchanged)
            traffic_display = f"{round(val_traffic/1024, 2)} GB" if val_traffic >= 1024 else f"{round(val_traffic, 2)} MB"
        except: 
            traffic_display = f"{mb_exchanged} MB"

        final_p_score = weighted_score
        v_icon = "🟢" if final_p_score < 15 else "🟡" if final_p_score < 45 else "🔴"
        v_label = "NOMINALE" if final_p_score < 15 else "SOSPETTO" if final_p_score < 45 else "CRITICO"

        # Risoluzione dinamica dell'ASN senza conflitti di scope o variabili locali orfane
        asn_val = "Private/Internal" if __import__('modules.net_utils', fromlist=['is_internal_traffic']).is_internal_traffic(target_ip) else metrics.get('asn', 'External (Pending OSINT)')

        # Iniezione Logica DNS Persona per il Report
        d_ratio, d_status, d_reasons = calculate_dns_anomaly(events)
        
        # Aggiorniamo gli indicatori con i dati della Persona
        if d_reasons:
            for reason in d_reasons:
                if "STEALTH" in reason or "DIRECT" in reason:
                    indicators.append(f"🚨 DNS_PERSONA: {reason}")
                elif "TUNNEL" in reason:
                    indicators.append(f"🛑 DNS_TUNNEL: {reason}")

        # Assemblaggio Lista Finale - DESIGN PROFESSIONALE v14.11
        report = [
            f"╔══════════════════════════════════════╗",
            f"║ 👤 **PROFILE**: {display_name}",
            f"║ 📍 {target_ip}",
            f"╚══════════════════════════════════════╝",
            "",
            f"{v_icon} **VERDICT**: **{v_label}** (Score: {final_p_score:.1f}/100)",
            f"🧬 **DNS Persona**: {d_status}",
            f"🏢 **ASN**: {asn_val}",
            "",
            "┌─────────────────────────────────────",
            "│ 📊 **NETWORK OVERVIEW**",
            "├─────────────────────────────────────",
            f"│ ⏳ **Asset History**: {infra_info}",
            f"│ 📦 **Traffic Volume**: {traffic_display}",
            f"│ 📈 **DNS/TLS Ratio**: {d_ratio} | {b_ratio}",
            f"│ 🛣️ **Traffic Split**: WAN {stats.get('wan_events', 0)} | LAN {stats.get('lan_events', 0)} | SELF {stats.get('self_events', 0)}",
            "└─────────────────────────────────────",
            "",
            "🧠 **Behavioral Tags**:"
        ]
        
        # Behavioral Tags su righe separate con icone
        tag_icons = {
            'NORMAL-BEHAVIOR': '✅',
            'INTERNAL-HTTPS': '🔒',
            'DOCKER-GATEWAY': '🐳',
            'DNS-EXFIL-SUSPECT': '🚨',
            'DNS-TUNNEL': '🛑',
            'BEACONING': '📡',
            'LATERAL-MOVEMENT': '↔️'
        }
        for tag in behavioral_tags:
            icon = tag_icons.get(tag, '🏷️')
            report.append(f"  {icon} `{tag}`")
        
        report.append("")
        report.append("┌─────────────────────────────────────")
        report.append("│ 📈 **PROTOCOL ANALYSIS**")
        report.append("├─────────────────────────────────────")
        report.append(f"│ DNS: **{round((dns_count/len(events)*100),1) if events else 0}%** | TLS: **{round((tls_count/len(events)*100),1) if events else 0}%**")
        report.append("└─────────────────────────────────────")
        report.append("")

        if indicators:
            report.append("📝 **Security Insights**")
            for i in sorted(list(set(indicators))): report.append(f"  • {i}")
            report.append("")

        report.extend([
            "┌─────────────────────────────────────",
            "│ 🧬 **DEEP ANALYSIS**",
            "├─────────────────────────────────────",
            f"│ 🔹 **Protocols**: {metrics.get('protocol_summary', 'N/D')}",
            f"│ 🔐 **Encryption**: {metrics.get('enc_score', 0)}%",
            f"│ 🌐 **Top Domain**: `{current_top_domain}`",
            "└─────────────────────────────────────",
            "",
            "┌─────────────────────────────────────",
            "│ 🔐 **TLS FINGERPRINTS**",
            "├─────────────────────────────────────",
            f"│ **JA3 (Client)**:",
            f"│   {ja3_status}",
            f"│ **JA3S (Server)**:",
            f"│   {ja3s_status}",
            "└─────────────────────────────────────",
            ""
        ])

        # Sezione TLS Certificate Check
        tls_map = metrics.get('tls_map', [])
        if tls_map:
            report.append("🔐 TLS Certificate Check")
            for sni, issuer in tls_map[:3]:
                st = "✅ OK"
                if any(x in issuer.lower() for x in ['sel', 'localhost', 'private']): st = "⚠️ Self-signed"
                report.append(f"  • {sni[:25]}.. — {st}")
            report.append("")

        # IDS Alerts & MITRE
        raw_alerts = [e.get('signature') for e in events if e.get('event_type') == 'alert']
        if raw_alerts:
            report.append("⚠️ Active IDS Alerts")
            for sig in list(dict.fromkeys(raw_alerts))[:3]:
                try:
                    from modules.suri_classifier import classify_signature
                    intel_cat = classify_signature(sig).upper()
                except: intel_cat = "THREAT"
                report.append(f"  • {sig} (📂 {intel_cat})")
            report.append("")

        # Timeline
        report.append(timeline_text)

        # --- 5. DNS INTELLIGENCE (v3.0) ---
        report.append("\n🧠 **DNS INTELLIGENCE (v3.0)**")
        report.append("━━━━━━━━━━━━━━━━━━━━━━")
        dns_domains = [e.get("dns", {}).get("rrname", "").lower() or e.get("dns_query", "").lower() 
                       for e in events if e.get("event_type") == "dns" or e.get("app_proto") == "dns"]
        if dns_domains:
            dom_counts = Counter(dns_domains)
            report.append(f"📊 Query: {len(dns_domains)} | Unici: {len(dom_counts)}")
            
            try:
                from modules.dns_tunnel_detector import dns_tunnel_score
                suspicious = []
                for dom in [d for d, count in dom_counts.most_common(10)]:
                    if len(dom) > 4: # evita domini troppo corti
                        res = dns_tunnel_score(dom, dom, [])
                        if res.get("score", 0) >= 35:
                            suspicious.append((dom, dom_counts[dom], res))
                
                if suspicious:
                    report.append("\n🧬 **DNS Tunneling Analysis**")
                    for dom, hits, data in sorted(suspicious, key=lambda x: x[2]['score'], reverse=True)[:2]:
                        report.append(f"{'🔴' if data['score'] >= 60 else '🟠'} `{dom[:25]}..` (x{hits}) | Score: {data['score']}")
                else: report.append("✅ Nessun pattern di tunneling rilevato.")
            except: pass
        else: report.append("📭 Nessuna attività DNS rilevata.")

        # --- 6. ANALISI COMPORTAMENTALE (Baseline) ---
        report.append("\n🧠 **ANALISI COMPORTAMENTALE**")
        report.append("━━━━━━━━━━━━━━━━━━━━━━")
        b_level = metrics.get("baseline_level", "LEARNING")
        b_avg_z = metrics.get("baseline_avg_z", 0)
        labels = {"NORMAL": "🟢 Baseline Nominale", "MEDIUM": "⚠️ Anomalia Moderata", "HIGH": "🚨 Anomalia Elevata", "CRITICAL": "🔥 Criticità"}
        report.append(f"• **Stato**: {labels.get(b_level, '🧪 Apprendimento')} (avg_z={b_avg_z})")

        # --- 7. SNAPSHOT CACHE PER ANOMALYEXPLAINER ---
        try:
            cache_dir = "/opt/nanobot/cache"
            if not os.path.exists(cache_dir): os.makedirs(cache_dir, exist_ok=True)
            snapshot = {
                "dns_count": dns_count, "bytes_out": mb_exchanged,
                "ports": list(set([e.get('dest_port') for e in events if e.get('dest_port')])),
                "baseline_z": b_avg_z
            }
            with open(f"{cache_dir}/last_profile_{target_ip}.json", "w") as f: json.dump(snapshot, f)
        except: pass

        # Triage Links - DESIGN PROFESSIONALE
        report.append("")
        report.append("╔══════════════════════════════════════╗")
        report.append("║ 🚀 **NEXT STEPS**")
        report.append("╚══════════════════════════════════════╝")
        report.append("")
        report.append(f"🔍 `/hunt {target_ip}` — Ispezione flussi di rete")
        report.append(f"🔗 `/correlate_ip {target_ip}` — Analisi relazioni e peer")
        report.append(f"🌐 `/osintip {target_ip}` — Reputation OSINT completa")
        report.append(f"📜 `/whois {target_ip}` — Informazioni proprietario")
        report.append(f"⚡ `/quickscan {target_ip}` — Scansione rapida anomalie")
        report.append("")

        return "\n".join(report)

    except Exception as e:
        logger.error(f"❌ [CRITICAL ERROR]: {traceback.format_exc()}")
        return f"🚨 Errore Fatale: {e}"

def _build_extended_narrative(score, indicators, d_ratio, e_rate, events):
    """
    V9.0 - SOC Narrative Engine (Context-Aware & Beaconing Detection).
    - Dynamic JSON Whitelist Loader
    - Shannon Entropy & DGA Detection
    - Heartbeat/Beaconing Analysis (Time Jitter)
    - Rare TLD & Geofencing Risk Mapping
    """
# # import math, re, json, os
    from datetime import datetime
    narrative = []

    # --- CONFIGURAZIONE PERCORSI E SOGLIE ---
    config_path = "/opt/nanobot/config/domains_whitelist.json"
    MAX_ENTROPY_THRESHOLD = 4.3  
    MIN_V_C_RATIO = 0.28         
    MIN_DGA_LEN = 10             
    SUSPICIOUS_TLDS = {'.top', '.xyz', '.bid', '.gq', '.tk', '.zip', '.icu'}

    safe_domains = set()

    # --- 1. CARICAMENTO WHITELIST DINAMICA ---
    try:
        if os.path.exists(config_path):
            with open(config_path, 'r') as f:
                data = json.load(f)
                safe_domains = set(data.get("safe_domains", []))
        else:
            safe_domains = {"google.com", "microsoft.com", "akamai.net", "cloudflare.com", "apple.com"}
    except Exception as e:
        safe_domains = {"google.com", "microsoft.com"}

    # --- 2. FUNZIONI DI ANALISI AVANZATA ---
    def is_whitelisted(domain):
        if not domain: return True
        d_lower = str(domain).lower().strip('.')
        return any(d_lower.endswith(safe) for safe in safe_domains)

    def is_dga(domain):
        name = domain.split('.')[0]
        if len(name) < MIN_DGA_LEN: return False
        vowels = len(re.findall(r'[aeiou]', name.lower()))
        consonants = len(re.findall(r'[bcdfghjklmnpqrstvwxyz]', name.lower()))
        v_c_ratio = vowels / (consonants + 1)
        long_const_seq = re.search(r'[bcdfghjklmnpqrstvwxyz]{4,}', name.lower())
        digits = len(re.findall(r'\d', name))
        return (v_c_ratio < MIN_V_C_RATIO) or long_const_seq or (digits > 4)

    def detect_beaconing(evs):
        """Analizza la regolarità temporale dei flussi (Jitter Analysis)."""
        ts = sorted([e.get('timestamp') for e in evs if e.get('timestamp')])
        if len(ts) < 6: return False
        try:
            deltas = []
            for i in range(len(ts)-1):
                t1 = datetime.fromisoformat(ts[i].replace('Z', '+00:00'))
                t2 = datetime.fromisoformat(ts[i+1].replace('Z', '+00:00'))
                deltas.append((t2 - t1).total_seconds())
            avg = sum(deltas) / len(deltas)
            if avg < 1: return False # Ignora raffiche troppo veloci
            variance = sum((x - avg) ** 2 for x in deltas) / len(deltas)
            return math.sqrt(variance) < 2.5 # Se il jitter è < 2.5s, è un heartbeat
        except: return False

    # --- 3. VALUTAZIONE SCORE (Allineato con la def sopra) ---
    if score < 1.0:
        narrative.append(f"• **Baseline**: L'host opera entro parametri nominali ({score:.2f}).")
    elif score < 5.0:
        narrative.append(f"• **Attenzione**: Rilevate anomalie moderate ({score:.2f}).")
    else:
        narrative.append(f"• 🚨 **Criticità Elevata**: Pattern ostili rilevati (Score: {score:.2f}).")

    # --- 3.1 BASELINE NARRATIVE (v3.8 Hardened - Scope Fixed) ---
    try:
        # In questa funzione i dati sono dentro 'indicators'
        b_level = indicators.get("baseline_level", "LEARNING")
        b_avg_z = indicators.get("baseline_avg_z", 0)
        b_metrics = indicators.get("baseline_metrics", {})

        # Narrativa principale
        if b_level == "NORMAL":
            narrative.append(f"• 🧠 **Baseline**: Comportamento coerente con lo storico (avg_z={b_avg_z}).")
        elif b_level == "MEDIUM":
            narrative.append(f"• ⚠️ **Anomalia Moderata**: Deviazione statistica rilevata (avg_z={b_avg_z}).")
        elif b_level == "HIGH":
            narrative.append(f"• 🚨 **Anomalia Elevata**: Pattern fuori norma (avg_z={b_avg_z}).")
        elif b_level == "CRITICAL":
            narrative.append(f"• 🔥 **Criticità Comportamentale**: Deviazione estrema (avg_z={b_avg_z}).")
        elif b_level == "LEARNING":
            narrative.append("• 🧪 **Baseline in Apprendimento**: Raccolta dati in corso.")

        # Dettaglio Z-score per metrica (solo se utile)
        if isinstance(b_metrics, dict) and b_level != "LEARNING":
            for m_name, m_data in b_metrics.items():
                if isinstance(m_data, dict):
                    z = m_data.get("z", 0)
                    lvl = m_data.get("level", "N/A")
                    # Mostriamo solo anomalie rilevanti per non intasare il log
                    if z > 1.5:
                        narrative.append(f"    └ {m_name.upper()}: Z={z} ({lvl})")

    except Exception as e:
        # Debug silenzioso: narrative.append(f"• Debug Baseline Error: {str(e)}")
        pass

    # --- 4. ANALISI DNS & BEACONING (V9.1 REFINED) ---
    dns_queries = [e for e in events if e.get('app_proto') == 'dns']

    # Domini sicuri che usano nomi lunghi/casuali (evitiamo falsi positivi DNS-EXFIL)
    TRUSTED_HIGH_ENTROPY = ["akamai", "skycdn", "microsoft", "office", "google", "github", "windowsupdate", "live.com"]

    real_dns_events = []
    for e in dns_queries:
        domain = str(e.get('dns', {}).get('rrname', '')).lower()
        
        # 1. Filtro Whitelist Contestuale (CDN/Cloud)
        if any(trusted in domain for trusted in TRUSTED_HIGH_ENTROPY):
            continue
            
        # 2. Filtro Rumore di sistema (NTP/PTR)
        if 'ntp' in domain or 'in-addr.arpa' in domain:
            continue
            
        # 3. Filtro Whitelist Statica (quella già presente nel tuo bot)
        if is_whitelisted(domain):
            continue
            
        real_dns_events.append(e)

    if real_dns_events:
        fqdns = [str(e.get('dns', {}).get('rrname', '')) for e in real_dns_events if e.get('dns')]
        
        # Calcolo Entropia e DGA solo sui domini NON filtrati
        entropies = [calc_entropy(d) for d in fqdns] if fqdns else [0]
        max_entropy = max(entropies)
        detected_dga = [d for d in fqdns if is_dga(d)]

        # --- Logica di Notifica (Narrative) ---
        
        # Pattern Ritmico (C2)
        if detect_beaconing(real_dns_events):
            narrative.append("• 🚨 **Beaconing Detected**: Identificato pattern ritmico di connessione (Heartbeat C2).")

        # Tunneling basato su volume (Ratio)
        if d_ratio > 15:
            narrative.append(f"• 🚨 **DNS Tunneling**: Rapporto query critico ({d_ratio:.1f}:1).")

        # === FIX: Inizializzazione globale della stringa per la funzione ===
        profile_text = ""

        # Esfiltrazione basata su Entropia (Data Encoding)
        # Usiamo una soglia dinamica: se è un dominio ignoto e l'entropia è > 4.2
        if max_entropy > 4.2: 
            narrative.append(f"• ⚠️ **Anomalia FQDN**: Alta entropia su dominio ignoto (Encoding: {max_entropy:.2f}).")

        # Domini Algoritmici
        if detected_dga:
            narrative.append(f"• 🚨 **DGA Detection**: Rilevati domini algoritmici (es: `{detected_dga[0][:20]}...`).")

        # TLD Sospetti (es. .zip, .top, .rw)
        for d in fqdns:
            if any(d.endswith(tld) for tld in SUSPICIOUS_TLDS):
                narrative.append(f"• ⚠️ **Rare TLD**: Connessione verso estensione sospetta `{d.split('.')[-1]}`.")
                break

    elif d_ratio > 15:
        # Se il volume è alto ma abbiamo filtrato tutto (perché era Akamai/Microsoft/NTP)
        narrative.append("• 🟢 **Noise Alert**: Volume DNS elevato ma identificato come traffico di servizio/CDN.")

    # --- DNS INTELLIGENCE PANEL (v3.0) ---
    try:
        from modules.dns_tunnel_detector import dns_tunnel_score
        from collections import Counter

        # Rimuovi l'inizializzazione distruttiva se presente, lascia solo gli append:
        profile_text += "\n🧠 **DNS INTELLIGENCE (v3.0)**\n"
        profile_text += "━━━━━━━━━━━━━━━━━━━━━━\n"

        # Estrazione eventi DNS (compatibile Suricata/Wazuh)
        dns_events = [
            e for e in events
            if (
                e.get("event_type") == "dns" or
                e.get("app_proto") == "dns" or
                e.get("dns") or
                (e.get("proto") in ["UDP", "TCP"] and "dns" in str(e).lower())
            )
        ]

        if not dns_events:
            profile_text += "📭 Nessuna attività DNS rilevata.\n"
        else:
            # Estrazione domini
            domains = []
            for e in dns_events:
                if isinstance(e.get("dns"), dict):
                    q = e["dns"].get("rrname")
                    if q:
                        domains.append(q.lower())
                if e.get("dns_query"):
                    domains.append(e.get("dns_query").lower())

            domain_count = Counter(domains)

            profile_text += "📊 **DNS Summary**\n"
            profile_text += f"• Query totali: {len(dns_events)}\n"
            profile_text += f"• Domini unici: {len(domain_count)}\n"

            # Top Domains Risk-Aware
            profile_text += "\n🌐 **Top Domains (Risk-Aware)**\n"
            for dom, hits in domain_count.most_common(5):
                score_data = dns_tunnel_score(dom, dom, [])
                verdict = score_data.get("verdict", "N/A")
                score = score_data.get("score", 0)

                emoji = "🟢"
                if score >= 60:
                    emoji = "🔴"
                elif score >= 30:
                    emoji = "🟠"

                profile_text += f"• {dom} — {hits} hit — {emoji} {verdict} (Score: {score})\n"

            # DNS Tunneling Detector
            suspicious = [
                d for d, c in domain_count.items()
                if dns_tunnel_score(d, d, []).get("score", 0) >= 40
            ]

            profile_text += "\n🧬 **DNS Tunneling Analysis**\n"
            if suspicious:
                for dom in suspicious[:3]:
                    score_data = dns_tunnel_score(dom, dom, [])
                    profile_text += (
                        f"• Dominio: {dom}\n"
                        f"  - Entropia: {score_data.get('entropy')}\n"
                        f"  - Structure: {score_data.get('structure')}\n"
                        f"  - Payload: {score_data.get('payload')}\n"
                        f"  - Frequency: {score_data.get('frequency')}\n"
                        f"  → TUNNEL SCORE: {score_data.get('score')}/100\n"
                        f"  → Verdetto: {score_data.get('verdict')}\n"
                    )
            else:
                profile_text += "• Nessun dominio sospetto rilevato.\n"

            # Verdict finale
            profile_text += "\n🛡️ **DNS Verdict**\n"
            if suspicious:
                profile_text += f"• Stato: 🟠 SOSPETTO ({len(suspicious)} domini)\n"
            else:
                profile_text += "• Stato: 🟢 NOMINALE\n"

            # === FIX: Inizializzazione dei tag automatici ===
            tags = []

            # Tag automatici per il profilo
            if suspicious:
                tags.append("DNS-TUNNEL")
            if any("Large" in dns_tunnel_score(d, d, []).get("payload", "") for d in suspicious):
                tags.append("DNS-EXFIL")
            if any(score_data.get("entropy", 0) > 4.2 for score_data in [dns_tunnel_score(d, d, []) for d in suspicious]):
                tags.append("DNS-ANOMALY")
            if tags:
                profile_text += f"• Tag Rilevati: {', '.join([f'`{t}`' for t in tags])}\n"

    except Exception as dns_err:
        profile_text += f"\n⚠️ DNS Intelligence non disponibile: {dns_err}\n"

    # --- 5. ENCRYPTION & HARDENING ---
    if e_rate < 40:
        narrative.append(f"• **Cifratura Debole**: Solo il {e_rate:.1f}% del traffico è criptato.")

    if any("failed decrypt" in str(i).lower() for i in indicators):
        narrative.append("• **Protocol Hardening**: Rilevati fallimenti TLS/QUIC verso WAN.")

    # --- 6. GEOFENCING RISK ---
    high_risk_cc = ['RU', 'CN', 'IR', 'KP', 'UA']
    detected_risky_ips = []
    unique_ext_ips = {e.get("dest_ip") for e in events if e.get("dest_ip") and net_utils.is_external_traffic(e.get("dest_ip"))}

    if unique_ext_ips:
        try:
            from modules.enrichment import get_geo_info
            for ip in list(unique_ext_ips)[:10]:
                geo = get_geo_info(ip)
                if geo and geo.get('country_code') in high_risk_cc:
                    detected_risky_ips.append(f"{ip} ({geo.get('country_code')})")
        except:
            pass

    if detected_risky_ips:
        narrative.append(f"• ⚠️ **Geofencing Alert**: Connessioni verso aree critiche: `{', '.join(detected_risky_ips)}`.")
    elif unique_ext_ips:
        narrative.append(f"• 🌐 **External Reach**: Comunicazione con {len(unique_ext_ips)} endpoint esterni.")

    # --- OUTPUT FINALE (CORRETTO & PULITO) ---
    output = ""

    # 1. Aggiungiamo il corpo principale del profilo
    if profile_text.strip():
        output += profile_text + "\n"

    # 2. Aggiungiamo la narrativa (se presente)
    if narrative:
        # Se non c'è già un'intestazione, ne mettiamo una leggera
        if "🧠" not in output:
            output += "\n📝 **Note Comportamentali**\n"
        output += "\n".join(narrative)

    # 3. Fallback di sicurezza
    if not output.strip():
        output = "⚠️ Analisi completata, ma nessun dato testuale generato."

    return output

def build_correlate_narrative(events, agent=None, alerts_wazuh=None):
    """
    [V9.3] SOC Brain - Fixed Client Import.
    Se 'agent' è None, tenta il recupero autonomo tramite le API di Wazuh (wazuh_client).
    """
    # Import locali: corretto il nome del modulo da wazuh_api a wazuh_client
    try:
        from modules.wazuh_client import get_agent_by_ip, get_agent_alerts
    except ImportError:
        # Fallback se gli import non sono pronti o il file non è nel path
        get_agent_by_ip = None
        get_agent_alerts = None

    # 1. VALIDAZIONE INPUT
    if not events:
        return "🛡️ **Analisi SOC**: Nessun traffico di rete rilevato per la correlazione."

    # Estrazione IP target dai log Suricata
    e_sample = events[0]
    target_ip = e_sample.get("src_ip") or e_sample.get("dest_ip") or "N/A"

    # 2. AUTO-DISCOVERY (Se l'agente non è stato passato dal chiamante)
    if agent is None and target_ip != "N/A" and get_agent_by_ip:
        try:
            # Cerchiamo l'agente su Wazuh usando l'IP
            agent_res = get_agent_by_ip(target_ip)
            if agent_res:
                agent = agent_res
                # Se abbiamo trovato l'agente, recuperiamo anche i suoi ultimi alert
                if alerts_wazuh is None and get_agent_alerts:
                    # Usiamo l'ID dell'agente trovato per la query degli alert
                    agent_id = agent.get('id')
                    if agent_id:
                        alerts_wazuh = get_agent_alerts(agent_id)
        except Exception as e:
            # Logghiamo l'errore internamente ma non interrompiamo il bot
            print(f"DEBUG [SOC Brain]: Fallita ricerca automatica per {target_ip}: {e}")

    # Inizializzazione sicura degli alert Wazuh
    if alerts_wazuh is None:
        alerts_wazuh = []

    try:
        total_events = len(events)
        protos = {str(ev.get("app_proto", "N/A")).upper() for ev in events if ev.get("app_proto")}
        alerts = [ev.get("alert", {}) for ev in events if ev.get("alert")]

        # --- [V5.6.2] LOGICA IDENTITÀ LOCALE ---
        # Verifichiamo se tra gli eventi c'è traccia di fabiopow o log PAM
        is_fabiopow = any("fabiopow" in str(ev.get("full_log", "")).lower() for ev in events)
        display_host = target_ip
        
        if is_fabiopow or target_ip in ["unknown", "N/A", "127.0.0.1"]:
            display_host = "Local System (fabiopow)"
            admin_badge = "👤 **Identità**: `✅ AUTHORIZED_ADMIN (Fabio)`"
        else:
            admin_badge = "👤 **Identità**: `⚠️ UNKNOWN_ENTITY`"

        # 3. COMPOSIZIONE NARRATIVA
        msg = [
            f"🧠 **SOC Correlation Brain** (Host: `{display_host}`)",
            admin_badge, # Inserimento della riga identità
            "─" * 25
        ]

        # SEZIONE A: RETE (Suricata)
        # Se è Fabio, declassiamo visivamente il sospetto a "Monitoraggio"
        if is_fabiopow and alerts:
            net_status = "🔵 Monitoraggio" 
        else:
            net_status = "⚠️ Sospetto" if alerts else "🟢 Nominale"
            
        msg.append(f"📡 **Rete**: {net_status} | Eventi: `{total_events}` | Protos: `{', '.join(protos)}`")

        if alerts and isinstance(alerts[0], dict):
            # Cerca la signature, se manca la category, altrimenti Unknown
            first_alert = alerts[0]
            top_sig = first_alert.get("signature") or first_alert.get("category") or "Unknown Alert"
            msg.append(f"    └─ *Top Alert*: `{top_sig}`")

        # SEZIONE B: ENDPOINT (Wazuh)
        if agent and isinstance(agent, dict):
            status = agent.get("status", "unknown")
            os_info = agent.get("os", {}).get("name", "OS Ignoto")
            # Usa il nome dell'agente o l'ID se il nome manca
            agent_name = agent.get('name') or agent.get('id') or "Unknown"

            msg.append(f"\n🖥️ **Endpoint**: Agent `{agent_name}` ({os_info})")
            msg.append(f"    Status: `{status.upper()}`")

            if alerts_wazuh:
                def get_level(a):
                    try: return int(a.get("rule", {}).get("level", 0))
                    except: return 0

                critical_wazuh = [a for a in alerts_wazuh if get_level(a) >= 10]
                if critical_wazuh:
                    msg.append(f"    🚨 **CRITICAL**: Rilevate `{len(critical_wazuh)}` anomalie gravi!")
                else:
                    msg.append(f"    🟡 **Audit**: `{len(alerts_wazuh)}` eventi Wazuh analizzati.")
        else:
            msg.append("\n❌ **Endpoint**: Nessun agent Wazuh rilevato (Modulo Client Attivo).")

        # SEZIONE C: TRIAGE FINALE
        risk_score = "ALTO" if (alerts and alerts_wazuh) else "MEDIO" if (alerts or alerts_wazuh) else "BASSO"
        msg.append(f"\n🎯 **Triage**: Rischio Correlato `{risk_score}`")

        return "\n".join(msg)

    except Exception as e:
        return f"🚨 **Errore SOC Brain**: `{str(e)}`"

def build_pivoting_narrative(ip, results):
    """
    Analisi di Movimento Laterale (Peer Discovery).
    """
    if not results:
        return f"🔎 **Pivoting**: L'host `{ip}` non ha mostrato interazioni con altri peer interni."
    
    unique_peers = {r.get("dest_ip") for r in results if r.get("dest_ip") != ip}
    return f"🔄 **Lateral Movement**: Identificati `{len(unique_peers)}` peer unici in comunicazione con `{ip}`."

def get_vulnerabilities(agent_id):
    """
    [VULN-CHECK] Interroga le API di Wazuh tramite wazuh_get.
    """
    if not agent_id:
        return {"Critical": 0, "High": 0, "CVEs": []}

    path = f"/vulnerability/{agent_id}"
    params = {"status": "active", "sort": "-severity"}
    
    try:
        from modules.wazuh_client import wazuh_get
        res = wazuh_get(path, params=params)
        
        summary = {"Critical": 0, "High": 0, "CVEs": []}
        
        # Navighiamo la struttura dati specifica del tuo client (data -> affected_items)
        if res and "data" in res:
            items = res["data"].get("affected_items", [])
            for v in items:
                sev = v.get("severity", "Medium")
                if sev in ["Critical", "High"]:
                    summary[sev] += 1
                    summary["CVEs"].append(f"{v.get('cve')} ({sev})")
        return summary
    except Exception as e:
        print(f"DEBUG [Vuln-Query]: Errore recupero CVE per {agent_id}: {e}")
        return {"Critical": 0, "High": 0, "CVEs": []}

def _get_all_metrics(events, target_ip):
    """
    [V4.8] BEHAVIORAL POWERHOUSE - DGA, TLS Intel, DNS Burst & Rare Domain Detection.
    Versione ottimizzata con Risk Engine V5.0 alignment.
    """
    from collections import Counter

    total_bytes = 0
    protos_raw = []
    domains_raw = []
    self_traffic_count = 0
    loopback_detected = False
    entropy_scores = []
    tls_certs_raw = []
    dns_timestamps = [] # Per analisi Burst

    for e in events:
        if not isinstance(e, dict): continue
        src = e.get('src_ip')
        dst = e.get('dest_ip')

        # 1. Rilevamento Loopback e Self-Traffic
        if src == "127.0.0.1" or dst == "127.0.0.1":
            loopback_detected = True
        if src == dst and src == target_ip:
            self_traffic_count += 1

        # 2. Calcolo MB Reali
        flow = e.get('flow', {})
        if isinstance(flow, dict):
            total_bytes += flow.get('bytes_toclient', 0)
            total_bytes += flow.get('bytes_toserver', 0)

        # 3. Classificazione Protocolli (Hardened)
        p = (e.get('app_proto') or e.get('event_type') or 'unknown').lower()
        if p in ["failed", "unknown", "flow"]:
            if e.get('tls'): p = "tls"
            elif e.get('dns'): p = "dns"
            elif e.get('http'): p = "http"
        protos_raw.append(p)

        # 4. Estrazione Target e TLS Intel (Hardened v4.0)
        if e.get('event_type') == 'tls' or e.get('tls'):
            t_info = e.get('tls', {})
            sni = t_info.get('sni')
            # Supporto cross-version per issuer_dn / issuerdn
            issuer = t_info.get('issuer_dn') or t_info.get('issuerdn')
            
            if sni:
                # Sanitizzazione Intelligente dell'Issuer (Domain Trust)
                if not issuer or "Unknown" in issuer:
                    TRUSTED_INFRA = {
                        "telegram.org": "Telegram Edge Trust",
                        "api.telegram.org": "Telegram Edge Trust",
                        "elastic.co": "Elastic Internal CA",
                        "crowdsec.net": "Crowdsec Node Trust",
                        "google.com": "Google Global Trust",
                        "googleapis.com": "Google APIs Trust",
                        "apple.com": "Apple iCloud Trust",
                        "192.168.1.": "LAN Internal Service"
                    }
                    
                    sni_lower = str(sni).lower()
                    for domain, label in TRUSTED_INFRA.items():
                        if domain in sni_lower:
                            issuer = f"✅ {label}"
                            break
                    else:
                        issuer = "❓ Unknown CA"
                else:
                    # Se l'issuer è noto, puliamo la stringa (prendiamo il Common Name)
                    issuer = issuer.split(',')[0].replace('CN=', '')

                tls_certs_raw.append((sni, issuer))

        # Estrazione domini e Timestamps DNS (Multi-Source)
        d = e.get('dns', {}).get('rrname') or e.get('dns', {}).get('query') or \
            e.get('tls', {}).get('sni') or e.get('http', {}).get('hostname')

        if d:
            dom_list = d if isinstance(d, list) else [d]
            for item in dom_list:
                if item:
                    # Se l'item è un dict (accade in alcuni log Suricata DNS), estraiamo rrname
                    domain_str = str(item.get('rrname') if isinstance(item, dict) else item).lower()
                    domains_raw.append(domain_str)
                    entropy_scores.append(intel.calculate_shannon_entropy(domain_str))
                    
                    # Burst Check: salviamo il tempo solo per eventi DNS puri
                    if e.get('event_type') == 'dns' or e.get('app_proto') == 'dns':
                        try:
                            # Supporto sia per timestamp_nso che per timestamp standard
                            ts = float(e.get('timestamp_nso', 0))
                            if ts > 0: dns_timestamps.append(ts)
                        except: pass

    # --- Elaborazione Statistiche ---
    mb_total = round(total_bytes / (1024 * 1024), 2)
    protos = Counter(protos_raw)
    dns_count = protos.get('dns', 0)
    tls_count = protos.get('tls', 0)

    avg_e = round(sum(entropy_scores) / len(entropy_scores), 2) if entropy_scores else 0
    # Ratio di cifratura: TLS vs (DNS+TLS)
    enc_score = (tls_count / (dns_count + tls_count) * 100) if (dns_count + tls_count) > 0 else 0
    top_domain = Counter(domains_raw).most_common(1)[0][0] if domains_raw else "N/D"

    # --- Analisi Pattern DNS (Burst & Rare) ---
    is_burst = False
    if len(dns_timestamps) > 10:
        # Check: 10+ query in un intervallo di 2 secondi
        if (max(dns_timestamps) - min(dns_timestamps)) < 2.0:
            is_burst = True

    unique_dom_count = len(set(domains_raw))
    rare_ratio = round(unique_dom_count / dns_count, 2) if (dns_count and dns_count > 5) else 0

    # --- Logic Verdict (Behavioral) ---
    status = "🟢 NORMALE"
    if avg_e > 4.6:
        status = "🟡 HIGH ENTROPY (DGA?)"
    elif is_burst:
        status = "🟡 DNS BURST DETECTED"
    elif self_traffic_count > (len(events) * 0.3):
        status = "🟡 SELF-TALK (High)"
    if loopback_detected:
        status = "🔵 LOOPBACK DETECTED"

    # --- BASELINE ENGINE INJECTION (v3.7 Hardened) ---
    try:
        from modules import baseline_engine

        # Registrazione metriche principali
        baseline_engine.record_observation(target_ip, "dns", dns_count)
        baseline_engine.record_observation(target_ip, "tls", tls_count)
        baseline_engine.record_observation(target_ip, "traffic_mb", mb_total)
        baseline_engine.record_observation(target_ip, "unique_domains", unique_dom_count)

        # Analisi multi-metrica
        metrics_for_baseline = {
            "dns": dns_count,
            "tls": tls_count,
            "traffic_mb": mb_total,
            "unique_domains": unique_dom_count
        }

        b_stats = baseline_engine.analyze_multi_metrics(target_ip, metrics_for_baseline)
        b_level = b_stats["global_level"]
        b_avg_z = b_stats["avg_z"]
        b_metrics = b_stats["metrics"]

        # Mappa visuale
        b_map = {
            "NORMAL": "🟢 NOMINALE",
            "MEDIUM": "🟡 SOSPETTO",
            "HIGH": "🟠 ANOMALO",
            "CRITICAL": "🔴 CRITICO",
            "LEARNING": "🔵 LEARNING"
        }
        b_label = b_map.get(b_level, "🔵 LEARNING")

        baseline_summary = f"{b_label} (avg_z={b_avg_z})"

    except Exception:
        baseline_summary = "Baseline non disponibile"
        b_metrics = {}
        b_level = "LEARNING"
        b_avg_z = 0

    # --- RETURN COMPLETO ---
    return {
        'mb': mb_total,
        'protocol_summary': ", ".join([f"{k.upper()}({v})" for k, v in protos.most_common(3)]),
        'dns_count': dns_count,

        # DNS Ratio normalizzato per il Risk Engine
        'd_ratio': round(dns_count / (len(events)/10 if len(events) > 0 else 1), 2) if len(events) > 10 else 0.1,

        'avg_e': avg_e,
        'enc_score': round(enc_score, 2),
        'top_domain': top_domain,
        'entropy_map': list(set(zip(domains_raw, entropy_scores))),
        'tls_map': list(dict.fromkeys(tls_certs_raw)),  # Unique maintaining order
        'is_burst': is_burst,
        'rare_ratio': rare_ratio,
        'asn': _get_cached_asn_v62(target_ip),
        'lateral_status': status,
        'delta': "+0.0%",
        'self_traffic_ratio': round((self_traffic_count / len(events) * 100), 1) if events else 0,

        # --- Baseline Injected Fields ---
        'baseline_level': b_level,
        'baseline_summary': baseline_summary,
        'baseline_metrics': b_metrics,
        'baseline_avg_z': b_avg_z
    }

def _build_protocol_timeline(events):
    """
    [V4.0] Semantic Timeline Hardened: Supporto LAN/WAN/SERV, aggregazione 
    e logica di estrazione target "JSON-Safe".
    """
    if not events:
        return ["Nessun evento registrato."]

    # 1. Inizializzazione Aggregator
    aggregator = TimelineAggregator()

    # 2. Aggregazione semantica (finestra temporale di 60s di default)
    semantic_buckets = aggregator.aggregate_events(events)

    timeline = []

    # 3. Processiamo i 10 bucket più recenti
    for bucket in reversed(semantic_buckets[-10:]):
        ts = bucket['start_time'].strftime('%H:%M:%S')
        label = bucket['label']
        count_str = f" ({bucket['count']}x)" if bucket['count'] > 1 else ""

        # Recuperiamo un evento campione per estrarre i dettagli
        sample = next((e for e in events if aggregator.get_semantic_label(e) == label), events[-1])

        src = sample.get('src_ip')
        dst = sample.get('dest_ip')
        dst_port = sample.get('dest_port')

        # --- LOGICA DI ESTRAZIONE TARGET SICURA ---
        raw_target = sample.get('tls', {}).get('sni') or \
                     sample.get('dns', {}).get('rrname') or \
                     sample.get('dns', {}).get('query') or \
                     sample.get('http', {}).get('hostname') or ""

        # Fix per oggetti complessi (es. liste di query DNS)
        if isinstance(raw_target, list) and len(raw_target) > 0:
            t = raw_target[0]
            target = t.get('rrname') if isinstance(t, dict) else str(t)
        else:
            target = str(raw_target)

        # --- LOGICA ICONE & TAGGING AVANZATO (LAN/WAN/SELF) ---
        conn_info = ""
        icon_prefix = "🔹 " # Default

        # Identificazione tramite utility globale
        ip_status, is_noisy = get_ip_info(dst, dst_port)

        if src and dst and net_utils.is_self_traffic(src, dst):
            icon_prefix = "🆔 "
            conn_info = " (Self)"
        elif src == "127.0.0.1" or dst == "127.0.0.1" or ip_status == "LOOPBACK":
            icon_prefix = "🔄 "
            conn_info = " (Loop)"
        elif ip_status == "INTERNAL":
            if is_noisy:
                icon_prefix = "📡 "
                conn_info = " (Serv)"
            else:
                icon_prefix = "🏠 "
                conn_info = " (Lan)"
        elif ip_status == "EXTERNAL":
            icon_prefix = "🌐 "
            conn_info = " (Wan)"

        # --- FORMATTAZIONE RIGA (Look Clean V4.0) ---
        final_label = f"{icon_prefix}{label}{conn_info}"

        # Orario e Label senza backtick per font standard Telegram
        line = f"{ts} | {final_label}{count_str}"

        if target and target != "" and target != "None":
            # Target pulito (SNI/DNS)
            line += f": {target}"
        elif dst and not conn_info and "DISCOVERY" not in label:
            # Destinazione IP se non è un servizio di discovery
            line += f" -> {dst}"

        timeline.append(line)
        
    return timeline

# Alias per compatibilità con il modulo principale
generate_narrative = build_correlate_narrative

