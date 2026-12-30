# /opt/nanobot/modules/hunt/hunt_radar.py
import os
import glob
import json
import subprocess
import sys
import socket
import logging
from copy import copy
from collections import Counter
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
from modules.persona_engine import calculate_persona_status
from modules.persona_evolution import record_persona_state, load_persona_history
from modules.persona_stability_v2 import calculate_persona_stability_v2

sys.path.append('/opt/nanobot')

try:
    from modules.intel_extended import ti_abuseipdb
except Exception:
    def ti_abuseipdb(ip): return {"score": 0, "isp": "Unknown"}

# --- CONFIGURAZIONI PERCORSI ---
EVE_PATH = "/var/log/suricata/eve.json"
KNOWN_DOMAINS_FILE = "/opt/nanobot/data/known_domains.txt"
OSINT_CACHE_FILE = "/opt/nanobot/modules/hunt/osint_cache.json"  # <--- File persistente

# --- GESTIONE CACHE PERSISTENTE ---
def load_osint_cache():
    if os.path.exists(OSINT_CACHE_FILE):
        try:
            with open(OSINT_CACHE_FILE, "r") as f:
                return json.load(f)
        except Exception as e:
            logging.error(f"Errore caricamento cache OSINT: {e}")
            return {}
    return {}

def save_osint_cache(cache_data):
    """
    Salva la cache OSINT su disco in modo Thread-Safe (v2.0).
    Evita il crash 'dictionary changed size during iteration' 
    creando una copia superficiale del dizionario prima del dump.
    """
    try:
        # Creiamo una copia istantanea del dizionario. 
        # Se altri thread aggiungono IP a OSINT_CACHE ora, non influenzeranno questo dump.
        safe_copy = copy(cache_data)
        
        with open(OSINT_CACHE_FILE, "w") as f:
            json.dump(safe_copy, f, indent=4) # Aggiunto indent per leggibilità debug
            
    except Exception as e:
        logging.error(f"Errore salvataggio cache OSINT: {e}")

# Inizializzazione Cache
OSINT_CACHE = load_osint_cache()

# --- CACHE E OTTIMIZZAZIONI STATICHE ---
# (Rimane invariato, ma è utile averlo qui per riferimento)
STATIC_ISP = {
    "8.8.8.8": "Google DNS",
    "8.8.4.4": "Google DNS",
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "9.9.9.9": "Quad9 DNS",
    "149.154.167.91": "Telegram App",
    "149.154.166.110": "Telegram App",
    "93.43.233.100": "Dynamic Dns",
    "192.168.1.254": "Router Fastweb",
}

# --- CONFIGURAZIONI ASSET & RELAZIONI (v6.0) ---
ASSET_MAP = {
    "192.168.1.155": "SOC Core (Ubuntu)",
    "192.168.1.195": "Debian Trixie",
    "192.168.1.52":  "Wazuh Manager",
    "192.168.1.54":  "Windows/PowerPC",
    "192.168.1.254": "Router Fastweb",
    "fe80:0000:0000:0000:a691:b1ff:feb4:ff48": "Gateway IPv6",
    "10.8.0.2": "VPN-iPhone",
    "10.8.0.3": "VPN-Honor400s",
    "10.8.0.4": "Power-Laptop-VPN",
}

# --- DATABASE RELAZIONI ASSET (Silent Correlation) ---
RELATION_MATRIX = {
    ("ANY", "192.168.1.254"): "📡 Local DNS/Gateway Query",
    ("ANY", "192.168.1.100"): "📊 InfluxDB Data Ingestion",
    ("ANY", "192.168.1.50"): "🛡️ Wazuh Log Reporting",
}

# Dizionario per gestire i silenziamenti (Signature: Scadenza)
MUTE_DB = {}

def mute_alert(signature, hours=4):
    """Silenzia un alert per un tot di ore."""
    from datetime import datetime, timedelta
    MUTE_DB[signature] = datetime.now() + timedelta(hours=hours)
    return f"🔇 Alert '{signature}' silenziato per {hours}h."

def is_muted(signature):
    """Controlla se un alert è attualmente silenziato."""
    from datetime import datetime
    if signature in MUTE_DB:
        if datetime.now() < MUTE_DB[signature]:
            return True
        else:
            del MUTE_DB[signature] # Scaduto, lo rimuoviamo
    return False

def correlate_internal_traffic(src_ip, dest_ip):
    """
    V6.2 - Precision Mapping Engine.
    Etichetta il traffico interno ed evita falsi positivi su IP esterni.
    """
    if not src_ip or not dest_ip:
        return None

    # 1. Controllo Matrix (Priorità Massima)
    if (src_ip, dest_ip) in RELATION_MATRIX:
        return RELATION_MATRIX[(src_ip, dest_ip)]
    
    # 2. Controllo Destinazione Generica (Gateway/DNS)
    if dest_ip == "192.168.1.254" or dest_ip.startswith("fe80"):
        return RELATION_MATRIX.get(("ANY", "192.168.1.254"))

    # 3. Identificazione Loopback Reale
    # NB: Verifichiamo che sia un IP locale per non dare "Self-Traffic" a Google
    if src_ip == dest_ip and is_ip_local(src_ip):
        return "🔄 Self-Traffic (Loopback)"

    # 4. Traffico Interno Non Mappato
    if is_ip_local(dest_ip):
        return "🔗 Internal Flow (Unmapped)"

    # 5. Traffico verso l'esterno (Nessuna etichetta di correlazione interna)
    return None

# --- CLASSE CONTESTO UNIFICATA V6.0 (V3.1 Enhanced) ---
class HuntContext:
    def __init__(self, scope="all"):
        self.scope = scope
        self.hosts = {}           # Dati granulari per host
        self.domains = Counter()  # DNS/SNI globli
        self.alerts = []          # Firme IDS rilevate
        self.raw_events = []      # Buffer per analisi post-processing
        self.tls_stats = Counter()
        self.ja3_stats = Counter()
        self.total_events = 0
        self.start_perf = datetime.now()
        
        # --- AGGIUNTE V3.1: CONTEXTUAL AWARENESS ---
        self.peer_talkers = Counter() # Traccia chi interagisce con il target (es. i client di un DNS)
        self.proto_stats = Counter()  # Calcolo del Protocol Mix (DNS vs TLS vs HTTP)

def get_proto_label(d):
    """
    Evoluzione v6.2 - Protocol-Aware Recognition.
    Identifica versioni TLS, Query DNS e traffico applicativo dai payload.
    """
    etype = d.get('event_type')
    app = (d.get('app_proto') or "").upper()

    # 1. Riconoscimento TLS (Versione Specifica)
    if etype == "tls" or "tls" in d:
        ver = d.get('tls', {}).get('version')
        if ver: return ver
        return "TLS"

    # 2. Riconoscimento DNS (anche se app_proto è nullo)
    if etype == "dns" or "dns" in d:
        return "DNS"

    # 3. Riconoscimento Applicativo Standard
    if app and app != "FAILED":
        # Se è HTTP ma su porta 443 (accade nei log sporchi), forziamo HTTPS
        if app == "HTTP" and d.get('dest_port') == 443:
            return "HTTPS"
        return app

    # 4. Fallback basato su porte note (Last Resort)
    port = d.get('dest_port') or 0
    if port == 443: return "HTTPS"
    if port == 53:  return "DNS"
    if port == 22:  return "SSH"
    if port == 1883: return "MQTT"
    
    # 5. Protocollo di Trasporto
    return d.get('proto', 'TCP').upper()

def get_osint_data(ip):
    # 0. Filtro immediato per IP locali o privati (RFC 1918)
    # Evita lookup esterni per la tua rete domestica
    if not ip or is_ip_local(ip):
        return {"score": 0, "isp": "Local Network"}

    # 1. Controllo ISP statici (veloce)
    if ip in STATIC_ISP:
        return {"score": 0, "isp": STATIC_ISP[ip]}

    # 2. Controllo Cache in memoria (caricata da disco all'avvio)
    if ip in OSINT_CACHE:
        return OSINT_CACHE[ip]

    # 3. Se non presente, interrogo AbuseIPDB
    try:
        # Nota: assicurati che ti_abuseipdb abbia un timeout interno basso (es. 3-5s)
        res = ti_abuseipdb(ip)
        
        # Validazione minima del risultato
        if not res or not isinstance(res, dict):
            res = {"score": 0, "isp": "Unknown"}
            
    except Exception as e:
        logging.error(f"Eccezione durante lookup per {ip}: {e}")
        res = {"score": 0, "isp": "Lookup Error"}

    # 4. Aggiorno memoria e persisto su disco solo se non è un errore temporaneo
    # (Così al prossimo giro riproverà invece di tenere il "Lookup Error" in cache)
    if "Error" not in res.get("isp", ""):
        OSINT_CACHE[ip] = res
        save_osint_cache(OSINT_CACHE)

    return res

def bulk_enrich_osint(ips):
    """
    V5.0 TURBO - Parallel OSINT Lookup.
    Popola la cache in parallelo prima di generare il report.
    """
    # Filtriamo solo IP che non sono già in cache per non sprecare chiamate API
    unique_ips = [ip for ip in set(ips) if ip and not is_ip_local(ip) and ip not in OSINT_CACHE]
    
    if not unique_ips:
        return

    logging.info(f"🚀 [OSINT-WARP] Avvio lookup parallelo per {len(unique_ips)} nuovi endpoint...")
    
    def _safe_enrich(ip):
        try:
            return get_osint_data(ip)
        except Exception as exc:
            logging.debug(f"[OSINT-WARP] Lookup fallito per {ip}: {exc}")
            return None

    try:
        with ThreadPoolExecutor(max_workers=min(15, len(unique_ips)), thread_name_prefix="osint-warp") as executor:
            futures = [executor.submit(_safe_enrich, ip) for ip in unique_ips]
            for fut in futures:
                try:
                    fut.result(timeout=20)
                except Exception as exc:
                    logging.debug(f"[OSINT-WARP] Future interrotto: {exc}")
    except RuntimeError as exc:
        if "interpreter shutdown" in str(exc) or "cannot schedule new futures" in str(exc):
            logging.warning(f"[OSINT-WARP] Executor in shutdown, skip lookup parallelo: {exc}")
        else:
            raise
    
    # Una volta finito il batch, salviamo tutto su disco una volta sola
    save_osint_cache(OSINT_CACHE)
    logging.info("✅ [OSINT-WARP] Cache aggiornata con successo.")

def is_ip_local(ip):
    if not ip: return False
    if ip.startswith(("192.168.", "10.", "127.", "::1", "fe80:")): return True
    if ip.startswith("172."):
        try:
            p = ip.split('.')
            return 16 <= int(p[1]) <= 31
        except: return False
    return False

def get_hostname(ip):
    try: return socket.gethostbyaddr(ip)[0].split('.')[0]
    except: return None

def format_bytes(size):
    if size < 1024: return f"{size}B"
    if size < 1024 * 1024: return f"{size/1024:.0f}KB"
    return f"{size/(1024*1024):.1f}MB"

def is_alert_whitelisted(signature):
    # Portiamo tutto in lowercase per un match più robusto
    sig_low = signature.lower()
    
    WHITELIST = [
        # --- Infrastruttura & Google (QUIC/TLS) ---
        "suricata tls invalid record type",
        "quic failed decrypt",
        "suricata quic",
        "google llc",
        "gnu/linux apt user-agent",
        
        # --- Telegram (Gestione Bot) ---
        "telegram api domain",
        "observed telegram api",
        
        # --- Traffico Interno Trusted (SMB/NetBIOS/Policy) ---
        "gpl netbios",             # Rumore NetBIOS tra host locali
        "et policy smb",           # Policy SMB (Jellyfin/Backup mount)
        "et info session",         # Info sessioni generiche
        "microsoft-ds",            # Traffico directory services/SMB
        "dcerpc",                  # Chiamate RPC interne (Windows/Samba)
        
        # --- DNS & Keep-Alive ---
        "dns query for",           # Se non vuoi loggare ogni singola query DNS
        "keep-alive",
    ]
    
    return any(w.lower() in sig_low for w in WHITELIST)

def calculate_threat_level(ctx):
    """
    V6.0 XDR-Fusion — Persona Engine Integrated.
    Combina IDS, OSINT e Analisi Comportamentale (DNS/TLS Persona v10.1).
    """
    if not hasattr(ctx, 'total_events') or ctx.total_events == 0:
        return 0

    score = 0
    alerts_list = getattr(ctx, 'alerts', [])

    # ============================================================
    # 1) IDS COMPONENT
    # ============================================================
    NOISE_WHITELIST = [
        "SURICATA TLS INVALID RECORD TYPE",
        "QUIC FAILED DECRYPT",
        "TELEGRAM API",
        "BASIC AUTH"
    ]

    HIGH_PRIO = ["/ETC/PASSWD", "SCAN", "VULNERABLE", "SHELLCODE", "EXPLOIT"]
    MEDIUM_PRIO = ["ET CINS", "ET DROP", "SPAMHAUS", "DSHIELD", "POOR REPUTATION"]

    for alert in alerts_list:
        if is_muted(alert):
            continue

        a_upper = str(alert).upper()
        if any(nw in a_upper for nw in NOISE_WHITELIST):
            continue

        if any(hp in a_upper for hp in HIGH_PRIO):
            score += 45
        elif any(mp in a_upper for mp in MEDIUM_PRIO):
            score += 15
        else:
            score += 5

    # ============================================================
    # 2) PERSONA ENGINE (DNS/TLS Behavioral Analysis)
    # ============================================================
    behavioral_penalty = 0


    for ip, host_data in ctx.hosts.items():
        clean_ip = str(ip).strip()
        
        # Registra stato nel sistema Evolution (per TUTTI gli IP, inclusi locali)
        try:
            events_for_persona = host_data.get("events", [])
            if events_for_persona:
                ratio, persona_status, _ = calculate_persona_status(events_for_persona)
                score = 85 if "STEALTH" in persona_status else 45 if "LOW_COVERAGE" in persona_status else 10
                record_persona_state(clean_ip, persona_status, ratio, score)
        except Exception:
            pass
        
        if is_ip_local(clean_ip):
            continue

        # Recuperiamo gli eventi per quell'host
        events_for_host = host_data.get("events", [])
        if not events_for_host:
            continue

        # Persona Engine v10.1
        # Persona Engine v2.0 - Centralized
        ratio, persona_status, persona_reasons = calculate_persona_status(events_for_host)

        persona_status_u = persona_status.upper()

        # --- Overrule comportamentale ---
        if "CRITICO" in persona_status_u:
            behavioral_penalty += 60
        elif "STEALTH" in persona_status_u:
            behavioral_penalty += 40
        elif "LOW_COVERAGE" in persona_status_u:
            behavioral_penalty += 25
        elif "HIGH" in persona_status_u or ratio > 0.80:
            behavioral_penalty += 10

    # ============================================================
    # 3) OSINT COMPONENT
    # ============================================================
    osint_penalty = 0

    external_ips = [ip for ip in ctx.hosts.keys() if not is_ip_local(ip)]

    for ip in external_ips[:10]:
        res = get_osint_data(ip)
        if not res:
            continue

        try:
            ip_score = float(res.get("score", 0))
            if ip_score > 85:
                osint_penalty += 25
            elif ip_score > 60:
                osint_penalty += 10
        except:
            continue

    # ============================================================
    # 4) FINAL FUSION — Overrule Persona
    # ============================================================
    final_score = score + behavioral_penalty + osint_penalty

    # Se il Persona Engine ha trovato C2/Tunnel → score minimo 85
    if behavioral_penalty >= 50:
        final_score = max(final_score, 85)

    return int(min(final_score, 100))


def get_unified_context(lookback=10, scope="all", limit=50000):
    """
    V5.0 TURBO - Stream-based parsing.
    Legge il log riga per riga senza saturare la RAM e calcola l'offset al volo.
    """
    ctx = HuntContext(scope)
    path_to_read = EVE_PATH if os.path.exists(EVE_PATH) else EVE_PATH + ".1"
    if not os.path.exists(path_to_read): return ctx

    now = datetime.now()
    target_start = now - timedelta(minutes=int(lookback) + 1)
    
    try:
        # Usiamo subprocess.Popen per leggere lo stream di tail riga per riga
        cmd = ['tail', '-n', str(limit), path_to_read]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        
        # Inizializziamo l'offset temporale (se necessario)
        # Nota: In V5.0 assumiamo che i log siano sincronizzati o calcoliamo l'offset sul primo evento
        time_offset = None

        for line in proc.stdout:
            try:
                d = json.loads(line)
                ts_raw = d.get('timestamp', '').split('.')[0].replace('Z','')
                if not ts_raw: continue
                
                log_ts_obj = datetime.strptime(ts_raw, "%Y-%m-%dT%H:%M:%S")

                # Calcolo dinamico dell'offset solo alla prima riga utile
                if time_offset is None:
                    time_offset = now - log_ts_obj
                    if abs(time_offset.total_seconds()) > 86400:
                        time_offset = timedelta(0)

                log_ts = log_ts_obj + time_offset
                
                # Filtro temporale immediato
                if log_ts < target_start: continue

                # --- LOGICA DI AGGREGAZIONE (Preesistente ma ottimizzata) ---
                ctx.raw_events.append(d)
                src, dst = d.get('src_ip'), d.get('dest_ip')
                if not src or not dst: continue

                is_src_local = is_ip_local(src)
                is_dst_local = is_ip_local(dst)

                # Selezione rapida del Target
                if scope == "external":
                    if is_src_local and is_dst_local: continue
                    target_ip = dst if is_src_local else src
                elif scope == "local":
                    if not (is_src_local and is_dst_local): continue
                    target_ip = dst
                else: # IP specifico o "all"
                    target_ip = dst if is_src_local else src
                    if is_src_local and is_dst_local: target_ip = dst

                # Peer Tracking per scope specifico
                if scope not in ["all", "external", "local"]:
                    peer = src if str(dst) == str(scope) else dst
                    if peer and str(peer) != str(scope):
                        ctx.peer_talkers[peer] += 1

                # Registrazione Host
                if target_ip not in ctx.hosts:
                    ctx.hosts[target_ip] = {
                        "total": 0, 
                        "p": Counter(), 
                        "tx": 0, 
                        "rx": 0, 
                        "d": Counter(), 
                        "ja3": set(),
                        "events": []  # <--- INIZIALIZZAZIONE FONDAMENTALE
                    }

                ctx.total_events += 1
                ctx.hosts[target_ip]["total"] += 1

                # --- IL FIX: Accumulo eventi per il Persona Engine ---
                ctx.hosts[target_ip]["events"].append(d)

                # Protocol Metrics
                proto_label = get_proto_label(d)
                ctx.hosts[target_ip]["p"][proto_label] += 1
                ctx.proto_stats[proto_label] += 1

                # Flow Stats
                flow = d.get('flow', {})
                if flow:
                    if is_src_local:
                        ctx.hosts[target_ip]["tx"] += flow.get('bytes_toserver', 0)
                        ctx.hosts[target_ip]["rx"] += flow.get('bytes_toclient', 0)
                    else:
                        ctx.hosts[target_ip]["tx"] += flow.get('bytes_toclient', 0)
                        ctx.hosts[target_ip]["rx"] += flow.get('bytes_toserver', 0)

                # Protocol Data Enrichment
                etype = d.get('event_type')
                if etype == "dns":
                    q = d.get('dns', {}).get('rrname')
                    if q: ctx.domains[q.lower()] += 1
                elif etype == "tls":
                    tls = d.get('tls', {})
                    if tls.get('sni'): ctx.domains[tls['sni'].lower()] += 1
                    ver, ja3 = tls.get('version'), tls.get('ja3')
                    if ver: ctx.tls_stats[ver] += 1
                    if ja3: ctx.hosts[target_ip]["ja3"].add(ja3)
                elif etype == "alert":
                    sig = d.get('alert', {}).get('signature')
                    if sig: ctx.alerts.append(sig)

            except Exception:
                continue

        proc.stdout.close()
        proc.wait()

    except Exception as e:
        logging.error(f"🚨 [HUNT-ENGINE-V5] Errore critico: {e}")

    elapsed = (datetime.now() - ctx.start_perf).total_seconds()
    logging.info(f"⚡ [HUNT-ENGINE-V5] Analizzati {ctx.total_events} eventi in {elapsed:.2f}s")
    return ctx

def is_domain_trusted(domain):
    """
    V7.9 - Extended Newborn Whitelist.
    Ritorna True se il dominio appartiene a vendor noti, infrastruttura personale
    o se si tratta di traffico di servizio locale (Reverse DNS).
    """
    TRUSTED_KEYWORDS = [
        # Major Vendors & Infrastructure
        "google", "microsoft", "cloudflare", "akamai",
        "telegram", "digicert", "office", "github",
        "fbcdn", "apple", "mzstatic", "windowsupdate",
        "msedge", "visualstudio", "bing", "tiktok",
        
        # Personal Infrastructure & DDNS
        "powerhouse.ddns.net", "no-ip", "dyndns",
        
        # Local & Service Traffic
        ".lan", ".local", "in-addr.arpa", "168.192"
    ]
    
    domain_str = str(domain).lower()
    
    # Check 1: Keywords classiche
    if any(k in domain_str for k in TRUSTED_KEYWORDS):
        return True
        
    # Check 2: Pattern Reverse DNS (es. 54.1.168.192.in-addr.arpa)
    if domain_str.endswith(".arpa") or "in-addr" in domain_str:
        return True
        
    return False

def check_newborn_domains(current_domains):
    """
    Identifica domini mai visti prima e aggiorna il DB locale.
    V6.3 - Hardened: Stripping migliorato e protezione I/O.
    """
    if not current_domains:
        return []

    # 1. Verifica/Crea directory (Indispensabile per permessi root/user)
    data_dir = os.path.dirname(KNOWN_DOMAINS_FILE)
    if not os.path.exists(data_dir):
        try:
            os.makedirs(data_dir, exist_ok=True)
        except Exception as e:
            logging.error(f"🚨 Directory Error: {e}")
            return []

    # 2. Caricamento domini noti (con pulizia profonda)
    known = set()
    if os.path.exists(KNOWN_DOMAINS_FILE):
        try:
            with open(KNOWN_DOMAINS_FILE, 'r') as f:
                # Usiamo strip('.') per gestire i domini con trailing dot dei log DNS
                known = {line.strip().lower().rstrip('.') for line in f if line.strip()}
        except Exception as e:
            logging.error(f"🚨 Read Error: {e}")

    # 3. Identificazione novità
    newborns = []
    to_save = []
    
    # Rimuoviamo duplicati dal set corrente e puliamo i nomi
    unique_current = {str(d).lower().rstrip('.') for d in current_domains if d}

    for dom in unique_current:
        if dom not in known:
            # Escludiamo IP nudi che a volte finiscono nei campi SNI/DNS
            if not any(c.isalpha() for c in dom): 
                continue
                
            newborns.append(dom)
            to_save.append(dom)
            known.add(dom)

    # 4. Salvataggio incrementale (Atomic-like write)
    if to_save:
        try:
            with open(KNOWN_DOMAINS_FILE, 'a', buffering=1) as f:
                for dom in to_save:
                    f.write(f"{dom}\n")
                f.flush() # Forza la scrittura su disco prima di eventuali crash
                os.fsync(f.fileno())
        except Exception as e:
            logging.error(f"🚨 Write Error: {e}")

    # Ordiniamo per lunghezza per un output Telegram più pulito
    return sorted(newborns, key=len)[:5]

def check_tls_security(ctx):
    """Analizza le versioni TLS per trovare protocolli obsoleti."""
    warnings = []
    # Protocolli da bandire nel 2026
    WEAK_TLS = ["TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"]

    for ver, count in ctx.tls_stats.items():
        if ver in WEAK_TLS:
            warnings.append(f"⚠️ Rilevato {ver} ({count} eventi) - Obsoleto!")

    return warnings

def check_dns_anomaly(ctx):
    """Rileva se il traffico DNS è sproporzionato rispetto al totale."""
    dns_count = sum(ctx.domains.values()) if ctx.domains else 0
    if ctx.total_events > 100:
        ratio = (dns_count / ctx.total_events) * 100
        if ratio > 75: # Soglia critica: oltre il 75% di traffico DNS
            return f"⚠️ **DNS Flood/Ratio**: {ratio:.1f}% del traffico è DNS!"
    return None

def get_protocol_insights(ip, host_data):
    """
    V6.5 - Behavioral Analytics Engine (Hardened).
    Identifica DNS Tunneling, Heartbeat TLS e anomalie TX/RX.
    """
    total_ev = host_data.get('total', 0)

    # 1. SOGLIA STATISTICA MINIMA
    # Aumentiamo leggermente a 20 per evitare falsi positivi su brevi burst di rete
    if total_ev < 20:
        return None

    p_stats = host_data.get('p', {})
    dns_ev = p_stats.get('DNS', 0)
    
    # Accorpamento intelligente di tutte le varianti TLS/HTTPS per densità payload
    tls_ev = sum(count for proto, count in p_stats.items() if any(x in proto for x in ["TLS", "HTTPS", "SSL"]))

    bytes_tx = host_data.get('tx', 0)
    bytes_rx = host_data.get('rx', 0)
    bytes_total = bytes_tx + bytes_rx
    insights = []

    # --- 2. ANALISI DNS TUNNELING & EXFILTRATION ---
    dns_ratio = (dns_ev / total_ev) * 100

    # Whitelist dei DNS Trusted estesa (v6.5)
    KNOWN_DNS = [
        "192.168.1.254", "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
        "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"
    ]
    is_trusted_dns = ip in KNOWN_DNS or ip.startswith(("fe80", "127."))

    if not is_trusted_dns:
        # Ratio critico: se quasi tutto il traffico di un host non-DNS è DNS
        if dns_ratio > 80 and total_ev > 30:
            insights.append(f"🚨 **DNS TUNNELING RISK ({dns_ratio:.1f}%)**: Sospetto Exfil.")
        elif dns_ratio > 45:
            insights.append(f"ℹ️ High DNS Ratio ({dns_ratio:.1f}%)")

    # --- 3. ANALISI TLS HEARTBEAT / C2 BEACONING ---
    if tls_ev > 15:
        # Calcolo densità media payload per sessione
        avg_payload = bytes_total / tls_ev
        
        # Sotto i 1200 byte totali per sessione HTTPS (Handshake + tiny data)
        if avg_payload < 1200:
            # Calcolo sbilanciamento TX/RX: tipico dei Beacon (molto TX, poco RX)
            # Se l'host invia 3 volte più di quello che riceve su pacchetti piccoli -> C2
            ratio_tx_rx = bytes_tx / (bytes_rx if bytes_rx > 0 else 1)
            
            if ratio_tx_rx > 3:
                insights.append(f"💓 **BEACONING DETECTED**: Payload {int(avg_payload)}B | TX/RX: {ratio_tx_rx:.1f}")
            else:
                insights.append(f"ℹ️ Low Payload TLS ({int(avg_payload)}B)")

    return insights

def generate_host_narrative(ip, isp, top_proto, data):
    """
    V7.0 - Narrative Engine.
    Converte dati tecnici in descrizioni discorsive.
    """
    # 1. Identificazione macro-servizi
    is_dns = any(x in top_proto for x in ["DNS", "UDP"]) and ip in ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    is_cloud_storage = "Google" in isp or "Microsoft" in isp or "Amazon" in isp
    is_office = any(x in isp for x in ["Microsoft", "Outlook", "Office"])
    
    # 2. Logica di narrazione
    if is_dns:
        return "Risoluzione nomi dominio tramite resolver pubblico."
    
    if "Telegram" in isp:
        return "Scambio messaggi o file tramite protocollo criptato Telegram."

    if is_office:
        return "Attività su ecosistema Microsoft 365 (Email/Teams/OneDrive)."

    if is_cloud_storage and top_proto in ["HTTPS", "TLS 1.3"]:
        tx = data.get('tx', 0)
        if tx > 1024 * 1024: # > 1MB
            return f"Upload significativo di dati verso Cloud ({isp})."
        return f"Navigazione sicura su infrastruttura {isp}."

    if "Fastweb" in isp or ip.startswith("192.168"):
        return "Comunicazione interna all'infrastruttura locale."

    return f"Connessione {top_proto} generica verso {isp}."

def get_behavioral_tags(ip, data, alerts, insights):
    """
    V1.2 - Behavioral Tagger (Fabiopow Optimized - Host Selective).
    Assegna tag basati su keyword normalizzate, filtrando gli alert per singolo IP.
    """
    tags = []
    
    # 0. FILTRO SELETTIVO: Isola solo gli alert appartenenti a questo specifico IP
    # Questo evita che un alert generato da un host venga "appiccicato" a tutti gli altri
    host_alerts = [a for a in alerts if str(ip) in str(a)]
    host_alerts_str = str(host_alerts).lower()

    # Normalize per confronto case-insensitive
    isp = str(data.get('isp', '')).lower()
    # Uniamo i domini in un'unica stringa per una ricerca veloce
    domains = " ".join([str(d) for d in data.get('domains', [])]).lower()
    insights_str = str(insights).lower()
    p_stats = data.get('p', {})
    
    # 1. DANGER TAGS (Priorità Alta - Ora specifici per l'host)
    if any(x in host_alerts_str for x in ["ddns", "duckdns", "no-ip", "dynu"]) or "dns tunneling" in insights_str:
        tags.append("🚩 EXFIL-C2")
    
    if any(x in domains for x in ["icanhazip", "ipinfo", "ifconfig.me", "api.ipify", "checkip"]):
        tags.append("🕵️ OSINT-SCAN")

    if any(x in host_alerts_str for x in ["basic auth", "base64 http password", "unencrypted password"]):
        tags.append("🔓 PLAIN-AUTH")
    
    # 2. FUNCTIONAL TAGS
    dns_count = p_stats.get('DNS', 0)
    total_ev = sum(p_stats.values()) if p_stats else 1
    
    # Check DNS Rumoroso (Escludendo resolver noti)
    if (dns_count / total_ev) > 0.40 and ip not in ["8.8.8.8", "1.1.1.1", "1.0.0.1", "9.9.9.9"]:
        tags.append("📡 NOISY-DNS")
    
    if "telegram" in isp:
        tags.append("💬 CHAT-APP")
    
    if "microsoft" in isp or "office" in domains or "azure" in isp:
        tags.append("💼 OFFICE-WORK")
    
    if "cloudflare" in isp or "akamai" in isp:
        tags.append("☁️ CDN")
    
    return tags[:3]

def get_live_top_talkers(limit=10, scope="all", lookback=10, *args, **kwargs):
    """
    NANOBOT RADAR v8.9 PREDATOR - Behavioral & Predictive Intelligence.
    Integrazione: MITRE Auto-Mapping, Tag Pesati, Anomaly Projection.
    """
    import time

    # --- 0. PRE-FLIGHT: Sanitizzazione & Setup ---
    try:
        limit = int(limit) if not isinstance(limit, int) else limit
    except (ValueError, TypeError):
        limit = 10

    # Import interni
    from modules.hunt.ja3_persistence import get_known_ja3
    from modules.hunt.hunt_core import risk_badge_from_score, score_attacker_candidate

    # Recupero contesto
    active_scope = kwargs.get('scope', scope)
    ctx = get_unified_context(lookback=lookback, scope=active_scope)

    # Inizializzazione variabili di supporto per evitare NameError
    new_doms = kwargs.get('new_doms', [])

    # --- 1. SECTION: HEADER (v8.9 Forensic) ---
    start_time = time.time()
    total_events = sum(h.get('total', 0) for h in ctx.hosts.values()) if ctx.hosts else 0

    # --- INIEZIONE XDR PERSONA ENGINE ---
    xdr_header = []
    if active_scope and active_scope != "all":
        # 1. Calcoliamo lo score base
        attacker_score, _ = score_attacker_candidate({"ip": active_scope}, {})
        
        # --- FIX SINCRONIZZAZIONE RADAR/SOC BRAIN ---
        # Se abbiamo alert IDS (ctx.alerts non è vuoto) ma lo score è 0, 
        # forziamo un valore che attivi il badge GIALLO/LOW (es. 31)
        # Questo garantisce che se Suricata urla, il Radar non resti su "INFO ⚪"
        if attacker_score == 0 and ctx.alerts:
            attacker_score = 31 
        
        # 2. Generiamo il badge con lo score (originale o forzato)
        xdr_badge = risk_badge_from_score(attacker_score)

        xdr_header.append(f"🛡️ **XDR PERSONA VERDICT:** {xdr_badge}")
        xdr_header.append(f"🧬 **BEHAVIORAL SCORE:** {attacker_score}/100")
        xdr_header.append("━━━━━━━━━━━━━━━━━━━━")

    # Inizializziamo il report con l'header XDR (se presente) + il titolo radar
    report = xdr_header + ["📡 **NANOBOT RADAR VIEW** v8.9"]

    # --- 1.2 SECTION: CALCOLO THREAT LEVEL CON FILTRO RUMORE ---
    SIGS_TO_IGNORE = ["Telegram API", "Microsoft Connection Test", "ip-api.com", "ipify.org"]
    
    critical_count = 0
    real_alerts_count = 0

    if ctx.alerts:
        for a in ctx.alerts:
            if isinstance(a, dict):
                # Estraiamo la firma per il controllo
                sig = a.get('alert', {}).get('signature', a.get('signature', ""))
                
                # Se l'alert è rumore noto, lo saltiamo dal conteggio del pericolo
                if any(noise in sig for noise in SIGS_TO_IGNORE):
                    continue
                
                # Se arriviamo qui, è un alert "vero"
                real_alerts_count += 1
                sev = a.get('alert', {}).get('severity', a.get('severity', 3))
                try:
                    # Severity < 3 sono alert critici (1 e 2)
                    if int(sev) < 3:
                        critical_count += 1
                except:
                    continue

    # Il calcolo ora è pesato solo sugli alert reali, non sul volume totale
    threat_val = min(100, (critical_count * 15) + (real_alerts_count // 10))
    status_icon = "🔴 CRITICAL" if threat_val > 50 else "🟡 WARNING" if threat_val > 20 else "🟢 CLEAR"

    report.append(f"📊 THREAT LEVEL: {threat_val}/100 [{status_icon}]")
    report.append(f"⏱️ {time.time() - start_time:.2f}s | Eventi: {total_events}")
    report.append("──────────────────────")

    if not ctx.hosts or total_events == 0:
        report.append("⚠️ Nessun dato rilevato. Verifica Suricata o i permessi sui log.")
        return "\n".join(report)

    # --- 2. SECTION: IDS ALERTS (Deduplicata) ---
    if ctx.alerts:
        report.append("🚨 **IDS SECURITY ALERTS**")
        dedup_alerts = format_alerts_deduplicated(ctx.alerts)
        if dedup_alerts:
            for a in dedup_alerts[:4]:
                report.append(a)
        else:
            report.append("✅ *Nessun alert critico rilevato*")
        report.append("──────────────────────")

    # --- 3. SECTION: BEACONING & NEW DOMAINS ---
    if new_doms:
        report.append("🆕 **Newborn Domains**")
        for nd in new_doms[:3]:
            report.append(f"• `{str(nd)[:30]}`")
        report.append("──────────────────────")

    # --- 4. SECTION: PRIORITY SORTING (v8.9.5 Surgical & Regex) ---
    report.append("🔝 **Top Activity & Insights**")
    import re

    alerts_per_ip = {}
    # Debug a terminale per monitorare il flusso
    print(f"\n[DEBUG RADAR] Analizzando {len(ctx.alerts)} alert...") 

    for a in ctx.alerts:
        raw_text = str(a)
        
        # 1. Estrazione IP universale (Regex): Fondamentale se l'alert è solo una stringa
        found_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw_text)
        
        # 2. Identificazione Firma e Severity
        # Se è un dizionario (JSON), usiamo i campi, altrimenti usiamo la stringa intera
        if isinstance(a, dict):
            sig = a.get('signature') or a.get('alert', {}).get('signature', raw_text)
            severity = a.get('alert', {}).get('severity', a.get('severity', 3))
        else:
            sig = raw_text
            # Boost manuale se la stringa contiene minacce note
            severity = 1 if "Basic Auth" in raw_text or "unencrypted" in raw_text.lower() else 3

        # Mappatura Alert -> IP
        target_ips = set(found_ips)

        if not target_ips:
            # Fallback mirato: se l'alert è critico ma non ha IP (stringa nuda),
            # marchiamo solo gli host locali che stanno effettivamente usando HTTP.
            if "Basic Auth" in sig or "unencrypted" in sig.lower():
                target_ips = {
                    ip for ip, h_data in ctx.hosts.items()
                    if str(ip).startswith("192.168.1.") and "HTTP" in str(h_data.get('p', {}))
                }

        # CICLO DI ASSEGNAZIONE (Deve essere qui, fuori dall'if di sopra)
        for ip_val in target_ips:
            enriched = {
                '_flat_sig': str(sig),
                '_flat_sev': int(severity)
            }
            alerts_per_ip.setdefault(ip_val, []).append(enriched)

    # UNIONE FORZATA: Include IP con solo traffico, solo alert, o entrambi
    all_seen_ips = set(ctx.hosts.keys()) | set(alerts_per_ip.keys())

    # --- AGGIUNTA TURBO V5.0 ---
    all_ips_to_check = list(all_seen_ips)
    bulk_enrich_osint(all_ips_to_check)

    def host_priority_score(ip_key):
        data = ctx.hosts.get(ip_key, {'total': 0})
        ip_alerts = alerts_per_ip.get(ip_key, [])
        
        # LOGICA BOOST: Basic Auth o Severity < 3 in cima a tutto
        is_critical = any(
            "basic auth" in str(al['_flat_sig']).lower() or al['_flat_sev'] < 3 
            for al in ip_alerts
        )
        
        if is_critical: 
            return 9999999999  # Priorità assoluta sopra Telegram
        
        # Altri alert (escludendo il rumore QUIC)
        threats = [al for al in ip_alerts if "failed decrypt" not in str(al['_flat_sig']).lower()]
        if threats: 
            return 5000000000 + len(threats)
            
        return data.get('total', 0)

    # Ordinamento e taglio al limite impostato
    # Registra stato Evolution per TUTTI gli IP analizzati
    for ip in all_seen_ips:
        try:
            
            host_data = ctx.hosts.get(str(ip).strip(), {})
            events_for_persona = host_data.get("events", [])
            if events_for_persona:
                ratio, persona_status, _ = calculate_persona_status(events_for_persona)
                score = 85 if "STEALTH" in persona_status else 45 if "LOW_COVERAGE" in persona_status else 10
                
                # Calcola PSI v2
                psi_v2_score = None
                try:
                    # Recupera PSI precedente per smoothing
                    history = load_persona_history(str(ip).strip(), max_days=1)
                    previous_psi = history[-1].get("psi_v2", 50) if history else 50
                    
                    # Calcola PSI v2 con eventi
                    psi_result = calculate_persona_stability_v2(
                        events=events_for_persona,
                        drift_score=0,
                        risk_score=score,
                        previous_psi=previous_psi
                    )
                    psi_v2_score = psi_result["psi"]
                except Exception:
                    pass
                
                record_persona_state(str(ip).strip(), persona_status, ratio, score, psi_v2=psi_v2_score)
        except Exception:
            pass

    sorted_ip_list = sorted(all_seen_ips, key=host_priority_score, reverse=True)[:limit]

    # --- 5. LOOP PRINCIPALE: GENERAZIONE REPORT ---
    for ip in sorted_ip_list:
        clean_ip = str(ip).strip()
        
        # Recupero dati host (se l'IP esiste solo negli alert, inizializziamo a zero)
        data = ctx.hosts.get(clean_ip)
        
        if data is None:
            data = {'total': 0, 'p': {'ALERT': 1}, 'ja3': []}

        current_alerts = alerts_per_ip.get(clean_ip, [])
        
        # Estrazione Tag Comportamentali
        try:
            behavior = get_behavioral_tags(clean_ip, current_alerts)
            tags_list = behavior.get('tags', [])
        except:
            tags_list = []

        # Check criticità per icona e narrativa
        is_auth_threat = any("basic auth" in str(al['_flat_sig']).lower() for al in current_alerts)
        threats_only = [al for al in current_alerts if "failed decrypt" not in str(al['_flat_sig']).lower()]

        # Asset & OSINT Lookup
        if clean_ip in ASSET_MAP:
            isp_name = ASSET_MAP[clean_ip]
            base_icon = "🏠 "
        else:
            res = get_osint_data(clean_ip)
            isp_name = (res or {}).get("isp", "Unknown")
            base_icon = "🔹 "

        # Icona finale e Narrativa
        icon = base_icon
        if is_auth_threat:
            icon = "💀 "
            narrative = "⚠️ Rilevato invio di credenziali in CHIARO (Plaintext)"
            if "🔮 NEXT: CREDENTIAL-THEFT" not in tags_list:

                tags_list.append("🔮 NEXT: CREDENTIAL-THEFT")

            

            # FASE 38 STEP 5 - MITRE Predictor integration

            try:

                from modules.mitre_predictor import predict_next_tactics

                from modules.mitre import map_signature_to_mitre

                

                # Estrai tattiche MITRE rilevate per questo IP

                current_mitre_tactics = set()

                for threat in (threats_only or []):

                    sig = str(threat.get('_flat_sig', ''))

                    if sig:

                        try:

                            tactic, tech = map_signature_to_mitre(sig)

                            if tactic and tech != "UNKNOWN":

                                current_mitre_tactics.add(tactic)

                        except:

                            pass

                

                if current_mitre_tactics:

                    predictions = predict_next_tactics(list(current_mitre_tactics), top_n=2)

                    for pred in predictions:

                        tag = f"🔮 NEXT: {pred['name'].upper().replace(' ', '-')}"

                        if tag not in tags_list:

                            tags_list.append(tag)

            except Exception as e:

                # Silent fallback - predizioni non sono critiche

                pass
        elif threats_only:
            icon = "🚩 "
            narrative = f"Host esterno ({isp_name}) rilevato via IDS"
        elif clean_ip in ASSET_MAP:
            p_stats = data.get("p", {})
            top_p = max(p_stats, key=p_stats.get) if p_stats else "UNK"
            narrative = f"L'asset **{isp_name}** è attivo [{top_p}]"
            if ".155" in clean_ip: 
                narrative = "🛡️ Il SOC Core sta elaborando i flussi"
        else:
            p_stats = data.get("p", {})
            top_p = max(p_stats, key=p_stats.get) if p_stats else "UNK"
            narrative = f"Host ({isp_name}) [{top_p}]"

        # MITRE Mapping
        mitre_line = None
        if threats_only:
            from modules.mitre import map_signature_to_mitre
            best_sig = threats_only[0].get('_flat_sig', '')
            tactic, tech = map_signature_to_mitre(str(best_sig))
            if tech != "UNKNOWN":
                mitre_line = f"🚩 **MITRE:** `{tech}` ({tactic})"
            else:
                mitre_line = f"🚨 **ALERT:** `{str(best_sig)[:50]}`"

        # Pulizia Tag e Proiezioni
        clean_tags = " ".join([f"`{t}`" for t in tags_list if "🔮" not in str(t) and not any(x in str(t) for x in ["💀", "🚩"])])
        predictions = [f"`{t}`" for t in tags_list if "🔮" in str(t)]

        # --- COSTRUZIONE RIGA REPORT ---
        report.append(f"{icon}**{str(isp_name)[:25]}** {clean_tags} (`{clean_ip}`): {data.get('total', 0)} ev.")
        report.append(f"   📝 *{narrative}*")
        
        if mitre_line: 
            report.append(f"   ↳ {mitre_line}")
        if predictions: 
            report.append(f"   ↳ 🚨 **PROIEZIONE:** {' '.join(predictions)}")

        # JA3 Detail (solo se non ci sono alert critici per non allungare troppo)
        if not mitre_line:
            ja3_list = list(data.get("ja3", [])) if isinstance(data.get("ja3"), (list, set)) else []
            current_ja3 = ja3_list[0] if ja3_list else get_known_ja3(clean_ip)
            if current_ja3:
                report.append(f"   ↳ 🧬 JA3: `{current_ja3[:12]}...` ({len(ja3_list)} v.)")

    return "\n".join(report)

# import os
# import subprocess
# import glob
# from datetime import datetime

def get_soc_health():
    """
    Verifica salute servizi, storage, RAM e auto-manutenzione log/cache.
    Versione 10.1-FullGuardian (Resiliente)
    """
    LOG_DIR = "/var/log/suricata/"
    EVE_PATH = "/var/log/suricata/eve.json" # Assicurati che sia definito globalmente
    report = ["\n🩺 **SOC HEALTH CHECK (v10.1-FullGuardian)**", "--------------------------"]

    # 1. SERVIZI LOCALI (Uso subprocess con timeout per evitare blocchi)
    report.append("🖥️ **Servizi Locali (Ubuntu-155)**")
    services = {"Suricata": "suricata", "Wazuh Agent": "wazuh-agent", "Elasticsearch": "elasticsearch"}
    for name, svc in services.items():
        try:
            # timeout=2 impedisce al bot di bloccarsi se systemctl è lento
            res = subprocess.run(['systemctl', 'is-active', '--quiet', svc], timeout=2)
            report.append(f" {'✅' if res.returncode == 0 else '❌'} {name}: {'Attivo' if res.returncode == 0 else 'DOWN'}")
        except:
            report.append(f" ⚠️ {name}: Errore controllo")

    # 2. TEST-NET VISIBILITY (Timeout ridotto a 1 secondo)
    report.append("\n📡 **Test-Net Status**")
    nodes = {"192.168.1.195": "Debian Server", "192.168.1.52": "Wazuh Manager", "192.168.1.54": "PowerPC (Win)"}
    for ip, label in nodes.items():
        try:
            # -c 1 (1 pacchetto), -W 1 (1 secondo timeout)
            res = subprocess.run(['ping', '-c', '1', '-W', '1', ip], capture_output=True)
            report.append(f" {'🟢' if res.returncode == 0 else '🔴'} **{label}**: {ip}")
        except:
            report.append(f" 🔴 **{label}**: Timeout/Err")

    # 3. STORAGE & AUTO-CLEANUP
    try:
        st = os.statvfs("/var/log")
        free_percent = (st.f_bavail * 100) / st.f_blocks
        if free_percent < 10:
            gz_files = glob.glob(os.path.join(LOG_DIR, "*.gz"))
            for f in gz_files: os.remove(f)
            report.append("🚨 **Cleanup eseguito!** (Spazio era < 10%)")

        df_proc = subprocess.run(['df', '-h', '/var/log'], capture_output=True, text=True, timeout=2)
        report.append(f"\n💾 **Storage /var/log**:\n<code>{df_proc.stdout.strip().splitlines()[-1]}</code>")
    except Exception as e:
        report.append(f"\n💾 **Storage**: Errore ({str(e)})")

    # 4. MEMORY & AUTO-PURGE
    try:
        with open('/proc/meminfo', 'r') as f:
            lines = f.readlines()
            m_total = int(lines[0].split()[1])
            m_avail = int(lines[2].split()[1]) # MemAvailable è solitamente la terza riga
            p_free = (m_avail * 100) / m_total

        if p_free < 10:
            subprocess.run(['sync'])
            with open('/proc/sys/vm/drop_caches', 'w') as f: f.write('3')
            report.append("⚠️ **RAM Critica! Cache svuotata.**")
    except: pass

    # 5. SURICATA FRESHNESS
    if os.path.exists(EVE_PATH):
        try:
            diff = int((datetime.now() - datetime.fromtimestamp(os.path.getmtime(EVE_PATH))).total_seconds())
            report.append(f"\n📝 **Suricata Logs**: {diff}s fa {'🟢' if diff < 60 else '🔴'}")
        except: pass

    return "\n".join(report)

def format_alerts_deduplicated(alerts):
    from collections import Counter
    if not alerts: return []
    
    counts = Counter([str(a) for a in alerts])
    formatted = []
    reputation_keywords = ["CINS", "Spamhaus", "Dshield", "Poor Reputation"]
    rep_count = 0
    
    for sig, count in counts.items():
        # --- MODIFICA SMART MUTE ---
        if is_muted(sig):
            continue # Non mostrarlo nel report di Telegram
        # ---------------------------
        
        if any(k in sig for k in reputation_keywords):
            rep_count += count
            continue
        formatted.append(f"• {sig} ({count}x)")
        
    if rep_count > 0:
        formatted.insert(0, f"🛡️ **IP Reputation Noise**: {rep_count} blocchi")
        
    return formatted

def check_protocol_anomalies(ctx, asset_map):
    anomalies = []
    # Lista bianca di server DNS noti per evitare falsi positivi
    dns_whitelist = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
    
    for ip, data in ctx.hosts.items():
        if ip in dns_whitelist: continue # <--- AGGIUNTO
        if ip in asset_map and ("Router" in asset_map[ip] or "Gateway" in asset_map[ip]): continue
        
        dns_c = data.get("p", {}).get("DNS", 0)
        total = data.get("total", 1)
        if total > 30 and (dns_c / total) > 0.8:
            anomalies.append(f"⚠️ **DNS Tunneling?** `{ip}` Ratio: {(dns_c/total)*100:.0f}%")
    return anomalies

def format_proto_report(ctx, lookback):
    report = [f"📊 **PROTOCOL STATS ({lookback}m)**", "--------------------------"]
    # Aggreghiamo tutti i protocolli di tutti gli host
    proto_total = Counter()
    for h in ctx.hosts.values():
        proto_total.update(h['p'])
    
    for p, count in proto_total.most_common(10):
        report.append(f"🔹 {p}: {count} eventi")
    return "\n".join(report)

def format_alerts_report(ctx, lookback):
    """Formatta il riassunto degli alert di sicurezza."""
    if not ctx.alerts:
        return "✅ Nessun alert di sicurezza rilevato."
    
    report = ["🚨 **RILEVAMENTI IDS**", "--------------------------"]
    alert_counts = Counter(ctx.alerts)
    for sig, count in alert_counts.most_common(10):
        report.append(f"🚨 {sig} ({count}x)")
    
    return "\n".join(report)

def handle_hunt_radar(parts, send_message):
    """
    Entry point per il dispatcher di Telegram.
    Sincronizza i parametri del comando con il motore di analisi.
    """
    # 1. Gestione dinamica del tempo (es: /hunt_radar 30 per analizzare l'ultima mezz'ora)
    lookback = 10
    if len(parts) > 1:
        try:
            lookback = int(parts[1])
            if lookback > 1440: lookback = 1440 # Limite di 24 ore
        except ValueError:
            pass

    # 2. Feedback all'utente (opzionale)
    # send_message(f"📡 Scansione Radar avviata (Lookback: {lookback}m)...")

    # 3. Esecuzione del report e invio
    try:
        # Chiamata alla funzione che unisce OSINT, Radar Engine e Newborns
        report = get_live_top_talkers(lookback=lookback, scope="all")
        return send_message(report)
    except Exception as e:
        import logging
        logging.error(f"🚨 Radar Failure: {e}")
        return send_message(f"❌ **Radar Error**: {str(e)}")

# Alias per compatibilità con il vecchio modulo handler
format_radar_report = get_live_top_talkers

