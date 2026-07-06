import geoip2.database
import logging
import os
import re
import socket
from collections import defaultdict
from modules.hunt.hunt_tunnel import is_private_ip
from modules.narrative_engine import generate_narrative
from modules.hunt.high_risk_sentinel import trigger_high_risk_alert
from modules.naming_engine import get_friendly_name

# --- CONFIGURAZIONE ---
POSSIBLE_DB_PATHS = ["/usr/share/GeoIP/GeoLite2-Country.mmdb", "/var/lib/GeoIP/GeoLite2-Country.mmdb"]
WAZUH_SUCCESS_IDS = [5715, 5710]
WHITELIST_FILE = "config/whitelist_persistent.txt"

def load_persistent_whitelist():
    """Carica gli IP salvati su file all'avvio del modulo."""
    ips = []
    if os.path.exists(WHITELIST_FILE):
        try:
            with open(WHITELIST_FILE, "r") as f:
                ips = [line.strip() for line in f if line.strip()]
            logging.info(f"WHITELIST: Caricati {len(ips)} IP persistenti.")
        except Exception as e:
            logging.error(f"Errore caricamento whitelist persistente: {e}")
    return ips

# 1. Inizializzazione ADMIN_IPS (Statici + Persistenti)
ADMIN_IPS = [
    "192.168.1.54",  # WIN-WS
    "10.8.0.2",      # VPNiphone
    "10.8.0.3",      # VPNhonor400s
    "10.8.0.4",      # powerlaptop
]
ADMIN_IPS.extend(load_persistent_whitelist())

# 2. Inizializzazione Tracker Reputazione (Fondamentale per evitare NameError)
REPUTATION_TRACKER = defaultdict(lambda: {"hits": 0, "errors": 0})

def add_to_admin_whitelist(ip):
    """Aggiunge un IP alla lista e lo salva permanentemente su file."""
    if ip not in ADMIN_IPS:
        ADMIN_IPS.append(ip)
        try:
            # Assicura che la cartella config esista
            os.makedirs(os.path.dirname(WHITELIST_FILE), exist_ok=True)
            with open(WHITELIST_FILE, "a") as f:
                f.write(f"{ip}\n")
            logging.info(f"WHITELIST: IP {ip} salvato permanentemente.")
            return True
        except Exception as e:
            logging.error(f"Errore scrittura whitelist: {e}")
            # Ritorna comunque True perché in memoria è stato aggiunto
            return True
    return False

# --- LOGICA DI ESTRAZIONE ---

def get_user_from_alert(alert):
    data = alert.get("data", {})
    user = data.get("dstuser") or data.get("srcuser")
    if user and user not in ["-", "unknown", "(none)"]:
        return user

    win = data.get("win", {}).get("eventdata", {})
    win_user = win.get("targetUserName") or win.get("subjectUserName")
    if win_user and win_user not in ["-", "unknown", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"]:
        return win_user

    full_log = alert.get("full_log", "")
    if full_log:
        ssh_match = re.search(r"for\s+(?:invalid\s+user\s+)?([a-zA-Z0-9._-]+)\s+from", full_log)
        if ssh_match: return ssh_match.group(1)
        session_match = re.search(r"session\s+opened\s+for\s+user\s+([a-zA-Z0-9._-]+)", full_log)
        if session_match: return session_match.group(1)
    return "unknown"

def get_local_geoip(ip):
    """Versione atomica anti-crash v3.5"""
    if is_private_ip(ip):
        return "🏠 Local"
        
    for path in POSSIBLE_DB_PATHS:
        if os.path.exists(path):
            try:
                # Il blocco 'with' impedisce il NameError su 'reader'
                with geoip2.database.Reader(path) as reader:
                    res = reader.country(ip)
                    iso = res.country.iso_code
                    if iso:
                        flag = "".join(chr(127397 + ord(c)) for c in iso.upper())
                        return f"{flag} {res.country.name}"
                    return f"🌍 {res.country.name}"
            except Exception as e:
                logging.debug(f"GeoIP failure on {path}: {e}")
                continue 
                
    return "🏳️ Unknown"

def calculate_risk_score(bytes_sent, is_internal_dst, country_info, ssh_status, is_admin=False, protos=None, host_tags=None):
    """
    SOC Risk Engine v6.2.0 - Role-Aware Lateral Movement Detection
    """
    if is_admin: return 0
    
    score = 0
    mb_sent = bytes_sent / (1024 * 1024)
    protos_str = str(protos).upper() if protos else ""
    # Normalizziamo i tag in maiuscolo per evitare errori di matching
    tags = [t.upper() for t in host_tags] if host_tags else []

    # --- 1. ESFILTRAZIONE ESTERNA ---
    if not is_internal_dst:
        if mb_sent > 150: score += 60
        elif mb_sent > 50: score += 35
        if country_info and all(x not in country_info for x in ["ITALY", "UNITED STATES"]):
            score += 25

    # --- 2. MOVIMENTO LATERALE (Interno -> Interno) ---
    if is_internal_dst:
        # Definizione dei ruoli infrastrutturali (Whitelist dinamica)
        is_infrastructure = any(t in tags for t in ["INFRA-CORE", "DOCKER", "STORAGE"])
        
        # Moltiplicatore: 0.2 per i server (abbassa il rischio), 1.0 per gli altri (piena allerta)
        sensitivity = 0.2 if is_infrastructure else 1.0

        # Rilevamento Protocolli Critici con pesi adattivi
        if "SMB" in protos_str or "P:445" in protos_str:
            score += (50 * sensitivity)
        if "RDP" in protos_str or "P:3389" in protos_str:
            score += (40 * sensitivity)
        if "RPC" in protos_str or "P:135" in protos_str:
            score += (30 * sensitivity)

        # Se NON è infrastruttura e invia molti dati internamente (Data Staging sospetto)
        if not is_infrastructure and mb_sent > 300:
            score += 30
        # Per i server, alziamo la soglia di staging a 1GB
        elif is_infrastructure and mb_sent > 1024:
            score += 15

    # --- 3. LOGICA SSH (Legacy support) ---
    if ssh_status == "attempt":
        score += 40
    elif ssh_status == "success":
        if not is_internal_dst and mb_sent > 20: score += 50
        if is_internal_dst and mb_sent > 100: score += 20

    return min(int(score), 100)

def map_internal_relations(events):
    # Struttura dati arricchita (mantiene la tua logica + flag internet)
    graph = defaultdict(lambda: defaultdict(lambda: {
        "protos": set(), 
        "bytes": 0, 
        "ssh_status": None, 
        "ssh_user": None, 
        "is_admin": False, 
        "hostname": None,
        "is_external": False  # <-- NUOVO
    }))

    def resolve_name(ip):
        try: return socket.gethostbyaddr(ip)[0].split('.')[0].upper()
        except: return None

    # 1. Mappatura preventiva SSH da Wazuh (Tua logica originale)
    ssh_info_map = {}
    for e in events:
        wazuh_alerts = e.get("wazuh", [])
        for alert in wazuh_alerts:
            rule_id = int(alert.get("rule", {}).get("id", 0))
            src = alert.get("srcip")
            dst = alert.get("dstip") or alert.get("agent", {}).get("ip")
            full_log = alert.get("full_log", "").lower()
            user = get_user_from_alert(alert) # Assicurati che questa funzione sia definita
            if src and dst and "ssh" in full_log:
                status = "success" if rule_id in WAZUH_SUCCESS_IDS else "attempt"
                ssh_info_map[(src, dst)] = (status, user)

    # 2. Processamento flussi (Logica Ibrida)
    for e in events:
        for ev in e.get("raw", []):
            src, dst = ev.get("src_ip"), ev.get("dest_ip")
            if not src or not dst or src == dst: continue
            
            # DETERMINA SE DESTINAZIONE È ESTERNA
            # Se NON è privata, la mappiamo come 'EXTERNAL'
            is_ext = not is_private_ip(dst) # Assicurati che is_private_ip sia importata/definita

            proto = str(ev.get("app_proto") or ev.get("event_type") or f"P:{ev.get('dest_port')}").upper()
            vol = (ev.get("flow", {}).get("bytes_toserver") or 0) + (ev.get("flow", {}).get("bytes_toclient") or 0)
            
            rel = graph[src][dst]
            rel["is_external"] = is_ext
            rel["protos"].add(proto)
            rel["bytes"] += vol
            rel["is_admin"] = src in ADMIN_IPS
            
            # Risoluzione nome solo per interni, per non rallentare
            if not is_ext and not rel["hostname"]: 
                rel["hostname"] = resolve_name(dst)
            
            # Logica SSH (Tua originale)
            if ev.get('dest_port') == 22 or "SSH" in proto:
                status, user = ssh_info_map.get((src, dst), ("attempt", "unknown"))
                if rel["ssh_status"] != "success":
                    rel["ssh_status"], rel["ssh_user"] = status, user

    return graph

def check_reputation_candidate(ip, bytes_val, ssh_status):
    """
    Analizza se un IP è un buon candidato per la Whitelist.
    """
    if is_private_ip(ip) and ip in ADMIN_IPS:
        return False
        
    stats = REPUTATION_TRACKER[ip]
    stats["hits"] += 1
    if ssh_status == "attempt":
        stats["errors"] += 1
    
    # Condizioni per il suggerimento:
    # - Almeno 10 occorrenze di traffico
    # - Zero errori SSH o tentativi falliti
    if stats["hits"] >= 10 and stats["errors"] == 0:
        return True
    return False

import ipaddress

def get_asn_info(ip):
    """
    [NEW] Identifica il proprietario dell'IP (ISP/Cloud) per eliminare i 'None'.
    """
    if is_private_ip(ip):
        return "Internal"
    
    raw_info = get_local_geoip(ip)
    if isinstance(raw_info, tuple) and len(raw_info) > 1:
        return str(raw_info[1])
    
    # Riconoscimento rapido range comuni (Cloud Awareness)
    ip_s = str(ip)
    if ip_s.startswith(("104.", "172.64.", "172.67.")): return "Cloudflare"
    if ip_s.startswith(("142.", "172.217.", "216.58.")): return "Google"
    if ip_s.startswith(("34.", "52.", "44.", "3.82.")): return "AWS / Amazon"
    if ip_s.startswith(("23.", "184.")): return "Akamai/CDN"
    
    return "Global Cloud"

def format_internal_report(graph, args=""):
    """
    [V9.2.1] GLOBAL ADJACENCY MAP - Anti-Flood Edition.
    Aggrega sia le destinazioni esterne che le sorgenti esterne (Inbound Cluster).
    """
    from collections import defaultdict

    # --- LOGICA PARSER ARGOMENTI ---
    mode = "GLOBAL"
    target_filter = ""
    clean_args = args.lower().strip()
    if "external" in clean_args: mode = "EXTERNAL"
    elif "internal" in clean_args: mode = "INTERNAL"
    target_filter = args.replace("external", "").replace("internal", "").strip().lower()

    report = f"🌐 **NETWORK ADJACENCY MAP (V9.2.1 - {mode})**\n──────────────────────────────\n"

    stats = {"dns": 0, "tls": 0, "quic": 0, "total": 0}
    whitelist_suggestions = []
    
    # Per l'aggregazione delle sorgenti esterne (Inbound)
    final_sources = {}
    external_src_clusters = defaultdict(lambda: {"mb": 0, "targets": set(), "protos": set()})

    def clean_str(val):
        if not val or val in ["None", "NoneType"]: return "Unknown"
        if isinstance(val, tuple): return str(val[0]) if len(val) > 0 else "Unknown"
        return str(val)

    def is_ipv6_noise(ip):
        ip_s = str(ip).lower()
        return ip_s.startswith("ff02") or ip_s.startswith("fe80")

    # --- FASE 1: PRE-FILTRAGGIO E AGGREGAZIONE SORGENTI ---
    for src, destinations in graph.items():
        is_src_ext = not is_private_ip(src)
        
        # Se la sorgente è esterna e non stiamo filtrando per un IP specifico, aggreghiamo
        if is_src_ext and mode != "INTERNAL" and not target_filter:
            asn = get_asn_info(src)
            if asn not in ["Unknown"]:
                for dst, data in destinations.items():
                    mb = data['bytes'] / (1024 * 1024)
                    dst_label = clean_str(data.get('hostname') or get_friendly_name(dst))
                    external_src_clusters[asn]["mb"] += mb
                    external_src_clusters[asn]["targets"].add(dst_label)
                    for p in data['protos']: 
                        external_src_clusters[asn]["protos"].add(clean_str(p).upper())
                continue # Salta l'inserimento in final_sources per evitare duplicati

        final_sources[src] = destinations

    # --- FASE 2: LOOP SORGENTI (PRIVATE O SINGOLE) ---
    for src in sorted(final_sources.keys()):
        src_label_raw = clean_str(get_friendly_name(src))
        src_str = str(src).lower()
        source_matches_target = target_filter and (target_filter in src_str or target_filter in src_label_raw.lower())

        if is_ipv6_noise(src):
            src_label = "🌐 IPv6 Network Discovery"
        else:
            src_label = src_label_raw
            if not is_private_ip(src) and src_label == str(src):
                asn = get_asn_info(src)
                src_label = f"{asn} ({src})"

        entries = []
        external_groups = {}

        sorted_destinations = sorted(
            final_sources[src].items(),
            key=lambda x: (not x[1].get('is_external', False), x[0])
        )

        for dst, data in sorted_destinations:
            is_ext = bool(data.get('is_external', False))
            dst_label_raw = clean_str(data.get('hostname') or get_friendly_name(dst))
            dst_str = str(dst).lower()

            if mode == "EXTERNAL" and not is_ext: continue
            if mode == "INTERNAL" and is_ext: continue

            if target_filter and not source_matches_target:
                if target_filter not in dst_str and target_filter not in dst_label_raw.lower():
                    continue

            if is_ipv6_noise(dst) and data['bytes'] < 100000: continue

            mb = data['bytes'] / (1024 * 1024)
            protos_list = [clean_str(p).upper() for p in data['protos']]
            protos_str = ", ".join(protos_list)

            stats["total"] += 1
            if "DNS" in protos_str: stats["dns"] += 1
            if "TLS" in protos_str: stats["tls"] += 1
            if "QUIC" in protos_str: stats["quic"] += 1

            # Aggregazione Destinazioni Esterne
            if is_ext and mode != "INTERNAL" and not target_filter:
                asn = get_asn_info(dst)
                if asn not in ["Unknown"]:
                    if asn not in external_groups:
                        external_groups[asn] = {'mb': 0, 'ips': set(), 'protos': set()}
                    external_groups[asn]['mb'] += mb
                    external_groups[asn]['ips'].add(dst)
                    for p in protos_list: external_groups[asn]['protos'].add(p)
                    continue

            # --- RECUPERO METADATI SORGENTE ---
            src_info = {}
            host_tags = src_info.get('tags', [])
            is_admin_host = src in ADMIN_IPS or src_info.get('is_admin', False)

            # --- CALCOLO RISCHIO v6.2.0 (Role-Aware) ---
            risk = calculate_risk_score(
                bytes_sent=data['bytes'], 
                is_internal_dst=not is_ext, 
                country_info="", 
                ssh_status=data['ssh_status'], 
                is_admin=is_admin_host, 
                protos=data['protos'],
                host_tags=host_tags
            )
            
            risk_icon = "🟢" if risk < 30 else "🟡" if risk < 70 else "🔴"

            # --- LOGICA DI FILTRO E AGGIUNTA ENTRY ---
            if not is_ext and check_reputation_candidate(dst, data['bytes'], data['ssh_status']):
                if dst not in whitelist_suggestions and dst not in ADMIN_IPS:
                    whitelist_suggestions.append(dst)

            # Salta le entry irrilevanti e sicure
            if mb < 0.001 and not data['ssh_status'] and risk < 30: continue

            ssh_label = f"🛡️ **[SSH: {clean_str(data.get('ssh_user') or 'unknown')}]** " if data['ssh_status'] else ""
            rel_icon = "🌍" if is_ext else "🏠"
            entries.append(f"  ├─→ {rel_icon} `{dst_label_raw}` {risk_icon} ({mb:.2f}MB)\n  │    └ {ssh_label}{protos_str}")

        for asn, group in external_groups.items():
            count = len(group['ips'])
            p_summary = ", ".join(list(group['protos'])[:4])
            entries.append(f"  ├─→ ☁️ **{asn} Cluster** ({count} nodi) 🟢 ({group['mb']:.2f}MB)\n  │    └ Protos: [{p_summary}]")

        if entries:
            report += f"🖥️ **Host: {src_label}**\n" + "\n".join(entries) + "\n\n"

    # --- FASE 3: STAMPA CLUSTER SORGENTI ESTERNE (INBOUND) ---
    if external_src_clusters:
        report += "☁️ **EXTERNAL SOURCE CLUSTERS (Inbound Traffic)**\n"
        for asn, data in external_src_clusters.items():
            targets_str = ", ".join(list(data["targets"])[:3])
            protos_str = ", ".join(list(data["protos"])[:4])
            report += f"  ├─→ 🌍 **{asn}** ({data['mb']:.2f}MB)\n"
            report += f"  │    └ Targets: [{targets_str}] | Protos: [{protos_str}]\n"
        report += "\n"

    if whitelist_suggestions:
        report += "💡 **WHITELIST PROPOSALS**\n"
        for candidate in whitelist_suggestions:
            report += f"• `{clean_str(get_friendly_name(candidate))}` ({candidate}) stabile. /whitelist\n"
        report += "\n"

    dns_r = (stats["dns"] / stats["total"] * 100) if stats["total"] > 0 else 0
    tls_r = (stats["tls"] / stats["total"] * 100) if stats["total"] > 0 else 0
    report += f"📖 **NETWORK NARRATIVE**\n📊 RATIOS: DNS {dns_r:.1f}% | TLS {tls_r:.1f}% | Total Dest: {stats['total']}\n"

    if stats["total"] > 0:
        try:
            # Calcoliamo i ratio qui per passarli già pronti all'IA
            dns_pc = round((stats["dns"] / stats["total"]) * 100, 1)
            tls_pc = round((stats["tls"] / stats["total"]) * 100, 1)
            
            # Prepariamo il payload piatto per il narrative_engine
            ai_payload = {
                "stats": stats, 
                "dns_ratio": dns_pc, 
                "tls_ratio": tls_pc,
                "total_events": stats["total"],
                "events_count": len(graph), 
                "mode": mode
            }
            
            ai_response = generate_narrative("GLOBAL_ADJACENCY_MAP", [ai_payload])
            report += clean_str(ai_response)
        except Exception as e:
            report += f"• Analisi IA non disponibile: {str(e)}"

    return report
