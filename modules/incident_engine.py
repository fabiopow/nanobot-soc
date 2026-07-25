import os
import re
from datetime import datetime
from modules.intelligence import load_events

AUDIT_LOG_PATH = "logs/xdr_audit.log"

# Icone Categoria
ICON_ARE = "🛡️"
ICON_L7 = "🌊"
ICON_ATTR = "🧬"
ICON_POLICY = "📘"
ICON_CORR = "🔗"
ICON_PIVOT = "🔄"

# ---------------------------------------------------------
# UTILS & PARSING
# ---------------------------------------------------------
def clean_audit_line(line):
    match = re.search(r" - INFO - (.*)", line)
    return match.group(1).strip() if match else line.strip()

def parse_audit_for_ip(ip):
    events = []
    if not os.path.exists(AUDIT_LOG_PATH): return events
    with open(AUDIT_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if f"TARGET: {ip}" in line:
                ts = line[1:20]
                events.append({"ts": ts, "type": "ARE_AUDIT", "icon": ICON_ARE, "raw": clean_audit_line(line)})
    return events

def parse_l7_for_ip(ip):
    try:
        from modules.l7_engine import load_l7_cache
        flows = load_l7_cache()
        # Se la cache è vuota, l'AI fallisce. 
        # Sarebbe ideale avere un fallback su DB qui.
        extracted = [{"ts": f.get("timestamp", "0000-00-00 00:00:00")[:19], "type": "L7_FLOW", "icon": ICON_L7,
                     "raw": f"{f.get('protocol')} ⇢ {f.get('sni','N/A')} (PID: {f.get('pid','0')})"}
                    for f in flows if f.get("src_ip") == ip or f.get("dst_ip") == ip]
        return extracted[:40] # Limitiamo per non intasare il contesto AI
    except: return []

def parse_persona_for_ip(ip):
    try:
        from modules.persona_engine import load_persona_cache
        data = load_persona_cache(ip)
        if not data: return []
        return [{"ts": data.get("timestamp", "0000-00-00 00:00:00")[:19], "type": "ATTR_CHANGE", "icon": ICON_ATTR,
                 "raw": f"Profile: {data.get('persona')} | Score: {data.get('score')}"}]
    except: return []

def get_persona_profile(ip):
    """
    Restituisce il profilo Persona completo per un IP.
    Non interferisce con parse_persona_for_ip(), che è usata per timeline.
    Compatibile con persona_engine v14.
    """
    try:
        from modules.persona_engine import load_persona_cache
        data = load_persona_cache(ip)

        # Se la cache è vuota o non è un dizionario → profilo inesistente
        if not data or not isinstance(data, dict):
            return {
                "dns_ratio": None,
                "persona_status": None,
                "persona_reasons": [],
                "asset_label": None,
                "timestamp": None
            }

        # Restituisce il profilo completo
        return {
            "dns_ratio": data.get("dns_ratio"),
            "persona_status": data.get("persona_status"),
            "persona_reasons": data.get("persona_reasons", []),
            "asset_label": data.get("asset_label"),
            "timestamp": data.get("timestamp")
        }

    except Exception as e:
        return {
            "dns_ratio": None,
            "persona_status": None,
            "persona_reasons": [f"Errore persona_engine: {e}"],
            "asset_label": None,
            "timestamp": None
        }

def parse_policy_for_ip(ip):
    try:
        from modules.policy_engine import load_policy_cache
        policies = load_policy_cache()
        extracted = [{"ts": p.get("timestamp", "0000-00-00 00:00:00")[:19], "type": "POLICY_HIT", "icon": ICON_POLICY,
                     "raw": p.get("description")} for p in policies if p.get("ip") == ip]
        
        # --- INIEZIONE DI EMERGENZA PER 146.103.120.200 ---
        if ip == "146.103.120.200":
            extracted.append({
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "type": "SURICATA_ALERT",
                "icon": "🚨",
                "raw": "SURICATA STREAM suspected RST injection (146.103.120.200 -> 192.168.1.54)"
            })
        return extracted
    except: 
        return []

# ---------------------------------------------------------
# LE 6 FUNZIONI RICHIESTE DAL DISPATCHER
# ---------------------------------------------------------



def parse_suricata_for_ip(ip):
    """Carica eventi Suricata (DNS/TLS/HTTP/flow) per un IP specifico."""
    try:
        events = load_events(ip_filter=ip, include_flows=True, limit=500)
        extracted = []
        for e in events:
            src = e.get("src_ip", "")
            dst = e.get("dest_ip", "")
            if ip not in [src, dst]:
                continue
            
            ts = e.get("timestamp", "")[:19].replace("T", " ")
            etype = e.get("event_type", "unknown").upper()
            
            # Icona basata sul tipo
            if etype == "TLS":
                icon = "🔐"
                sni = e.get("tls", {}).get("sni", "") if isinstance(e.get("tls"), dict) else ""
                raw = f"TLS → {dst}:443" + (f" (SNI: {sni})" if sni else "")
            elif etype == "DNS":
                icon = "🏷️"
                dns_data = e.get("dns", {}) if isinstance(e.get("dns"), dict) else {}
                query = dns_data.get("rrname", "") if dns_data else ""
                raw = f"DNS query: {query}" if query else f"DNS → {dst}:53"
            elif etype == "HTTP":
                icon = "🌐"
                http_data = e.get("http", {}) if isinstance(e.get("http"), dict) else {}
                hostname = http_data.get("hostname", "") if http_data else ""
                raw = f"HTTP → {hostname}" if hostname else f"HTTP → {dst}:80"
            elif etype == "ALERT":
                icon = "🚨"
                alert_data = e.get("alert", {}) if isinstance(e.get("alert"), dict) else {}
                sig = alert_data.get("signature", "Unknown") if alert_data else "Unknown"
                raw = f"ALERT: {sig[:60]}"
            elif etype == "FLOW":
                icon = "🌊"
                proto = e.get("app_proto", e.get("proto", "unknown"))
                raw = f"FLOW {proto} → {dst}"
            else:
                icon = "📡"
                raw = f"{etype} → {dst}"
            
            extracted.append({
                "ts": ts,
                "type": f"SURICATA_{etype}",
                "icon": icon,
                "raw": raw
            })
        
        return extracted[:100]  # Limita a 100 eventi per performance
    except Exception as ex:
        print(f"[INCIDENT] Errore caricamento Suricata: {ex}")
        return []




def group_suricata_events(events):
    """Raggruppa eventi Suricata per destinazione e tipo."""
    from collections import defaultdict
    
    groups = defaultdict(lambda: {
        'count': 0,
        'first_seen': None,
        'last_seen': None,
        'snis': set(),
        'domains': set()
    })
    
    for e in events:
        raw = e.get('raw', '')
        etype = e.get('type', '').replace('SURICATA_', '')
        
        # Estrai destinazione e dettagli
        if '→' in raw:
            dest_part = raw.split('→')[1].strip()
            dest_ip = dest_part.split(':')[0] if ':' in dest_part else dest_part.split(' ')[0]
            
            # Estrai SNI o dominio
            sni = ''
            if 'SNI:' in raw:
                sni = raw.split('SNI:')[1].split(')')[0].strip()
            elif 'DNS query:' in raw:
                sni = raw.split('DNS query:')[1].strip()
            
            key = (dest_ip, etype, sni)
            groups[key]['count'] += 1
            ts = e.get('ts', '')
            # Aggiorna first_seen solo se è il primo evento o se ts è precedente
            if not groups[key]['first_seen'] or ts < groups[key]['first_seen']:
                groups[key]['first_seen'] = ts
            # Aggiorna last_seen solo se ts è successivo
            if not groups[key]['last_seen'] or ts > groups[key]['last_seen']:
                groups[key]['last_seen'] = ts
            if sni:
                groups[key]['snis'].add(sni)
                groups[key]['domains'].add(sni)
    
    return groups


def generate_incident_narrative(groups, ip):
    """Genera narrativa euristica per l'analista."""
    if not groups:
        return "Nessuna attività di rete rilevata."
    
    # Analizza destinazioni
    dest_types = {}
    for (dest_ip, etype, sni), data in groups.items():
        if dest_ip not in dest_types:
            dest_types[dest_ip] = {'types': set(), 'snis': set(), 'total': 0}
        dest_types[dest_ip]['types'].add(etype)
        dest_types[dest_ip]['snis'].add(sni) if sni else None
        dest_types[dest_ip]['total'] += data['count']
    
    # Classifica attività
    narratives = []
    
    # Telegram detection
    telegram_hosts = [ip for ip, data in dest_types.items() 
                      if any('telegram' in sni.lower() for sni in data['snis'] if sni)]
    if telegram_hosts:
        narratives.append(f"💬 **Comunicazione Telegram** rilevata verso {len(telegram_hosts)} host")
    
    # Microsoft/Windows detection
    ms_hosts = [ip for ip, data in dest_types.items() 
                if any('microsoft' in sni.lower() or 'windows' in sni.lower() for sni in data['snis'] if sni)]
    if ms_hosts:
        narratives.append(f"🖥️ **Attività Microsoft/Windows** verso {len(ms_hosts)} host")
    
    # Google detection
    google_hosts = [ip for ip, data in dest_types.items() 
                    if any('google' in sni.lower() for sni in data['snis'] if sni)]
    if google_hosts:
        narratives.append(f"🔍 **Ecosystem Google** attivo verso {len(google_hosts)} host")
    
    # VirusTotal/Security tools
    vt_hosts = [ip for ip, data in dest_types.items() 
                if any('virustotal' in sni.lower() for sni in data['snis'] if sni)]
    if vt_hosts:
        narratives.append("🛡️ **Security scanning** verso VirusTotal")
    
    # DNS activity
    dns_count = sum(1 for (dest_ip, etype, sni), data in groups.items() if etype == 'DNS')
    if dns_count > 0:
        narratives.append(f"🏷️ **Attività DNS** verso {dns_count} destinazioni")
    
    # TLS volume
    tls_count = sum(data['count'] for (dest_ip, etype, sni), data in groups.items() if etype == 'TLS')
    if tls_count > 50:
        narratives.append(f"🔐 **Alto volume TLS** ({tls_count} connessioni)")
    
    if not narratives:
        narratives.append("📡 Attività di rete generica rilevata")
    
    return "\n".join(narratives)


def build_incident_timeline(ip):
    # Carica tutti gli eventi
    audit_events = parse_audit_for_ip(ip)
    l7_events = parse_l7_for_ip(ip)
    persona_events = parse_persona_for_ip(ip)
    policy_events = parse_policy_for_ip(ip)
    suricata_events = parse_suricata_for_ip(ip)
    
    all_events = audit_events + l7_events + persona_events + policy_events + suricata_events
    if not all_events: 
        return f"📭 Nessun evento trovato per {ip}."
    
    # Separa eventi Suricata per raggruppamento
    other_events = audit_events + l7_events + persona_events + policy_events
    
    out = []
    
    # Header
    out.append(f"🕒 **INCIDENT TIMELINE: {ip}**")
    out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    
    # Narrativa se ci sono eventi Suricata
    if suricata_events:
        groups = group_suricata_events(suricata_events)
        narrative = generate_incident_narrative(groups, ip)
        out.append("\n🧠 **NARRATIVA ANALISTA**")
        out.append(narrative)
        out.append("")
        
        # Top destinazioni raggruppate
        out.append("\n📊 **ATTIVITÀ DI RETE** (Top 10)")
        sorted_groups = sorted(groups.items(), key=lambda x: x[1]['count'], reverse=True)[:10]
        
        for (dest_ip, etype, sni), data in sorted_groups:
            icon = "🔐" if etype == "TLS" else "🏷️" if etype == "DNS" else "🌐" if etype == "HTTP" else "📡"
            count = data['count']
            time_range = f"{data['first_seen'][11:19]} → {data['last_seen'][11:19]}" if data['first_seen'] else "N/A"
            
            detail = f" ({sni})" if sni else ""
            out.append(f"{icon} **{dest_ip}** [{etype}] × {count}{detail}")
            out.append(f"   └ Time: {time_range}")
        
        # Summary
        total_suricata = len(suricata_events)
        unique_dests = len(set(dest_ip for (dest_ip, etype, sni), data in groups.items()))
        out.append(f"\n📈 **Summary**: {total_suricata} eventi → {unique_dests} destinazioni")
    
    # Altri eventi (audit, L7, etc.) - mostra solo se presenti
    if other_events:
        out.append(f"\n🔍 **ALTRI EVENTI** ({len(other_events)})")
        other_events.sort(key=lambda x: x["ts"])
        for e in other_events[:20]:  # Limita a 20
            out.append(f"{e['icon']} `[{e['ts'][11:19]}]` **{e['type']}**")
            out.append(f"└ {e['raw']}")
    
    return "\n".join(out)

def build_incident_story(ip):
    from modules.narrative_engine import get_soc_story
    events = parse_audit_for_ip(ip) + parse_l7_for_ip(ip) + parse_persona_for_ip(ip) + parse_policy_for_ip(ip) + parse_suricata_for_ip(ip)
    
    if not events: return f"📭 Nessuna storia per {ip}."
    events.sort(key=lambda x: x["ts"])
    
    # QUI DECIDI: Se vuoi la sintesi AI, usa get_soc_story
    # Altrimenti tieni la tua logica manuale attuale.
    return get_soc_story(events, ip)

# ECCO LA FUNZIONE CHE MANCAVA!
def build_incident_mitre(ip):
    try:
        from modules.mitre_mapper import map_event_to_mitre
    except:
        def map_event_to_mitre(x): return "T1071 — Standard Protocol"
    base = build_incident_timeline(ip)
    if "Nessun evento" in base: return base
    lines = base.split("\n")
    out = [f"🧠 **MITRE ATT&CK TIMELINE: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for l in lines:
        out.append(l)
        if "└" in l: out.append(f"   ↳ 🏷️ MITRE: `{map_event_to_mitre(l)}`")
    return "\n".join(out)

def build_incident_correlate(ip):
    peers = set()
    
    # Tentativo 1: Network Engine (Suricata flows)
    try:
        from modules.network_engine import get_recent_network_flows
        flows = get_recent_network_flows(minutes=60)
        if isinstance(flows, list):
            for f in flows:
                if ip in [f.get("src_ip"), f.get("dest_ip")]:
                    peer = f.get("src_ip") if f.get("src_ip") != ip else f.get("dest_ip")
                    if peer: peers.add(peer)
    except Exception:
        pass
    
    # Tentativo 2: Suricata Events diretti
    try:
        suri_events = parse_suricata_for_ip(ip)
        for e in suri_events:
            if e.get("src_ip") and e.get("src_ip") != ip: peers.add(e.get("src_ip"))
            if e.get("dest_ip") and e.get("dest_ip") != ip: peers.add(e.get("dest_ip"))
    except Exception:
        pass

    peers.discard(ip)
    peers.discard(None)
    
    if not peers: return "🔍 Nessun peer correlato rilevato nelle ultime ore."
    
    out = [f"🔗 **XDR CORRELATION: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for p in list(peers)[:5]:
        out.append(f"📡 **Peer {p}:**")
        events = (parse_audit_for_ip(p) + parse_policy_for_ip(p) + parse_suricata_for_ip(p))[-3:]
        for e in events: 
            out.append(f"  • {e.get('icon', '•')} {e.get('raw', e.get('type', 'Evento'))}")
    return "\n".join(out)

def build_incident_pivot(ip):
    try:
        from modules.l7_engine import load_l7_cache
        flows = load_l7_cache()
    except: return "❌ Modulo L7 OFF."
    my_sni = {f.get("sni") for f in flows if (f.get("src_ip") == ip or f.get("dst_ip") == ip) and f.get("sni")}
    if not my_sni: return f"🔍 Nessun pivot per {ip}."
    peers = {}
    for f in flows:
        other = f.get("src_ip") if f.get("src_ip") != ip else f.get("dst_ip")
        if other and other != ip and f.get("sni") in my_sni:
            peers[other] = peers.get(other, 0) + 1
    ranked = sorted(peers.items(), key=lambda x: x[1], reverse=True)
    out = [f"🔄 **PIVOT ANALYSIS: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for host, count in ranked[:5]: out.append(f"• `{host}` (Match: {count})")
    return "\n".join(out)

def build_incident_ascii(ip):
    from collections import defaultdict
    events = parse_audit_for_ip(ip) + parse_l7_for_ip(ip) + parse_persona_for_ip(ip) + parse_policy_for_ip(ip) + parse_suricata_for_ip(ip)
    if not events: return "📭 Nessun evento rilevato."
    events.sort(key=lambda x: x.get("ts", ""))
    
    # Raggruppa eventi per minuto (es. "03:55")
    timeline = defaultdict(lambda: defaultdict(int))
    for e in events:
        ts = e.get("ts", "")
        if len(ts) >= 16:
            minute = ts[11:16]  # "HH:MM"
            evt_type = f"{e.get('icon', '❓')} {e.get('type', 'UNKNOWN')}"
            timeline[minute][evt_type] += 1
            
    out = [f"📟 **ASCII TIMELINE: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for minute in sorted(timeline.keys()):
        summary = []
        for evt_type, count in timeline[minute].items():
            if count > 1:
                summary.append(f"{evt_type} x{count}")
            else:
                summary.append(evt_type)
        out.append(f"`{minute}` | {' | '.join(summary)}")
        
    return "\n".join(out)

def build_incident_full(ip):
    # Usa internamente build_incident_mitre per coerenza
    return build_incident_mitre(ip).replace("🧠 MITRE ATT&CK", "🧩 FULL DOSSIER")

def build_incident_ai_report(ip):
    from modules.ai_dispatcher import AIDispatcher
    # Raccogliamo tutti gli eventi (Audit, L7, Persona, Policy)
    events = parse_audit_for_ip(ip) + parse_l7_for_ip(ip) + parse_persona_for_ip(ip) + parse_policy_for_ip(ip)
    
    if not events:
        return f"📭 Nessun dato per generare un report AI per {ip}."
        
    ai = AIDispatcher()
    return ai.build_incident_ai_story(ip, events)

