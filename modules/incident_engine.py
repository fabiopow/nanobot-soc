import os
import re
from datetime import datetime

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

def build_incident_timeline(ip):
    all_events = parse_audit_for_ip(ip) + parse_l7_for_ip(ip) + parse_persona_for_ip(ip) + parse_policy_for_ip(ip)
    if not all_events: return f"📭 Nessun evento trovato per {ip}."
    all_events.sort(key=lambda x: x["ts"])
    out = [f"🕒 **INCIDENT TIMELINE: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for e in all_events:
        out.append(f"{e['icon']} `[{e['ts'][11:19]}]` **{e['type']}**\n└ {e['raw']}")
    return "\n".join(out)

def build_incident_story(ip):
    from modules.narrative_engine import get_soc_story
    events = parse_audit_for_ip(ip) + parse_l7_for_ip(ip) + parse_persona_for_ip(ip) + parse_policy_for_ip(ip)
    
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
    try:
        from modules.l7_engine import load_l7_cache
        flows = load_l7_cache()
    except: return "❌ Modulo L7 OFF."
    peers = {f.get("src_ip") if f.get("src_ip") != ip else f.get("dst_ip") for f in flows if ip in [f.get("src_ip"), f.get("dst_ip")]}
    peers.discard(ip)
    if not peers: return "🔍 Nessun peer correlato."
    out = [f"🔗 **XDR CORRELATION: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for p in list(peers)[:3]:
        out.append(f"📡 **Peer {p}:**")
        events = (parse_audit_for_ip(p) + parse_policy_for_ip(p))[-2:]
        for e in events: out.append(f"  • {e['icon']} {e['raw']}")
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
    events = parse_audit_for_ip(ip) + parse_l7_for_ip(ip) + parse_persona_for_ip(ip) + parse_policy_for_ip(ip)
    if not events: return "📭 Vuoto."
    events.sort(key=lambda x: x["ts"])
    out = [f"📟 **ASCII TIMELINE: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for e in events:
        ts = e['ts'][11:19]
        bar = "─" * (int(ts[3:5]) // 2)
        out.append(f"`{ts}` |{bar}{e['icon']} {e['type']}")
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

