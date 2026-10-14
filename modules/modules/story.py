import datetime
from collections import Counter
from modules.intelligence import load_events
from modules.mitre import map_mitre
from modules.pcap_tools import extract_packets_from_eve
from modules.wazuh_client import get_agent_for_ip
from modules.risk_score import calculate_risk  # Assicurati che esista nel tree

# ---------------------------------------------------------
# Signature & Protocol cleaning
# ---------------------------------------------------------
def clean_signature(e):
    sig = e.get("signature")
    if sig:
        sig = str(sig)
        if sig.startswith("SURICATA "):
            sig = sig.replace("SURICATA ", "", 1)
        return sig

    # --- PROTOCOL SOLVER ---
    if e.get("event_type") == "dns":
        dns = e.get("dns", {})
        query = dns.get("rrname", "unknown query")
        return f"DNS Query ({query})"

    if e.get("event_type") == "tls":
        tls = e.get("tls", {})
        sni = tls.get("sni", "encrypted session")
        return f"TLS Session ({sni})"

    if e.get("event_type") == "http":
        http = e.get("http", {})
        host = http.get("hostname", "web request")
        return f"HTTP Request ({host})"

    return "NETWORK FLOW"

# ---------------------------------------------------------
# NARRATIVE ENGINE (Versione CATTIVA)
# ---------------------------------------------------------
def generate_narrative(ip, events, agent, dominant, risk_data):
    count = len(events)
    host_name = agent['name'] if agent else ip
    score = risk_data.get('score', 0)
    level = risk_data.get('level', 'INFO')
    
    # Segmento Identità e Pericolo
    if score > 75:
        intro = f"🚨 **HOST ALTAMENTE COMPROMESSO:** `{host_name}` mostra indicatori critici. "
    elif score > 40:
        intro = f"⚠️ **ANOMALIA RILEVATA:** `{host_name}` presenta un profilo di rischio instabile. "
    else:
        intro = f"🛡️ **VALUTAZIONE:** `{host_name}` mantiene un profilo sotto soglia, ma con volumi sospetti. "

    # Analisi Comportamentale
    if count > 50000:
        behavior = f"L'enorme volume di eventi ({count}) indica una saturazione o un'attività di scansione massiva. "
    else:
        behavior = f"Rilevati {count} eventi correlati. "

    # Analisi Specifica su Signature Dominante
    if "STREAM" in dominant:
        context = f"La dominance di `{dominant}` suggerisce tentativi di TCP Hijacking o instabilità dello stack dovuta a tool di sniffing/scanning."
    elif "QUIC" in dominant or "TLS" in dominant:
        context = f"L'uso intensivo di `{dominant}` indica traffico cifrato persistente, spesso usato per mascherare esfiltrazione dati o C2 beaconing."
    else:
        context = f"L'attività prevalente è `{dominant}`."
    if "ddns.net" in str(events).lower():
        context += " Rilevato traffico sospetto verso domini Dynamic DNS (DynDNS), tipico indicatore di Beaconing C2."
    # Verdetto SOC
    verdict = f"\n\n💀 **VERDETTO:** Rischio liv. `{level}` ({score}/100). "
    if "failed decrypt" in dominant.lower() or "STREAM" in dominant:
        verdict += "Il traffico indica una probabile interferenza attiva sulla rete o l'uso di protocolli per bypassare la DPI."
    else:
        verdict += "Monitoraggio richiesto. Possibile attività di reconnaissance in corso."

    return intro + behavior + context + verdict

# ---------------------------------------------------------
# Story Mode principale
# ---------------------------------------------------------
def cmd_story(ip):
    events = load_events(ip_filter=ip)

    if not events:
        return f"❌ Nessun evento trovato per `{ip}`."

    # 1. Recupero dati Agent Wazuh e Risk Score
    agent = get_agent_for_ip(ip)
    risk_data = calculate_risk(ip)
    
    host_title = f"{agent['name']} ({ip})" if agent else ip

    # PCAP availability
    packets = extract_packets_from_eve(ip)
    has_pcap = len(packets) > 0

    msg = []
    msg.append(f"🧵 **REPORT INVESTIGATIVO — {host_title}**\n")

    # ---------------------------------------------------------
    # Executive Summary
    # ---------------------------------------------------------
    msg.append("📌 **Stato dell'Asset**")
    if agent:
        status_icon = "🟢" if agent['status'] == 'active' else "🔴"
        msg.append(f"- **Agent:** `{agent['name']}` | **OS:** `{agent['os']}`")
        msg.append(f"- **Status:** {status_icon} `{agent['status']}`")
    
    color_risk = "🔴" if risk_data['score'] > 70 else "🟡" if risk_data['score'] > 40 else "🟢"
    msg.append(f"- **Risk Score:** {color_risk} **{risk_data['score']}/100** ({risk_data['level']})")
    msg.append(f"- **Eventi Totali:** {len(events)}")

    # Calcolo signature dominante
    sigs = Counter(clean_signature(e) for e in events)
    dominant = sigs.most_common(1)[0][0]
    msg.append(f"- **Attività Dominante:** `{dominant}`")
    msg.append("")

    # ---------------------------------------------------------
    # NARRATIVA (La nuova sezione)
    # ---------------------------------------------------------
    msg.append("📖 **Analisi Comportamentale (Narrativa)**")
    msg.append(generate_narrative(ip, events, agent, dominant, risk_data))
    msg.append("")

    # ---------------------------------------------------------
    # MITRE Summary
    # ---------------------------------------------------------
    msg.append("🧩 **TTP Mitre Attive**")
    mitre_map = classify_mitre(events)
    if mitre_map:
        for tech, count in mitre_map.most_common(5):
            msg.append(f"- `{tech}` → {count} eventi")
    else:
        msg.append("_Nessun pattern MITRE esplicito rilevato._")
    msg.append("")

    # ---------------------------------------------------------
    # Timeline
    # ---------------------------------------------------------
    msg.append("⏱️ **Timeline Critica**")
    msg.append(build_story_timeline(events, has_pcap))
    msg.append("")

    # ---------------------------------------------------------
    # PCAP availability
    # ---------------------------------------------------------
    if has_pcap:
        msg.append(f"📦 **Forensics:** PCAP disponibile (`/pcap {ip}`)")
    else:
        msg.append("📦 Nessun PCAP disponibile.")

    msg.append("")
    return "\n".join(msg)


# ---------------------------------------------------------
# MITRE classification
# ---------------------------------------------------------
def classify_mitre(events):
    hits = []
    for e in events:
        sig = e.get("signature")
        if not sig:
            continue
        mapped = map_mitre(sig)
        if mapped != "N/A":
            hits.append(mapped)
    return Counter(hits)


# ---------------------------------------------------------
# Timeline arricchita
# ---------------------------------------------------------
def build_story_timeline(events, has_pcap):
    cleaned = []
    for e in events:
        ts = e.get("timestamp")
        if not ts: continue
        try:
            if isinstance(ts, datetime.datetime):
                ts_obj = ts
            else:
                ts_str_raw = str(ts).replace("Z", "+00:00")
                ts_obj = datetime.datetime.fromisoformat(ts_str_raw)
            ts_display = ts_obj.strftime("%Y-%m-%d %H:%M:%S")
            cleaned.append((ts_obj, ts_display, e))
        except Exception: continue

    if not cleaned: return "Nessun dato temporale disponibile."

    cleaned.sort(key=lambda x: x[0])
    main_events = cleaned[-10:]

    lines = []
    for ts_obj, ts_str, e in main_events:
        sig = clean_signature(e)
        src = e.get("src_ip") or "N/A"
        dst = e.get("dest_ip") or "N/A"
        pcap_icon = "📦" if has_pcap else ""
        event_id = e.get("_id") or e.get("event_id") or "N/A"
        id_tag = f"(id: {event_id})" if has_pcap else ""
        lines.append(f"- `{ts_str}` → **{sig}**\n  `{src}` → `{dst}` {pcap_icon} {id_tag}")

    return "\n".join(lines)
