# modules/campaign_story.py
# Campaign Story — versione SOC-grade ibrida

import os
import json
from collections import Counter
from ipaddress import ip_address, ip_network

from scapy.all import rdpcap, IP
from modules.geoip import geoip_lookup
from modules.asn import asn_lookup

from modules.intelligence import load_events
from modules.mitre import map_mitre
from modules.timelinew import build_timeline_wide
from modules.pcapgeo import pcap_info
from modules.campaigngraph_enrichment import (
    osint_enrich_ip,
    osint_badge,
    osint_color,
    internal_behavior_profile,
    internal_osint_badge,
    internal_osint_color,
    correlate_osint_mitre,
)

INTERNAL_NETWORKS = [
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
]


def is_internal_ip(ip: str) -> bool:
    try:
        return ip_address(ip) in INTERNAL_NETWORKS[2] or any(
            ip_address(ip) in net for net in INTERNAL_NETWORKS
        )
    except:
        return False


def build_campaign_story(ip: str) -> str:
    events = load_events()
    if not events:
        return "Nessun evento disponibile."

    # Filtra eventi relativi all'IP
    related = [ev for ev in events if ev.get("src_ip") == ip or ev.get("dest_ip") == ip]

    if not related:
        return f"Nessun evento trovato per {ip}"

    # OSINT
    raw_osint, norm_osint = osint_enrich_ip(ip)
    osint_profile = osint_badge(raw_osint, norm_osint)
    osint_color_icon = osint_color(raw_osint, norm_osint)

    # Profilazione interna
    profile = internal_behavior_profile(ip, related) if is_internal_ip(ip) else None
    internal_badge = internal_osint_badge(profile) if profile else None

    # ----------------------------------------------------
    # NORMALIZZAZIONE COLORI E BADGE (OSINT / INTERNAL)
    # ----------------------------------------------------
    color_map = {
        "green": "#00AA00",
        "yellow": "#E6B800",
        "orange": "#FF8800",
        "red": "#CC0000",
        "blue": "#0066CC",
        "grey": "#808080",
    }

    # Normalizza colore OSINT in base al profilo OSINT
    if isinstance(osint_profile, str):
        if "Basso" in osint_profile or "Low" in osint_profile:
            osint_color_icon = f"{color_map['green']} 🟢"
        elif "Moderato" in osint_profile or "Medium" in osint_profile:
            osint_color_icon = f"{color_map['yellow']} 🟡"
        elif "Alto" in osint_profile or "High" in osint_profile:
            osint_color_icon = f"{color_map['orange']} 🟠"
        elif "Critico" in osint_profile or "Critical" in osint_profile:
            osint_color_icon = f"{color_map['red']} 🔴"
        else:
            osint_color_icon = f"{color_map['grey']} ⚪"

    # Normalizza badge interno
    if internal_badge:
        if "Low" in internal_badge:
            internal_badge = f"{color_map['green']} 🟢 {internal_badge}"
        elif "Medium" in internal_badge:
            internal_badge = f"{color_map['yellow']} 🟡 {internal_badge}"
        elif "High" in internal_badge:
            internal_badge = f"{color_map['orange']} 🟠 {internal_badge}"
        elif "Critical" in internal_badge:
            internal_badge = f"{color_map['red']} 🔴 {internal_badge}"

    # MITRE
    mitre_hits = []
    for ev in related:
        sig = ev.get("signature") or ev.get("alert", {}).get("signature")
        if sig:
            mapped = map_mitre(sig)
            if mapped != "N/A":
                mitre_hits.append(mapped)

    osint_mitre = correlate_osint_mitre(ip, raw_osint, norm_osint, profile, related)
    mitre_all = list(set(mitre_hits + osint_mitre))

    # MITRE Risk Score
    mitre_score = 0
    for t in mitre_all:
        if "T1071" in t or "T1021" in t:
            mitre_score += 2
        else:
            mitre_score += 1

    # Traffic Intelligence
    proto_counter = Counter(ev.get("proto") for ev in related)
    dst_counter = Counter(ev.get("dest_ip") for ev in related if ev.get("dest_ip") != ip)
    sig_counter = Counter(
        ev.get("signature") or ev.get("alert", {}).get("signature") for ev in related
    )

    # Timeline
    timeline = build_timeline_wide(ip)

    # -------------------------
    # INIZIO COSTRUZIONE STORY
    # -------------------------
    lines = []
    lines.append(f"🛡 **Campaign Story — {ip}**\n")
    # ----------------------------------------------------
    # VISUAL CONSISTENCY & SECTION SEPARATORS
    # ----------------------------------------------------
    separator = "────────────────────────────────────────"
    lines.append(separator)

    # EXECUTIVE SUMMARY
    lines.append(separator)
    lines.append("📌 **Executive Summary**")
    lines.append("Sintesi ad alto livello dell’attività osservata sull’host analizzato:")
    lines.append("🔎 Panoramica iniziale dell'attività osservata:")
    lines.append(f"- Eventi correlati: **{len(related)}**")
    lines.append(
        f"- IP classificato come: **{'Interno' if is_internal_ip(ip) else 'Esterno'}**"
    )
    lines.append(f"- Profilo OSINT: {osint_profile}")
    if profile:
        lines.append(f"- Profilo interno: {internal_badge}")
    lines.append("")

    # OSINT SECTION
    lines.append(separator)
    lines.append("🌐 **OSINT Profile**")
    lines.append("Valutazione esterna basata su fonti OSINT e reputazione IP:")
    lines.append(f"- Badge: {osint_color_icon} {osint_profile.replace('🟢','').replace('🟡','').replace('🟠','').replace('🔴','').strip()}")
    lines.append(f"- Infrastruttura: `{norm_osint.get('infra', 'UNKNOWN')}`")
    lines.append(f"- Confidenza: `{norm_osint.get('confidence', 'N/A')}`")
    lines.append("")

    # INTERNAL PROFILE
    if profile:
        lines.append(separator)
        lines.append("🏠 **Internal Behavior Profile**")
        lines.append("Analisi comportamentale interna basata sul traffico locale e sulle anomalie rilevate:")
        lines.append(f"- Tipo host: **{profile.get('type', 'UNKNOWN')}**")
        if profile.get("anomalies"):
            lines.append(f"- Anomalie: {', '.join(profile['anomalies'])}")
        lines.append(f"- Rischio interno: **{profile.get('risk', 'N/A')}**")
        lines.append("")

    # MITRE SECTION
    lines.append(separator)
    lines.append("🧩 **MITRE Techniques**")
    lines.append("Tecniche MITRE ATT&CK correlate alle firme e ai pattern osservati:")
    if mitre_all:
        for t in mitre_all:
            lines.append(f"- `{t}`")
    else:
        lines.append("- Nessuna tecnica MITRE rilevata.")
    lines.append("")

    # MITRE STORY (narrativa migliorata)
    if osint_mitre:
        lines.append("🧠 **MITRE Story**")
        lines.append("Analisi comportamentale basata su pattern osservati nel traffico:")
        for t in osint_mitre:
            reason = []
            if "DNS" in t:
                reason.append("pattern DNS-heavy (alto volume di richieste)")
            if "SSH" in t:
                reason.append("traffico SSH rilevato verso host esterni")
            if profile and profile.get("type") == "IoT-like":
                reason.append("profilo coerente con dispositivi IoT")
            reason_str = ", ".join(reason) if reason else "indicatori comportamentali generici"
            lines.append(f"- `{t}` → {reason_str}")
        lines.append("")

    # MITRE RISK SCORE
    lines.append("🔢 **MITRE Risk Score**")
    lines.append(f"- Tecniche rilevate: **{len(mitre_all)}**")
    lines.append(f"- Punteggio MITRE: **{mitre_score}/10**")
    lines.append("")

    # TRAFFIC INTELLIGENCE
    lines.append(separator)
    lines.append("📊 **Traffic Intelligence**")
    lines.append("Statistiche di traffico derivate dagli eventi correlati:")
    lines.append(f"- Protocolli: {dict(proto_counter)}")
    lines.append(f"- Top host esterni: {dst_counter.most_common(5)}")
    lines.append(f"- Top signature: {sig_counter.most_common(5)}")
    lines.append("")

    # TIMELINE
    lines.append(separator)
    lines.append("⏱️ **Timeline (compact)**")
    lines.append("Sequenza temporale degli eventi più rilevanti:")
    lines.append(timeline if timeline else "- Nessun evento nella timeline.")
    lines.append("")
    # ----------------------------------------------------
    # PCAP ANALYSIS — SOC-GRADE (AUTO-CORRELATO)
    # ----------------------------------------------------
    lines.append(separator)
    lines.append("📦 **PCAP Intelligence (auto‑correlato)**")
    lines.append("Analisi del traffico reale catturato nel PCAP correlato:")

    base_path = "/tmp/nanobot/pcap"
    pcap_list_path = os.path.join(base_path, "pcap_list.json")

    matched_pcap_id = None
    matched_pcap_path = None
    pcap_risk = None

    if os.path.exists(pcap_list_path):
        with open(pcap_list_path, "r") as f:
            pcap_list = json.load(f)

        for pid, path in pcap_list.items():
            try:
                packets = rdpcap(path)
                for pkt in packets[:2000]:
                    if pkt.haslayer(IP):
                        if pkt[IP].src == ip or pkt[IP].dst == ip:
                            matched_pcap_id = pid
                            matched_pcap_path = path
                            break
                if matched_pcap_id:
                    break
            except:
                continue

    if not matched_pcap_id:
        lines.append("❌ Nessun PCAP contenente questo IP.")
        lines.append("")
    else:
        lines.append(f"📁 PCAP correlato trovato: **#{matched_pcap_id}**")
        lines.append(f"Percorso: `{matched_pcap_path}`")
        lines.append("")

        # Lettura PCAP e costruzione flussi
        packets = rdpcap(matched_pcap_path)

        flows = {}
        ips = set()

        for pkt in packets:
            if pkt.haslayer(IP):
                src = pkt[IP].src
                dst = pkt[IP].dst
                ips.add(src)
                ips.add(dst)
                flows[(src, dst)] = flows.get((src, dst), 0) + 1

        # Top flussi (serve per narrativa e grafico)
        sorted_flows = sorted(flows.items(), key=lambda x: -x[1])[:10]

        # Arricchimento IP (GeoIP + ASN)
        enriched = []
        for addr in list(ips)[:50]:
            loc = geoip_lookup(addr)
            asn = asn_lookup(addr)
            enriched.append((addr, loc, asn))

        # Calcolo Risk Score PCAP (versione patchata)
        risk = 0
        for addr, loc, asn in enriched:

            if isinstance(asn, dict):
                asn_str = json.dumps(asn).lower()
            elif isinstance(asn, str):
                asn_str = asn.lower()
            else:
                asn_str = ""

            if any(k in asn_str for k in ["ovh", "hetzner", "contabo", "m247", "vultr"]):
                risk += 20
            if "tor" in asn_str:
                risk += 40
            if "cloudflare" in asn_str or "akamai" in asn_str:
                risk += 5
            if any(k in asn_str for k in ["google", "amazon", "microsoft"]):
                risk += 3

        risk = min(risk, 100)
        pcap_risk = risk

        # ----------------------------------------------------
        # EXECUTIVE PCAP SUMMARY (compatto)
        # ----------------------------------------------------
        lines.append("🔍 **Executive PCAP Summary**")

        if risk >= 86:
            pcap_exec_badge = "🔴 Critical"
        elif risk >= 61:
            pcap_exec_badge = "🟠 High-Risk"
        elif risk >= 21:
            pcap_exec_badge = "🟡 Suspicious"
        else:
            pcap_exec_badge = "🟢 Low-Risk"

        lines.append(f"- Stato PCAP: **{pcap_exec_badge}**")
        lines.append(f"- File analizzato: `{os.path.basename(matched_pcap_path)}`")
        lines.append("- Metodo: auto‑correlazione su traffico reale")
        lines.append("")

        # ----------------------------------------------------
        # PCAP SUMMARY (compatto)
        # ----------------------------------------------------
        total_packets = len(packets)
        unique_ips = len(ips)
        total_flows = len(flows)

        lines.append("📊 **PCAP Summary**")
        lines.append(f"- Pacchetti totali: **{total_packets}**")
        lines.append(f"- IP unici: **{unique_ips}**")
        lines.append(f"- Flussi totali: **{total_flows}**")
        lines.append("")

        # ----------------------------------------------------
        # PCAP BADGE (🟢🟡🟠🔴)
        # ----------------------------------------------------
        if risk >= 86:
            pcap_badge = "🔴 **Critical**"
        elif risk >= 61:
            pcap_badge = "🟠 **High-Risk**"
        elif risk >= 21:
            pcap_badge = "🟡 **Suspicious**"
        else:
            pcap_badge = "🟢 **Low-Risk**"

        lines.append("🏷️ **PCAP Risk Badge**")
        lines.append(f"- Stato: {pcap_badge}")
        lines.append("")

        # ----------------------------------------------------
        # INDICATORI INFRASTRUTTURALI (CDN/VPS/TOR/BIGTECH)
        # ----------------------------------------------------
        lines.append("🏗️ **Indicatori Infrastrutturali (PCAP)**")

        for addr, loc, asn in enriched:
            if isinstance(asn, dict):
                asn_str = json.dumps(asn).lower()
            else:
                asn_str = str(asn).lower()

            tag = "ISP/Residential"

            if any(k in asn_str for k in ["cloudflare", "akamai", "fastly"]):
                tag = "CDN"
            if any(k in asn_str for k in ["ovh", "hetzner", "contabo", "vultr", "m247"]):
                tag = "VPS"
            if "tor" in asn_str:
                tag = "TOR Exit Node"
            if any(k in asn_str for k in ["google", "amazon", "microsoft", "meta"]):
                tag = "BigTech"

            lines.append(f"- `{addr}` → **{tag}**")

        lines.append("")

        # NARRATIVA PCAP (migliorata)
        lines.append("📝 **PCAP Narrative**")
        lines.append("Sintesi comportamentale derivata dall'analisi del traffico:")

        dominant = sorted_flows[0] if sorted_flows else None

        if dominant:
            (src_d, dst_d), count_d = dominant
            lines.append(
                f"- Il traffico mostra un flusso dominante `{src_d} → {dst_d}` "
                f"con **{count_d} pacchetti**, suggerendo un canale persistente o ricorrente."
            )
        else:
            lines.append("- Nessun flusso dominante rilevato nel PCAP.")

        if risk >= 80:
            lines.append(
                "- Il PCAP evidenzia indicatori di rischio elevato, compatibili con attività anomale o malevole."
            )
        elif risk >= 50:
            lines.append(
                "- Il PCAP presenta elementi sospetti che richiedono ulteriore analisi."
            )
        else:
            lines.append(
                "- Il traffico appare generalmente benigno, senza pattern critici evidenti."
            )

        lines.append("")

        # ----------------------------------------------------
        # MITRE DAL PCAP
        # ----------------------------------------------------
        lines.append("🧩 **MITRE Techniques (PCAP-derived)**")

        mitre_pcap = []

        # QUIC → T1095
        if any("quic" in (ev.get("signature") or "").lower() for ev in related):
            mitre_pcap.append("T1095 – Non-Application Layer Protocol")

        # SSH → T1021.004
        if any("ssh" in (ev.get("signature") or "").lower() for ev in related):
            mitre_pcap.append("T1021.004 – Remote Services: SSH")

        # DNS-heavy → T1071.004
        if proto_counter.get("UDP", 0) > proto_counter.get("TCP", 0):
            mitre_pcap.append("T1071.004 – Application Layer Protocol: DNS")

        # CDN-heavy → T1102
        if any("cloudflare" in str(asn).lower() for _, _, asn in enriched):
            mitre_pcap.append("T1102 – Web Service")

        if mitre_pcap:
            for t in set(mitre_pcap):
                lines.append(f"- `{t}`")
        else:
            lines.append("- Nessuna tecnica MITRE derivata dal PCAP.")

        lines.append("")
    # ----------------------------------------------------
    # CAMPAIGN RISK BADGE (MITRE + OSINT + INTERNAL + PCAP)
    # ----------------------------------------------------
    total_risk = 0

    # MITRE weight (max 50)
    total_risk += mitre_score * 5

    # OSINT weight
    osint_conf = norm_osint.get("confidence", 0)
    try:
        osint_conf = int(osint_conf)
    except:
        osint_conf = 0

    if osint_conf >= 80:
        total_risk += 20
    elif osint_conf >= 50:
        total_risk += 10
    else:
        total_risk += 5

    # Internal behavior weight
    if profile:
        if profile.get("risk") == "high":
            total_risk += 20
        elif profile.get("risk") == "medium":
            total_risk += 10
        else:
            total_risk += 5

    # PCAP weight (se disponibile)
    if pcap_risk is not None:
        total_risk += int(pcap_risk / 5)  # 0–100 → 0–20

    total_risk = min(total_risk, 100)

    if total_risk >= 86:
        campaign_badge = "🔴 **Critical Campaign**"
    elif total_risk >= 61:
        campaign_badge = "🟠 **High-Risk Campaign**"
    elif total_risk >= 21:
        campaign_badge = "🟡 **Suspicious Campaign**"
    else:
        campaign_badge = "🟢 **Low-Risk Campaign**"

    lines.append(separator)
    lines.append("🎛️ **Campaign Risk Overview**")
    lines.append("Valutazione complessiva del rischio basata su OSINT, MITRE, comportamento interno e PCAP:")
    lines.append(f"- Rischio complessivo: **{total_risk}/100**")
    lines.append(f"- Stato: {campaign_badge}")
    lines.append("")

    # PIVOT INTELLIGENCE
    lines.append(separator)
    lines.append("🎯 **Pivot Suggestions**")
    lines.append("Possibili pivot investigativi basati sugli host più rilevanti:")
    for dst, count in dst_counter.most_common(5):
        raw, norm = osint_enrich_ip(dst)
        badge = osint_badge(raw, norm)
        lines.append(f"- `{dst}` → {badge} → prova `/campaigngraph {dst}`")
    lines.append("")
    # ----------------------------------------------------
    # THREAT SUMMARY (finale)
    # ----------------------------------------------------
    lines.append(separator)
    lines.append("🧾 **Threat Summary (Executive)**")

    # Sintesi basata sui punteggi
    if total_risk >= 86:
        summary = "Attività altamente sospetta con indicatori multipli di compromissione."
    elif total_risk >= 61:
        summary = "Attività sospetta con pattern anomali che richiedono approfondimento."
    elif total_risk >= 21:
        summary = "Attività moderatamente sospetta, monitoraggio consigliato."
    else:
        summary = "Attività generalmente benigna, nessun indicatore critico rilevato."

    lines.append(f"- Sintesi rischio: **{summary}**")
    lines.append(f"- MITRE coinvolte: **{len(mitre_all)}**")
    lines.append(f"- PCAP correlato: **{'Sì' if pcap_risk is not None else 'No'}**")
    lines.append("")

# ----------------------------------------------------
    # MINI-GRAFICI ASCII (Protocolli + Signature) - FIX V4.0
    # ----------------------------------------------------
    lines.append(separator)
    lines.append("📊 **Traffic Mini‑Charts (ASCII)**")

    # 📡 Grafico protocolli
    lines.append("📡 Protocolli osservati:")
    if proto_counter:
        max_proto = max(proto_counter.values())
        for proto, count in proto_counter.items():
            # Protezione: trasforma proto in stringa se è None
            p_name = str(proto) if proto else "UNK"
            # Calcola la barra (max 15 caratteri per non sfasciare Telegram Mobile)
            width = int((count / max_proto) * 15) if max_proto > 0 else 0
            bar = "█" * width
            lines.append(f"`- {p_name:<5} {bar:<15} {count}`")
    else:
        lines.append("- Nessun protocollo rilevato.")

    lines.append("")

    # 🧪 Grafico signature
    lines.append("🧪 Signature più frequenti:")
    top_sigs = sig_counter.most_common(5)
    if top_sigs:
        max_sig = top_sigs[0][1]
        for sig, count in top_sigs:
            # Protezione: gestisce signature None o vuote
            label = str(sig) if sig else "Senza Signature"
            width = int((count / max_sig) * 15) if max_sig > 0 else 0
            bar = "█" * width
            # Troncamento label per leggibilità
            short_label = (label[:20] + '..') if len(label) > 20 else label
            lines.append(f"`- {short_label:<22} {bar:<15} {count}`")
    else:
        lines.append("- Nessuna signature rilevata.")

    lines.append("")
    return "\n".join(lines)
