# /opt/nanobot/modules/pcapfull.py
# PCAP Full Analysis — Versione v3.2 SOC-grade
# Sincronizzato con Dispatcher Engine v3.1 (Direct Path Injection)

import os
from scapy.all import rdpcap, IP, TCP, UDP

from modules.pcapgraph import build_conversation_summary
from modules.pcap_timeline import build_timeline
from modules.pcap_timeline import build_timeline
from modules.mitre_mapper import map_mitre
from modules.intelligence import load_events
from modules.wazuh_client import get_alerts_for_ip
from modules.tls_ja3 import analyze_tls
# from modules.pcap_extract import extract_files_from_pcap  # Funzione non esistente

def handle_pcapfull(path):
    """
    Riceve il percorso assoluto del file PCAP dal dispatcher.
    Esegue l'analisi completa senza dipendenze da file JSON esterni.
    """
    # Verifica esistenza fisica del file (Path Injection Guard)
    if not os.path.exists(path):
        return f"❌ Errore critico: Il file `{path}` non è presente nello storage."

    try:
        packets = rdpcap(path)
    except Exception as e:
        return f"❌ Errore Scapy durante la lettura del file: {str(e)}"

    # ---------------------------------------------------------
    # ANALISI TECNICA
    # ---------------------------------------------------------
    flows = {}
    proto_count = {"TCP": 0, "UDP": 0, "OTHER": 0}
    ports = {}

    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
            key = f"{src} → {dst}"
            flows[key] = flows.get(key, 0) + 1

        if pkt.haslayer(TCP):
            proto_count["TCP"] += 1
            dport = pkt[TCP].dport
            ports[dport] = ports.get(dport, 0) + 1
        elif pkt.haslayer(UDP):
            proto_count["UDP"] += 1
            dport = pkt[UDP].dport
            ports[dport] = ports.get(dport, 0) + 1
        else:
            proto_count["OTHER"] += 1

    conversations = build_conversation_summary(flows)
    timeline = build_timeline(packets)

    # ---------------------------------------------------------
    # INTELLIGENCE & CORRELAZIONE
    # ---------------------------------------------------------
    suri_alerts = load_events(path)
    
    wazuh_events = []
    for a in suri_alerts:
        ip = a.get("src_ip")
        if ip:
            wazuh_events.extend(get_alerts_for_ip(ip))

    mitre = map_mitre(path)
    # mitre è una stringa formattata, non una lista
    mitre_list = []
    if isinstance(mitre, str) and "nessuna minaccia" not in mitre.lower():
        # Estrai gli ID tecnica dalla stringa (es. T1071, T1059, ecc.)
        import re
        mitre_list = re.findall(r'T\d{4}(?:\.\d+)?', mitre)

    try:
        result = analyze_tls(path)
        if isinstance(result, str):
            ja3_report = result
            ja3, ja3s = {}, {}
        elif isinstance(result, tuple) and len(result) >= 2:
            ja3, ja3s = result[0], result[1]
            ja3_report = ""
        else:
            ja3, ja3s = result, {}
            ja3_report = ""
    except Exception:
        ja3, ja3s = {}, {}
        ja3_report = ""

    # extract_files_from_pcap non esiste, inizializza extracted come lista vuota
    extracted = []

    # ---------------------------------------------------------
    # Gestione File Estratti (Storage Locale)
    # ---------------------------------------------------------
    pcap_filename = os.path.basename(path)
    extract_dir = os.path.join("/tmp/nanobot/pcap", f"extracted_{pcap_filename}")

    if not os.path.exists(extract_dir):
        os.makedirs(extract_dir, exist_ok=True)
    else:
        # Pulizia file vecchi se la cartella esiste già
        for old in os.listdir(extract_dir):
            try: os.remove(os.path.join(extract_dir, old))
            except: pass

    for f in extracted:
        src = f.get("path")
        if not src or not os.path.exists(src): continue
        dst = os.path.join(extract_dir, os.path.basename(src))
        try:
            with open(src, "rb") as fin, open(dst, "wb") as fout:
                fout.write(fin.read())
        except Exception as e:
            print(f"[PCAPFULL] Errore salvataggio file {src}: {e}")

    # ---------------------------------------------------------
    # COSTRUZIONE REPORT PREMIUM
    # ---------------------------------------------------------
    msg = []
    msg.append("🟣 **PCAP Full Analysis — Premium Edition**")
    msg.append(f"📁 File: `{pcap_filename}`")
    msg.append("")

    # EXECUTIVE SUMMARY
    msg.append("🧵 **Executive Summary**")
    if conversations:
        top_conv, top_count = conversations[0]
        msg.append(
            f"La conversazione dominante è **{top_conv[0]} ↔ {top_conv[1]}** "
            f"con **{top_count} pacchetti**, indicativa di un possibile canale persistente."
        )

    # Visualizzazione MITRE
    if mitre_list:
        msg.append(f"🎯 **MITRE ATT&CK rilevato**: {', '.join(set(mitre_list))}")
    elif isinstance(mitre, str):
        # Mostra il messaggio completo di map_mitre
        msg.append(f"🎯 **MITRE ATT&CK**: {mitre}")

    if extracted:
        msg.append(f"Sono stati estratti **{len(extracted)} file** dal traffico analizzato.")

    if ja3 or ja3s:
        msg.append("Fingerprint TLS multipli rilevati (JA3/JA3S).")

    msg.append("")

    # FLOW GRAPH SUMMARY
    msg.append("🗺️ **Flow Graph Summary**")
    for (a, b), total in conversations[:10]:
        msg.append(f"• {a} ↔ {b} — {total} pkt")
    msg.append("")

    # HOST OVERVIEW
    msg.append("🌐 **Host Overview**")
    host_stats = {}
    for (a, b), total in conversations:
        host_stats[a] = host_stats.get(a, 0) + total
        host_stats[b] = host_stats.get(b, 0) + total

    for host, total in sorted(host_stats.items(), key=lambda x: x[1], reverse=True)[:10]:
        risk = "🔴 Alto" if total > 5000 else "🟠 Medio" if total > 1000 else "🟡 Basso"
        msg.append(f"• {host} — {total} pkt — Rischio: {risk}")

    msg.append("")

    # INCIDENT STORY
    msg.append("📖 **Incident Story (Sintesi)**")
    for (a, b), total in conversations[:5]:
        a_to_b = flows.get(f"{a} → {b}", 0)
        b_to_a = flows.get(f"{b} → {a}", 0)
        msg.append(f"**{a} ↔ {b}** — {total} pkt")
        msg.append(f"  • {a}: {a_to_b} pkt")
        msg.append(f"  • {b}: {b_to_a} pkt")

    msg.append("")

    # TIMELINE
    msg.append("⏱️ **Timeline (Top 15 Events)**")
    for entry in timeline[:15]:
        msg.append(f"  • {entry}")

    msg.append("")

    # RECOMMENDATIONS
    msg.append("🛡️ **SOC Recommendations**")
    msg.append("• Verificare la natura del traffico tra gli host principali.")
    msg.append("• Correlare con log Wazuh e Suricata per ulteriori indicatori.")
    msg.append("• Analizzare fingerprint TLS per possibili C2 noti.")

    return "\n".join(msg)
