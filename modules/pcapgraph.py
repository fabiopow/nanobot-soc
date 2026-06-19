# modules/pcapgraph.py
# Flow Graph Summary SOC-grade
# Versione completa con MITRE, TLS, file estratti, ruoli e rischio

import os
import sys
import json
from scapy.all import rdpcap, IP
from pathlib import Path
from modules.mitre_mapper import map_mitre
from modules.intelligence import load_events
from modules.wazuh_client import get_alerts_for_ip
from modules.tls_ja3 import analyze_tls
from modules.pcap_extract import extract_files_from_pcap


def classify_role(src_count, dst_count):
    """Determina il ruolo dell'host nella conversazione."""
    if src_count > dst_count * 2:
        return "client"
    if dst_count > src_count * 2:
        return "server"
    return "pivot"


def build_conversation_summary(flows):
    """
    Raggruppa i flussi in conversazioni bidirezionali:
    (A ↔ B) = somma(A→B + B→A)
    """
    conv = {}

    for key, count in flows.items():
        try:
            src, dst = key.split(" → ")
        except ValueError:
            continue

        pair = tuple(sorted([src, dst]))
        conv[pair] = conv.get(pair, 0) + count

    return sorted(conv.items(), key=lambda x: x[1], reverse=True)

def handle_pcapgraph(pcap_input):
    # 1. BONIFICA TOTALE INPUT
    if isinstance(pcap_input, dict):
        raw_val = list(pcap_input.values())[0] if pcap_input else ""
        path = str(raw_val).strip()
    else:
        path = str(pcap_input).strip()

    # 2. DETERMINAZIONE PATH
    STORAGE_DIR = "/tmp/nanobot/pcap"
    if not path.startswith("/"):
        path = os.path.join(STORAGE_DIR, path)

    if not os.path.exists(path):
        return f"❌ Il file NON esiste in: {path}. Verifica il nome del file."

    pcap_id = os.path.basename(path)
    target_path = str(path)

    # 3. CARICAMENTO PCAP
    try:
        packets = rdpcap(target_path)
    except Exception as e:
        return f"❌ Errore RDPcap su {target_path}: {str(e)}"

    # 4. ANALISI FLUSSI (OTTIMIZZATA)
    flows = {}
    from scapy.all import PcapReader
    try:
        with PcapReader(target_path) as pcap_reader:
            for pkt in pcap_reader:
                if pkt.haslayer(IP):
                    src, dst = pkt[IP].src, pkt[IP].dst
                    key = f"{src} → {dst}"
                    flows[key] = flows.get(key, 0) + 1
                    if len(flows) > 10000: break
    except Exception as e:
        return f"❌ Errore durante l'analisi flussi: {str(e)}"

    conversations = build_conversation_summary(flows)

    # 5. SURICATA, WAZUH, MITRE, TLS, FILE ESTRATTI
    suri_alerts = load_events(target_path)
    wazuh_events = []
    for a in suri_alerts:
        ip = a.get("src_ip")
        if ip:
            wazuh_events.extend(get_alerts_for_ip(ip))
    
    proto_count = {"TCP": 1}
    mitre = map_mitre(proto_count, suri_alerts)

    try:
        ja3, ja3s = analyze_tls(packets)
    except Exception:
        ja3, ja3s = {}, {}

    # Fix Unpacking per File Estratti
    try:
        extracted_result = extract_files_from_pcap(target_path)
        extracted = extracted_result[0] if isinstance(extracted_result, (list, tuple)) else extracted_result
    except Exception:
        extracted = []

    # 6. COSTRUZIONE DEL MESSAGGIO
    msg = []
    msg.append(f"🗺️ **Flow Graph Summary — {os.path.basename(pcap_id)}**")
    msg.append(f"📁 File: `{os.path.basename(target_path)}`")
    msg.append("")

    # Fix MITRE sicuro
    if isinstance(mitre, list) and len(mitre) > 0:
        # Gestiamo il caso in cui mitre sia una lista di tuple o una lista di stringhe
        techniques = [str(t[0]) if isinstance(t, (list, tuple)) else str(t) for t in mitre]
        msg.append(f"MITRE rilevato: **{', '.join(techniques)}**")
    elif isinstance(mitre, str) and not mitre.startswith("❌"):
        msg.append(f"MITRE rilevato: **{mitre}**")
    else:
        msg.append("Nessuna tecnica MITRE rilevata.")

    if ja3 or ja3s:
        msg.append("Fingerprint TLS multipli rilevati (JA3/JA3S).")

    if extracted:
        msg.append(f"Sono stati estratti **{len(extracted)} file** dal traffico HTTP.")

    msg.append("")

    if conversations:
        top_conv, top_count = conversations[0]
        msg.append("🔴 **Top Conversation**")
        msg.append(f"**{top_conv[0]} ↔ {top_conv[1]}** — {top_count} pkt")

        a, b = top_conv
        a_to_b = flows.get(f"{a} → {b}", 0)
        b_to_a = flows.get(f"{b} → {a}", 0)

        msg.append(f"• Ruoli: {a} = {classify_role(a_to_b, b_to_a)}, {b} = {classify_role(b_to_a, a_to_b)}")
        msg.append("• Rischio: 🔴 Alto")
        msg.append("")

    if len(conversations) > 1:
        msg.append("🟠 **Secondary Conversations**")
        for (a, b), total in conversations[1:5]:
            msg.append(f"**{a} ↔ {b}** — {total} pkt")
            msg.append("")

    return "\n".join(msg)
