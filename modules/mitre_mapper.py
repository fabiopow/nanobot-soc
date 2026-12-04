# /opt/nanobot/modules/mitre_mapper.py
# ---------------------------------------------------------
# MITRE ATT&CK MAPPER — VERSIONE V4.8.1 (PATCHED)
# ---------------------------------------------------------

import os
from scapy.all import rdpcap, DNS, IP, TCP
from collections import Counter

def handle_pcap_mitre(pcap_path):
    """EntryPoint per il comando /pcapmitre."""
    return map_mitre(pcap_path)

def map_mitre(pcap_path, *args, **kwargs):
    # --- PATCH DI SICUREZZA ---
    # Se arriva un dict o altro, lo forziamo in stringa per evitare il TypeError su os.path.exists
    if isinstance(pcap_path, dict):
        pcap_path = str(list(pcap_path.values())[0])
    pcap_path = str(pcap_path).strip()
    # --------------------------

    if not os.path.exists(pcap_path):
        return f"❌ File non trovato: {pcap_path}"

    try:
        # Carica il PCAP per l'analisi euristica
        packets = rdpcap(pcap_path)
    except Exception as e:
        return f"❌ Errore analisi Scapy: {str(e)}"

    # --- 1. IDENTIFICAZIONE ATTACCANTE ---
    # Estraiamo l'IP che genera più traffico nel sample
    src_ips = [pkt[IP].src for pkt in packets if IP in pkt]
    top_attacker = Counter(src_ips).most_common(1)[0][0] if src_ips else None

    detections = []

    # --- 2. ANALISI TECNICHE ---
    # DNS Flood (T1568.002)
    dns_queries = [pkt[DNS].qd.qname for pkt in packets if pkt.haslayer(DNS) and pkt[DNS].qr == 0]
    if len(dns_queries) > 1000:
        detections.append(("T1568.002", "DNS Flood / DGA Pattern"))

    # Port Scanning (T1595.002)
    syn_packets = [pkt for pkt in packets if pkt.haslayer(TCP) and pkt[TCP].flags == 'S']
    unique_ports = len(set([pkt[TCP].dport for pkt in syn_packets]))
    if unique_ports > 40:
        detections.append(("T1595.002", f"Active Port Scan ({unique_ports} ports)"))

    # Network DoS (T1498)
    if len(packets) > 15000:
        detections.append(("T1498", "Network Denial of Service"))

    # --- 3. FORMATTAZIONE REPORT SOC ---
    if not detections:
        return "🔍 Analisi PCAP: nessuna minaccia MITRE rilevata."

    res = "🛡️ **Rapporto MITRE ATT&CK**\n"
    res += "--- \n"

    primary_reason = ""
    seen = set()
    for code, desc in detections:
        if code not in seen:
            res += f"🚩 **ID: `{code}`**\n└─ {desc}\n\n"
            seen.add(code)
            primary_reason += f"{code} "

    # --- 4. ACTIVE RESPONSE SUGGESTION ---
    if top_attacker:
        res += "🎯 **Target Prioritario**\n"
        res += f"└─ IP: `{top_attacker}`\n"
        res += f"└─ Azione suggerita: `/ban {top_attacker}`\n\n"
        res += f"💡 *Il ban verrà tracciato come: {primary_reason.strip()}*"

    return res
