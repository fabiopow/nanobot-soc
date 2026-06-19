# modules/pcapja3.py
# Analisi dedicata ai fingerprint TLS (JA3 / JA3S)

import os
import json
from scapy.all import rdpcap

from modules.tls_ja3 import analyze_tls


def handle_pcapja3(pcap_id):
    base_path = "/opt/nanobot"
    pcap_list_path = os.path.join(base_path, "pcap_list.json")

    if not os.path.exists(pcap_list_path):
        return "❌ Nessun PCAP disponibile."

    with open(pcap_list_path, "r") as f:
        pcap_list = json.load(f)

    if str(pcap_id) not in pcap_list:
        return f"❌ PCAP #{pcap_id} non trovato."

    path = pcap_list[str(pcap_id)]
    if not os.path.exists(path):
        return f"❌ File PCAP non trovato: {path}"

    packets = rdpcap(path)

    try:
        ja3, ja3s = analyze_tls(packets)
    except Exception as e:
        return f"❌ Errore analizzando TLS: {e}"

    msg = []
    msg.append(f"🔐 **TLS Fingerprint Analysis — PCAP #{pcap_id}**")
    msg.append(f"📁 File: `{os.path.basename(path)}`")
    msg.append("")

    if not ja3 and not ja3s:
        msg.append("Nessun fingerprint TLS rilevato.")
        return "\n".join(msg)

    if ja3:
        msg.append("🟣 **JA3 (Client Fingerprints)**")
        for fp, count in sorted(ja3.items(), key=lambda x: x[1], reverse=True):
            msg.append(f"• {fp} — {count} occorrenze")
        msg.append("")

    if ja3s:
        msg.append("🔵 **JA3S (Server Fingerprints)**")
        for fp, count in sorted(ja3s.items(), key=lambda x: x[1], reverse=True):
            msg.append(f"• {fp} — {count} occorrenze")
        msg.append("")

    return "\n".join(msg)
