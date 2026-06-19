# modules/pcaptls.py
# Analisi TLS avanzata (JA3 / JA3S)

import os
import json
from scapy.all import rdpcap
from modules.tls_ja3 import analyze_tls


def handle_pcaptls(pcap_id):
    base_path = "/opt/nanobot"
    pcap_list_path = os.path.join(base_path, "pcap_list.json")

    if not os.path.exists(pcap_list_path):
        return "❌ Nessun PCAP disponibile."

    with open(pcap_list_path, "r") as f:
        pcap_list = json.load(f)

    if str(pcap_id) not in pcap_list:
        return f"❌ PCAP #{pcap_id} non trovato."

    path = pcap_list[str(pcap_id)]
    packets = rdpcap(path)

    ja3, ja3s = analyze_tls(packets)

    if not ja3 and not ja3s:
        return f"📌 Nessun fingerprint TLS trovato nel PCAP #{pcap_id}."

    msg = []
    msg.append(f"🔐 **TLS Analysis — PCAP #{pcap_id}**")
    msg.append("")

    if ja3:
        msg.append("🟦 **JA3 Fingerprints (Client)**")
        for fp, count in ja3.items():
            msg.append(f"• {fp} — {count} volte")
        msg.append("")

    if ja3s:
        msg.append("🟩 **JA3S Fingerprints (Server)**")
        for fp, count in ja3s.items():
            msg.append(f"• {fp} — {count} volte")

    return "\n".join(msg)
