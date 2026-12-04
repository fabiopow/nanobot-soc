# modules/pcaptls.py
# Analisi TLS avanzata (JA3 / JA3S)

import os
import json
from scapy.all import rdpcap
from modules.tls_ja3 import analyze_tls


def handle_pcaptls(pcap_id):
    pcap_dir = "/tmp/nanobot/pcap"
    path = os.path.join(pcap_dir, pcap_id)
    if not os.path.exists(path):
        path = os.path.join(pcap_dir, f"{pcap_id}.pcap")
        if not os.path.exists(path):
            return f"❌ File PCAP non trovato: {pcap_id}"
    packets = rdpcap(path)

    result = analyze_tls(path)
    if isinstance(result, str):
        return result
    elif isinstance(result, tuple) and len(result) >= 2:
        ja3, ja3s = result[0], result[1]
    else:
        ja3, ja3s = result, {}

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
