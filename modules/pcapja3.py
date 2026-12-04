# modules/pcapja3.py
# Analisi dedicata ai fingerprint TLS (JA3 / JA3S)

import os
import json
from scapy.all import rdpcap

from modules.tls_ja3 import analyze_tls


def handle_pcapja3(pcap_id):
    # Ricerca diretta del file in /tmp/nanobot/pcap/
    pcap_dir = "/tmp/nanobot/pcap"
    path = os.path.join(pcap_dir, pcap_id)
    if not os.path.exists(path):
        path = os.path.join(pcap_dir, f"{pcap_id}.pcap")
        if not os.path.exists(path):
            return f"❌ File PCAP non trovato: {pcap_id}"

    packets = rdpcap(path)

    try:
        result = analyze_tls(path)
        # analyze_tls potrebbe restituire una stringa di report o una tupla
        if isinstance(result, str):
            return result # È già un report o un messaggio di errore
        elif isinstance(result, tuple) and len(result) >= 2:
            ja3, ja3s = result[0], result[1]
        else:
            ja3, ja3s = result, {}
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
