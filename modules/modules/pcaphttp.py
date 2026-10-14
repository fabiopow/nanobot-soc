# modules/pcaphttp.py
# Estrazione HTTP dedicata

import os
import json
from scapy.all import rdpcap, TCP, Raw


def handle_pcaphttp(pcap_id):
    # Ricerca diretta del file in /tmp/nanobot/pcap/
    pcap_dir = "/tmp/nanobot/pcap"
    path = os.path.join(pcap_dir, pcap_id)
    if not os.path.exists(path):
        path = os.path.join(pcap_dir, f"{pcap_id}.pcap")
        if not os.path.exists(path):
            return f"❌ File PCAP non trovato: {pcap_id}"
    packets = rdpcap(path)

    http_data = []

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = pkt[Raw].load
            try:
                text = payload.decode(errors="ignore")
                if "HTTP" in text or "Host:" in text:
                    http_data.append(text)
            except:
                pass

    if not http_data:
        return f"📌 Nessun traffico HTTP trovato nel PCAP #{pcap_id}."

    msg = []
    msg.append(f"🌐 **HTTP Extraction — PCAP #{pcap_id}**")
    msg.append("")

    for entry in http_data[:50]:  # limitiamo per sicurezza
        msg.append(f"• `{entry[:200]}`")

    return "\n".join(msg)
