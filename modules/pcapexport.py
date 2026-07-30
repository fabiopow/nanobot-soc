# modules/pcapexport.py
# Esportazione selettiva dei flussi in un nuovo PCAP

import os
import json
from scapy.all import rdpcap, wrpcap, IP


def handle_pcapexport(pcap_id, src=None, dst=None):
    if src is None: src = "0.0.0.0"
    if dst is None: dst = "255.255.255.255"
    pcap_dir = "/tmp/nanobot/pcap"
    path = os.path.join(pcap_dir, pcap_id)
    if not os.path.exists(path):
        path = os.path.join(pcap_dir, f"{pcap_id}.pcap")
        if not os.path.exists(path):
            return f"❌ File PCAP non trovato: {pcap_id}"
    packets = rdpcap(path)

    filtered = []

    for pkt in packets:
        if pkt.haslayer(IP):
            if pkt[IP].src == src and pkt[IP].dst == dst:
                filtered.append(pkt)

    if not filtered:
        return f"📌 Nessun pacchetto trovato per {src} → {dst}."

    out_path = f"/tmp/nanobot/pcap/export_{pcap_id}_{src}_to_{dst}.pcap"
    wrpcap(out_path, filtered)

    return f"📦 Flusso esportato in:\n`{out_path}`"
