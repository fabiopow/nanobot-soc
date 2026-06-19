# modules/pcapexport.py
# Esportazione selettiva dei flussi in un nuovo PCAP

import os
import json
from scapy.all import rdpcap, wrpcap, IP


def handle_pcapexport(pcap_id, src, dst):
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
