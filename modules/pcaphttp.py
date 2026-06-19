# modules/pcaphttp.py
# Estrazione HTTP dedicata

import os
import json
from scapy.all import rdpcap, TCP, Raw


def handle_pcaphttp(pcap_id):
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
