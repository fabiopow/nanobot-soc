# modules/pcapmitre.py
# Mappatura MITRE dedicata per un singolo PCAP

import os
import json
from scapy.all import rdpcap
from modules.mitre_mapper import map_mitre
from modules.intelligence import load_events


def handle_pcapmitre(pcap_id):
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
    suri_alerts = load_events(path)

    proto_count = {"TCP": 0, "UDP": 0, "OTHER": 0}
    for pkt in packets:
        if pkt.haslayer("TCP"):
            proto_count["TCP"] += 1
        elif pkt.haslayer("UDP"):
            proto_count["UDP"] += 1
        else:
            proto_count["OTHER"] += 1

    mitre = map_mitre(proto_count, suri_alerts)

    if not mitre:
        return f"📌 Nessuna tecnica MITRE rilevata nel PCAP #{pcap_id}."

    msg = []
    msg.append(f"🧩 **MITRE Mapping — PCAP #{pcap_id}**")
    msg.append("")

    for tech, score in mitre:
        msg.append(f"• **{tech}** — confidenza: {score}")

    return "\n".join(msg)
