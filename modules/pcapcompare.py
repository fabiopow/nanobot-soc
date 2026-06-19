# modules/pcapcompare.py
# Confronto tra due PCAP

import os
import json
from scapy.all import rdpcap, IP, TCP, UDP


def summarize_pcap(path):
    packets = rdpcap(path)

    flows = {}
    proto = {"TCP": 0, "UDP": 0, "OTHER": 0}
    ports = {}

    for pkt in packets:
        if pkt.haslayer(IP):
            key = f"{pkt[IP].src} → {pkt[IP].dst}"
            flows[key] = flows.get(key, 0) + 1

        if pkt.haslayer(TCP):
            proto["TCP"] += 1
            ports[pkt[TCP].dport] = ports.get(pkt[TCP].dport, 0) + 1
        elif pkt.haslayer(UDP):
            proto["UDP"] += 1
            ports[pkt[UDP].dport] = ports.get(pkt[UDP].dport, 0) + 1
        else:
            proto["OTHER"] += 1

    return flows, proto, ports


def handle_pcapcompare(id1, id2):
    base_path = "/opt/nanobot"
    pcap_list_path = os.path.join(base_path, "pcap_list.json")

    if not os.path.exists(pcap_list_path):
        return "❌ Nessun PCAP disponibile."

    with open(pcap_list_path, "r") as f:
        pcap_list = json.load(f)

    if str(id1) not in pcap_list or str(id2) not in pcap_list:
        return "❌ Uno dei due PCAP non esiste."

    p1 = pcap_list[str(id1)]
    p2 = pcap_list[str(id2)]

    f1, pr1, po1 = summarize_pcap(p1)
    f2, pr2, po2 = summarize_pcap(p2)

    msg = []
    msg.append(f"⚖️ **PCAP Compare — {id1} vs {id2}**")
    msg.append("")

    msg.append("📡 **Protocol Comparison**")
    msg.append(f"PCAP {id1}: {pr1}")
    msg.append(f"PCAP {id2}: {pr2}")
    msg.append("")

    msg.append("🌐 **Top Flows**")
    for flow, count in sorted(f1.items(), key=lambda x: x[1], reverse=True)[:5]:
        msg.append(f"PCAP {id1}: {flow} — {count} pkt")
    for flow, count in sorted(f2.items(), key=lambda x: x[1], reverse=True)[:5]:
        msg.append(f"PCAP {id2}: {flow} — {count} pkt")

    return "\n".join(msg)
