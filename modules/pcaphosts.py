# modules/pcaphosts.py
# Host Intelligence Summary SOC-grade
# Versione completa con MITRE, TLS, file estratti, ruoli e rischio

import os
import json
from scapy.all import rdpcap, IP

from modules.mitre_mapper import map_mitre
from modules.intelligence import load_events
from modules.wazuh_client import get_alerts_for_ip
from modules.tls_ja3 import analyze_tls
from modules.pcap_extract import extract_files_from_pcap


def classify_role(src_count, dst_count):
    """Determina il ruolo dominante dell'host."""
    if src_count > dst_count * 2:
        return "client"
    if dst_count > src_count * 2:
        return "server"
    return "pivot"


def handle_pcaphosts(pcap_id):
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

    # Flussi direzionali
    flows = {}
    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
            key = f"{src} → {dst}"
            flows[key] = flows.get(key, 0) + 1

    # Costruzione statistiche host
    host_stats = {}
    for key, count in flows.items():
        src, dst = key.split(" → ")

        if src not in host_stats:
            host_stats[src] = {"sent": 0, "recv": 0, "peers": {}}
        if dst not in host_stats:
            host_stats[dst] = {"sent": 0, "recv": 0, "peers": {}}

        host_stats[src]["sent"] += count
        host_stats[dst]["recv"] += count

        host_stats[src]["peers"][dst] = host_stats[src]["peers"].get(dst, 0) + count
        host_stats[dst]["peers"][src] = host_stats[dst]["peers"].get(src, 0) + count

    # Suricata
    suri_alerts = load_events(path)

    # Wazuh
    wazuh_events = []
    for a in suri_alerts:
        ip = a.get("src_ip")
        if ip:
            wazuh_events.extend(get_alerts_for_ip(ip))

    # MITRE
    proto_count = {"TCP": 1}
    mitre = map_mitre(proto_count, suri_alerts)
    mitre_list = [t[0] for t in mitre]

    # TLS
    try:
        ja3, ja3s = analyze_tls(packets)
    except Exception:
        ja3, ja3s = {}, {}

    # File estratti
    extracted, _ = extract_files_from_pcap(path)

    # ---------------------------------------------------------
    # COSTRUZIONE HOST INTELLIGENCE SUMMARY
    # ---------------------------------------------------------

    msg = []
    msg.append(f"🧩 **Host Intelligence Summary — PCAP #{pcap_id}**")
    msg.append(f"📁 File: `{os.path.basename(path)}`")
    msg.append("")

    for host, stats in sorted(host_stats.items(), key=lambda x: x[1]["sent"] + x[1]["recv"], reverse=True):
        total = stats["sent"] + stats["recv"]
        sent = stats["sent"]
        recv = stats["recv"]

        role = classify_role(sent, recv)

        # Rischio
        if total > 5000:
            risk = "🔴 Alto"
        elif total > 1000:
            risk = "🟠 Medio"
        else:
            risk = "🟡 Basso"

        msg.append(f"**{host}**")
        msg.append(f"• Traffico totale: {total} pkt (sent: {sent}, recv: {recv})")
        msg.append(f"• Ruolo dominante: {role}")
        msg.append(f"• Rischio: {risk}")

        # MITRE
        if mitre_list:
            msg.append(f"• MITRE: {', '.join(mitre_list)}")

        # TLS
        if host in ja3 or host in ja3s:
            msg.append("• TLS: fingerprint rilevati")

        # File estratti
        if extracted:
            msg.append(f"• File estratti: {len(extracted)}")

        # Principali peer
        peers_sorted = sorted(stats["peers"].items(), key=lambda x: x[1], reverse=True)
        top_peers = ", ".join([f"{p} ({c} pkt)" for p, c in peers_sorted[:3]])
        msg.append(f"• Principali peer: {top_peers}")

        msg.append("")

    return "\n".join(msg)
