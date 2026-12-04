# modules/pcapfiles.py
# Versione sicura: NON rielabora il PCAP, legge solo i file già estratti

import os
import json


def handle_pcapfiles(pcap_id):
    base_path = "/opt/nanobot"
    pcap_list_path = os.path.join(base_path, "pcap_list.json")

    if not os.path.exists(pcap_list_path):
        return "❌ Nessun PCAP disponibile."

    with open(pcap_list_path, "r") as f:
        pcap_list = json.load(f)

    if str(pcap_id) not in pcap_list:
        return f"❌ PCAP #{pcap_id} non trovato."

    # Cartella file estratti
    extract_dir = os.path.join(base_path, f"extracted_{pcap_id}")

    if not os.path.exists(extract_dir):
        return "📂 Nessun file estratto per questo PCAP."

    files = os.listdir(extract_dir)
    if not files:
        return "📂 Nessun file estratto per questo PCAP."

    msg = []
    msg.append(f"🗂️ **PCAP File Extraction — PCAP #{pcap_id}**")
    msg.append(f"📁 Cartella: `{extract_dir}`")
    msg.append("")
    msg.append(f"📦 Trovati **{len(files)} file**:")
    msg.append("")

    for fname in files:
        fpath = os.path.join(extract_dir, fname)
        size = os.path.getsize(fpath)

        msg.append(f"• **{fname}**")
        msg.append(f"   • Dimensione: {size} bytes")
        msg.append(f"   • Percorso: `{fpath}`")
        msg.append("")

    return "\n".join(msg)
