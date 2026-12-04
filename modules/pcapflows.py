# modules/pcapflows.py
# Elenco completo dei flussi IP → IP — Versione 2.0 (Fix Path)

import os
from scapy.all import rdpcap, IP


def handle_pcapflows(pcap_input):
    """
    Estrae e visualizza i flussi IP sorgente -> destinazione.
    Gestisce nomi file diretti o ID.
    """
    # 1. Risoluzione intelligente del percorso
    path = resolve_pcap_path(pcap_input)
    
    if not path:
        return f"❌ Errore: Il file PCAP '{pcap_input}' non è stato trovato nelle directory del bot."

    try:
        # Caricamento pacchetti
        packets = rdpcap(path)
    except Exception as e:
        return f"❌ Errore analisi Scapy: {str(e)}"

    flows = {}
    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
            key = f"{src} → {dst}"
            flows[key] = flows.get(key, 0) + 1

    if not flows:
        return "📌 Nessun flusso IP rilevato nel file."

    msg = []
    msg.append(f"🌐 **PCAP Flows — `{os.path.basename(path)}`**")
    msg.append("---")

    # Ordina per volume di pacchetti (decrescente)
    for flow, count in sorted(flows.items(), key=lambda x: x[1], reverse=True):
        msg.append(f"• {flow} — `{count}` pkt")

    return "\n".join(msg)


def resolve_pcap_path(pcap_input):
    """Cerca il file in diverse posizioni possibili per massima flessibilità."""
    # Se è un path assoluto ed esiste, usalo
    if os.path.isabs(str(pcap_input)) and os.path.exists(str(pcap_input)):
        return pcap_input

    # Directory da scansionare (in ordine di priorità)
    search_dirs = [
        "/opt/nanobot/",
        "/opt/nanobot/data/",
        "/tmp/nanobot/pcap/"
    ]

    for d in search_dirs:
        potential_path = os.path.join(d, str(pcap_input))
        if os.path.exists(potential_path):
            return potential_path

    return None
