# /opt/nanobot/modules/pcapstats.py
# ---------------------------------------------------------
# PCAP STATS ENGINE — VERSIONE V2.0 (SMART PATH & STABILITY)
# ---------------------------------------------------------

import os
import json
from scapy.all import rdpcap, IP, TCP, UDP

def handle_pcapstats(pcap_input):
    """
    Gestisce sia ID numerici (legacy) che nomi file/percorsi diretti.
    """
    # 1. Risoluzione del percorso
    pcap_path = resolve_pcap_path(pcap_input)
    
    if not pcap_path or not os.path.exists(pcap_path):
        return f"❌ Errore: Il file PCAP '{pcap_input}' non è stato trovato nelle directory del bot."

    try:
        # Caricamento pacchetti (limitato per performance)
        packets = rdpcap(pcap_path)
    except Exception as e:
        return f"❌ Errore analisi Scapy: {str(e)}"

    proto = {"TCP": 0, "UDP": 0, "OTHER": 0}
    ports = {}
    hosts = {}

    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            hosts[src] = hosts.get(src, 0) + 1

        if pkt.haslayer(TCP):
            proto["TCP"] += 1
            ports[pkt[TCP].dport] = ports.get(pkt[TCP].dport, 0) + 1
        elif pkt.haslayer(UDP):
            proto["UDP"] += 1
            ports[pkt[UDP].dport] = ports.get(pkt[UDP].dport, 0) + 1
        else:
            proto["OTHER"] += 1

    # Formattazione Output
    msg = [f"📊 **Statistiche PCAP: `{os.path.basename(pcap_path)}`**", ""]
    
    msg.append("📡 **Distribuzione Protocolli**")
    for k, v in proto.items():
        if v > 0: msg.append(f"• {k}: `{v}`")
    
    msg.append("\n🔌 **Top 5 Porte (Destinazione)**")
    for p, c in sorted(ports.items(), key=lambda x: x[1], reverse=True)[:5]:
        msg.append(f"• Porta {p}: `{c}` pacchetti")

    msg.append("\n🌐 **Top 5 Host Sorgente**")
    for h, c in sorted(hosts.items(), key=lambda x: x[1], reverse=True)[:5]:
        msg.append(f"• {h}: `{c}` pacchetti")

    return "\n".join(msg)

def resolve_pcap_path(pcap_input):
    """Cerca il file in diverse posizioni possibili."""
    # Se è un path assoluto ed esiste, usalo
    if os.path.isabs(str(pcap_input)) and os.path.exists(str(pcap_input)):
        return pcap_input
    
    # Directory da scansionare in ordine di priorità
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
