# /opt/nanobot/modules/pcapdns.py
# DNS Analysis Module — Versione v3.2
# Sincronizzato con Dispatcher Engine v3.1 (Direct Path Injection)

import os
from scapy.all import rdpcap, DNS, DNSQR

def handle_pcapdns(path):
    """
    Riceve il percorso assoluto del file PCAP dal dispatcher.
    Esegue l'estrazione e il conteggio delle query DNS.
    """
    # Verifica esistenza fisica del file
    if not os.path.exists(path):
        return f"❌ Errore: Il file `{path}` non esiste nel filesystem."

    try:
        # Caricamento pacchetti
        packets = rdpcap(path)
    except Exception as e:
        return f"❌ Errore Scapy durante l'apertura del PCAP: {str(e)}"

    queries = {}
    pcap_filename = os.path.basename(path)

    # Estrazione record DNS
    for pkt in packets:
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            try:
                # Decodifica il nome della query (es: google.com.)
                qname = pkt[DNSQR].qname.decode(errors="ignore").strip(".")
                queries[qname] = queries.get(qname, 0) + 1
            except Exception:
                continue

    if not queries:
        return f"📌 Nessuna query DNS valida trovata nel file `{pcap_filename}`."

    # Costruzione del Report
    msg = []
    msg.append("🔍 **DNS Analysis — Result Report**")
    msg.append(f"📁 File analizzato: `{pcap_filename}`")
    msg.append(f"📊 Query totali uniche: {len(queries)}")
    msg.append("")

    # Ordinamento per volume di richieste
    sorted_queries = sorted(queries.items(), key=lambda x: x[1], reverse=True)

    # Limite di visualizzazione per evitare messaggi troppo lunghi su Telegram
    for q, count in sorted_queries[:50]:
        msg.append(f"• `{q}` — {count} richieste")

    if len(sorted_queries) > 50:
        msg.append(f"\n*...e altre {len(sorted_queries) - 50} query minori.*")

    return "\n".join(msg)


