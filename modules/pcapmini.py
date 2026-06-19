import os
from scapy.all import rdpcap
from pathlib import Path

# Fallback se non iniettato dal dispatcher
PCAP_STORAGE = "/tmp/nanobot/pcap/"

def handle_pcapmini(pcap_input: str):
    """
    Mini-report evoluto: accetta sia ID numerico che nome file.
    """
    storage = globals().get('PCAP_STORAGE', PCAP_STORAGE)
    
    # 1. Recupero lista file per gestione ID numerico
    files = sorted(
        [f for f in os.listdir(storage) if f.endswith(".pcap")],
        key=lambda x: os.path.getmtime(os.path.join(storage, x)),
        reverse=True
    )

    filename = None
    pcap_id_display = pcap_input

    # 2. Logica di identificazione: Numero o Nome?
    if pcap_input.isdigit():
        idx = int(pcap_input) - 1
        if 0 <= idx < len(files):
            filename = files[idx]
        else:
            return f"❌ ID numerico `{pcap_input}` fuori range (1-{len(files)})."
    else:
        # Se è un nome file, verifichiamo che esista
        filename = os.path.basename(pcap_input)
    
    path = os.path.join(storage, filename)

    if not os.path.exists(path):
        return f"❌ File non trovato: `{filename}`"

    # 3. Analisi pacchetti
    try:
        # Carichiamo i primi 500 per performance e triage
        packets = rdpcap(path, count=500)
    except Exception as e:
        return f"❌ Errore lettura Scapy: {e}"

    total_pkts = len(packets)
    if total_pkts == 0:
        return f"📦 Il file `{filename}` è vuoto."

    # 4. Triage SOC & Intelligence
    protos = {}
    for pkt in packets:
        layer = pkt.lastlayer().name
        protos[layer] = protos.get(layer, 0) + 1

    # Analisi rapida per Verdetto
    verdict = "🟢 BENIGN"
    if "DNS" in protos and protos["DNS"] > 100:
        verdict = "🟡 SUSPICIOUS (DNS Burst)"
    elif "Raw" in protos:
        verdict = "🟠 WARNING (Unknown Payload/Binary)"

    # 5. Output Narrativo
    size_kb = round(os.path.getsize(path) / 1024, 2)
    proto_details = ", ".join([f"**{k}**:{v}" for k, v in protos.items()])

    return (
        "🔬 **PCAP Mini-Triage**\n"
        f"⚖️ Verdetto: `{verdict}`\n"
        "--- \n"
        f"📁 File: `{filename}`\n"
        f"📊 Pacchetti: `{total_pkts}` (Sample 500)\n"
        f"🧩 Protocolli: {proto_details}\n\n"
        "📖 **Narrativa breve**: "
        f"{'Rilevata attività DNS massiva verso il target.' if 'DNS' in protos else 'Traffico di rete standard rilevato.'} "
        f"L'analisi dei primi pacchetti indica una prevalenza di protocollo {max(protos, key=protos.get)}."
    )
