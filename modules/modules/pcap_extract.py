# ---------------------------------------------------------
# PCAP FILE EXTRACTOR — VERSIONE V4.3 (PATH SHIELD EDITION)
# ---------------------------------------------------------

import os
from scapy.all import rdpcap, Raw, TCP

BASE_EXTRACT_DIR = "/tmp/nanobot/extracted"

def get_extension(payload):
    """Rilevamento Magic Bytes per file comuni."""
    if payload.startswith(b"\x7fELF"): return "el"
    if payload.startswith(b"MZ"): return "exe"
    if payload.startswith(b"\x89PNG"): return "png"
    if payload.startswith(b"\xff\xd8"): return "jpg"
    if payload.startswith(b"%PDF"): return "pd"
    if payload.startswith(b"PK\x03\x04"): return "zip"
    return "bin"

def handle_pcap_extract(pcap_input):
    """
    EntryPoint per il Dispatcher Engine.
    Gestisce path diretti o oggetti dizionario provenienti dal core.
    """
    # 1. Type Guard: Protezione contro input di tipo dict dal Dispatcher
    if isinstance(pcap_input, dict):
        pcap_path = pcap_input.get('path', pcap_input.get('file_path', str(pcap_input)))
    else:
        pcap_path = pcap_input

    # 2. Sanitizzazione e validazione path
    pcap_path = str(pcap_path)
    if not os.path.exists(pcap_path):
        return f"❌ File PCAP non trovato: {pcap_path}"

    pcap_name = os.path.basename(pcap_path)
    session_dir = os.path.join(BASE_EXTRACT_DIR, f"extracted_{pcap_name}")
    os.makedirs(session_dir, exist_ok=True)

    try:
        # Caricamento del PCAP tramite Scapy
        packets = rdpcap(pcap_path)
    except Exception as e:
        return f"❌ Errore lettura Scapy: {str(e)}"

    extracted_count = 0
    total_size = 0

    # 3. Analisi dei pacchetti per estrazione HTTP Body
    for i, pkt in enumerate(packets):
        if Raw in pkt and TCP in pkt:
            raw_payload = bytes(pkt[Raw])

            # Cerca separatore header/body tipico di HTTP
            if b"HTTP/" in raw_payload and b"\r\n\r\n" in raw_payload:
                try:
                    _, body = raw_payload.split(b"\r\n\r\n", 1)
                    if len(body) > 32:
                        ext = get_extension(body)
                        filename = f"obj_{extracted_count + 1}.{ext}"
                        out_path = os.path.join(session_dir, filename)

                        with open(out_path, "wb") as f:
                            f.write(body)

                        extracted_count += 1
                        total_size += len(body)
                except Exception:
                    continue

    if extracted_count == 0:
        return "🔍 Nessun oggetto HTTP significativo trovato nel traffico catturato."

    return f"📦 Estratti {extracted_count} file in `{session_dir}` (Totale: {total_size} bytes)"

# --- ALIAS DI COMPATIBILITÀ PER PCAPGRAPH / PCAPSTORY ---
# Questo risolve gli ImportError caricando la stessa logica sotto i nomi attesi.
extract_files_from_pcap = handle_pcap_extract
