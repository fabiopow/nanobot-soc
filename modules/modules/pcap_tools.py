import json
import base64
import os
from datetime import datetime
from scapy.all import PcapWriter, Ether

EVE_PATH = "/var/log/suricata/eve.json"
OUTPUT_DIR = "/tmp/nanobot/pcap/"

# Limite massimo directory PCAP: 1 GB
MAX_PCAP_SIZE = 1 * 1024 * 1024 * 1024  # 1 GB


def ensure_output_dir():
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR, exist_ok=True)


def cleanup_pcap_directory():
    """
    Mantiene la directory PCAP sotto 1 GB eliminando i file più vecchi.
    """
    try:
        if not os.path.exists(OUTPUT_DIR):
            return

        # Lista file .pcap con timestamp
        files = [
            (os.path.join(OUTPUT_DIR, f), os.path.getmtime(os.path.join(OUTPUT_DIR, f)))
            for f in os.listdir(OUTPUT_DIR)
            if f.endswith(".pcap")
        ]

        # Calcola dimensione totale
        total_size = sum(os.path.getsize(f[0]) for f in files)

        # Se siamo sotto il limite → tutto ok
        if total_size <= MAX_PCAP_SIZE:
            return

        # Ordina dal più vecchio al più recente
        files.sort(key=lambda x: x[1])

        # Elimina file finché non scendiamo sotto il limite
        for filepath, _ in files:
            if total_size <= MAX_PCAP_SIZE:
                break
            try:
                size = os.path.getsize(filepath)
                os.remove(filepath)
                total_size -= size
            except:
                continue

    except Exception:
        pass


def extract_packets_from_eve(ip):
    """
    Estrae tutti i pacchetti Base64 relativi a un IP da eve.json.
    Compatibile con Suricata 7 (tagged-packets).
    """
    packets = []
    try:
        with open(EVE_PATH, "r") as f:
            for line in f:
                try:
                    event = json.loads(line)
                except:
                    continue

                # Filtra solo alert
                if event.get("event_type") != "alert":
                    continue

                # Controlla se l'IP è coinvolto
                src = event.get("src_ip")
                dst = event.get("dest_ip")
                if ip != src and ip != dst:
                    continue

                # Estrai pacchetti tagged
                tagged = event.get("packet")
                if tagged:
                    packets.append(tagged)

    except FileNotFoundError:
        return []

    return packets


def decode_base64_packets(packets):
    """
    Decodifica i pacchetti Base64 in byte raw.
    """
    decoded = []
    for p in packets:
        try:
            raw = base64.b64decode(p)
            decoded.append(raw)
        except:
            continue
    return decoded


def build_pcap(ip, raw_packets):
    """
    Ricostruisce un file PCAP valido usando Scapy.
    """
    ensure_output_dir()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = f"{OUTPUT_DIR}{ip}_{timestamp}.pcap"

    writer = PcapWriter(output_path, append=False, sync=True)

    for raw in raw_packets:
        try:
            pkt = Ether(raw)
            writer.write(pkt)
        except:
            continue

    writer.close()

    # Cleanup automatico dopo ogni generazione
    cleanup_pcap_directory()

    return output_path


def generate_wireshark_filter(ip):
    """
    Genera filtri utili per Wireshark.
    """
    return f"(ip.src == {ip}) || (ip.dst == {ip})"


def summarize_pcap(raw_packets):
    """
    Analisi semplice dei pacchetti estratti.
    """
    summary = {
        "total_packets": len(raw_packets),
        "approx_size_kb": round(sum(len(p) for p in raw_packets) / 1024, 2)
    }
    return summary
