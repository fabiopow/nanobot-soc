# modules/pcap_timeline.py

from scapy.all import IP, TCP, UDP, DNS, Raw
from datetime import datetime

def format_ts(pkt):
    """Converte timestamp (anche EDecimal) in HH:MM:SS.mmm"""
    ts_float = float(pkt.time)  # conversione sicura
    ts = datetime.fromtimestamp(ts_float)
    return ts.strftime("%H:%M:%S.%")[:-3]

def build_timeline(packets):
    """
    Genera una timeline leggibile degli eventi principali nel PCAP.
    Modulo isolato, non modifica nulla del sistema.
    """
    timeline = []

    for pkt in packets:
        ts = format_ts(pkt)

        # DNS
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
            qname = pkt[DNS].qd.qname.decode(errors="ignore")
            timeline.append((pkt.time, f"{ts} — DNS query: {qname}"))

        # TCP handshake
        if pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"

            if flags == "S":
                timeline.append((pkt.time, f"{ts} — TCP SYN {src} → {dst}"))
            elif flags == "SA":
                timeline.append((pkt.time, f"{ts} — TCP SYN/ACK {src} → {dst}"))
            elif flags == "A":
                timeline.append((pkt.time, f"{ts} — TCP ACK {src} → {dst}"))

        # HTTP (grezzo)
        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw])
            if b"HTTP" in raw or b"GET " in raw or b"POST " in raw:
                line = raw.split(b"\r\n", 1)[0].decode(errors="ignore")
                timeline.append((pkt.time, f"{ts} — HTTP: {line}"))

    # Ordina per timestamp
    timeline.sort(key=lambda x: x[0])

    # Ritorna solo la parte testuale
    return [entry[1] for entry in timeline]
