# /opt/nanobot/modules/tls_ja3.py
# ---------------------------------------------------------
# TLS FINGERPRINTING — VERSIONE V4.2 (ANTI-GREASE)
# ---------------------------------------------------------

from scapy.all import rdpcap, Raw
import hashlib

def md5_hash(value: str) -> str:
    return hashlib.md5(value.encode()).hexdigest()

def is_grease(val):
    """Identifica i valori GREASE (RFC 8701) da ignorare nel calcolo JA3."""
    return (val & 0x0f0f) == 0x0a0a

def parse_client_hello(data: bytes):
    """Parsing robusto del ClientHello per estrarre JA3."""
    try:
        # Controllo minimo: Handshake (0x16) e versione record
        if len(data) < 44 or data[0] != 0x16:
            return None, None

        # Handshake Type: ClientHello (0x01)
        if data[5] != 0x01:
            return None, None

        # TLS Version (Handshake layer)
        version = f"{data[9] * 256 + data[10]}"

        # Skip Session ID
        sid_len = data[43]
        idx = 44 + sid_len

        # Cipher Suites
        cs_len = data[idx] * 256 + data[idx+1]
        idx += 2
        ciphers = []
        for i in range(0, cs_len, 2):
            c = data[idx+i] * 256 + data[idx+i+1]
            if not is_grease(c):
                ciphers.append(str(c))
        idx += cs_len

        # Compression Methods
        comp_len = data[idx]
        idx += 1 + comp_len

        # Extensions
        if idx + 2 > len(data): return None, None
        ext_len = data[idx] * 256 + data[idx+1]
        idx += 2

        exts, curves, ec_fmt = [], [], []
        end = idx + ext_len

        while idx + 4 <= end and idx + 4 <= len(data):
            ext_type = data[idx] * 256 + data[idx+1]
            ext_size = data[idx+2] * 256 + data[idx+3]
            idx += 4

            if not is_grease(ext_type):
                exts.append(str(ext_type))

            # Elliptic Curves (Support Group)
            if ext_type == 10:
                ec_len = data[idx] * 256 + data[idx+1]
                idx_c = idx + 2
                for i in range(0, ec_len, 2):
                    g = data[idx_c+i] * 256 + data[idx_c+i+1]
                    if not is_grease(g):
                        curves.append(str(g))

            # EC Point Formats
            elif ext_type == 11:
                fmt_len = data[idx]
                for i in range(fmt_len):
                    ec_fmt.append(str(data[idx+1+i]))

            idx += ext_size

        ja3_str = f"{version},{'-'.join(ciphers)},{'-'.join(exts)},{'-'.join(curves)},{'-'.join(ec_fmt)}"
        return md5_hash(ja3_str), ja3_str
    except Exception:
        return None, None

def parse_server_hello(data: bytes):
    """Parsing del ServerHello per JA3S."""
    try:
        if len(data) < 44 or data[0] != 0x16 or data[5] != 0x02:
            return None, None

        version = f"{data[9] * 256 + data[10]}"
        sid_len = data[43]
        idx = 44 + sid_len

        # Cipher Suite (singola in ServerHello)
        cipher = data[idx] * 256 + data[idx+1]
        idx += 2 + 1 # Skip cipher e compression

        ext_len = data[idx] * 256 + data[idx+1]
        idx += 2
        exts = []
        end = idx + ext_len

        while idx + 4 <= end and idx + 4 <= len(data):
            ext_type = data[idx] * 256 + data[idx+1]
            ext_size = data[idx+2] * 256 + data[idx+3]
            if not is_grease(ext_type):
                exts.append(str(ext_type))
            idx += 4 + ext_size

        ja3s_str = f"{version},{cipher},{'-'.join(exts)}"
        return md5_hash(ja3s_str), ja3s_str
    except Exception:
        return None, None

def analyze_tls(pcap_path):
    """
    Funzione principale richiamata dal Dispatcher.
    Carica il PCAP e analizza i fingerprint JA3/S.
    """
    ja3_map, ja3s_map = {}, {}

    try:
        # Carica i pacchetti dal file fornito dal dispatcher
        packets = rdpcap(pcap_path)

        for pkt in packets:
            if pkt.haslayer(Raw):
                payload = bytes(pkt[Raw])

                # Analisi ClientHello (JA3)
                h, raw = parse_client_hello(payload)
                if h:
                    ja3_map[h] = raw

                # Analisi ServerHello (JA3S)
                h_s, raw_s = parse_server_hello(payload)
                if h_s:
                    ja3s_map[h_s] = raw_s

        # Formattazione dell'output per il bot
        if not ja3_map and not ja3s_map:
            return "🔍 Nessun handshake TLS (Client/Server Hello) trovato nel sample."

        report = ["🧬 **Analisi TLS Fingerprinting (JA3/S)**\n"]

        if ja3_map:
            report.append("👤 **Client Fingerprints (JA3):**")
            for h, raw in ja3_map.items():
                report.append(f"• `{h}`\n  └ _Raw:_ `{raw}`")

        if ja3s_map:
            report.append("\n🖥️ **Server Fingerprints (JA3S):**")
            for h, raw in ja3s_map.items():
                report.append(f"• `{h}`\n  └ _Raw:_ `{raw}`")

        return "\n".join(report)

    except Exception as e:
        return f"❌ Errore durante l'analisi TLS: {str(e)}"
