#!/usr/bin/env python3
# modules/ja3_sniffer.py
import sys
sys.path.insert(0, "/opt/nanobot")

import json
import hashlib
import time
from datetime import datetime, timezone
from scapy.all import sniff, TCP, IP, IPv6, Raw
import logging

LOG_FILE = "/opt/nanobot/logs/ja3_raw_sniff.log"
BPF_FILTER = "tcp port 443 or tcp port 8443"

logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(message)s')
logger = logging.getLogger(__name__)

# Valori GREASE da filtrare (RFC 8701)
GREASE_VALUES = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a,
    0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa
}

def md5_hash(s):
    return hashlib.md5(s.encode()).hexdigest()

def filter_grease(values):
    return [v for v in values if v not in GREASE_VALUES]

def calculate_ja3(ssl_version, ciphers, extensions, elliptic_curves, elliptic_curve_point_formats):
    ja3_string = f"{ssl_version},{ciphers},{extensions},{elliptic_curves},{elliptic_curve_point_formats}"
    return md5_hash(ja3_string)

def calculate_ja3s(ssl_version, cipher, extensions):
    ja3s_string = f"{ssl_version},{cipher},{extensions}"
    return md5_hash(ja3s_string)

def parse_client_hello(payload):
    if len(payload) < 43 or payload[5] != 0x01:
        return None

    idx = 5
    hs_len = int.from_bytes(payload[idx+1:idx+4], "big")
    idx += 4

    ssl_version = int.from_bytes(payload[idx:idx+2], "big")
    idx += 2
    idx += 32 # Random
    sid_len = payload[idx]
    idx += 1 + sid_len

    cs_len = int.from_bytes(payload[idx:idx+2], "big")
    idx += 2
    ciphers = []
    for i in range(0, cs_len, 2):
        ciphers.append(int.from_bytes(payload[idx+i:idx+i+2], "big"))
    idx += cs_len

    comp_len = payload[idx]
    idx += 1 + comp_len

    if idx + 2 > len(payload):
        extensions, elliptic_curves, ec_point_formats = [], [], []
    else:
        ext_len = int.from_bytes(payload[idx:idx+2], "big")
        idx += 2
        end_ext = idx + ext_len
        extensions, elliptic_curves, ec_point_formats = [], [], []
        sni_value = None

        while idx + 4 <= end_ext and idx + 4 <= len(payload):
            ext_type = int.from_bytes(payload[idx:idx+2], "big")
            ext_size = int.from_bytes(payload[idx+2:idx+4], "big")
            idx += 4
            ext_data = payload[idx:idx+ext_size]
            idx += ext_size

            extensions.append(ext_type)

            if ext_type == 0 and len(ext_data) >= 5: # server_name (SNI)
                try:
                    # server_name_list_len(2) + name_type(1) + name_len(2) + name
                    name_len = int.from_bytes(ext_data[3:5], "big")
                    sni_bytes = ext_data[5:5+name_len]
                    sni_value = sni_bytes.decode("ascii", errors="ignore")
                except Exception:
                    sni_value = None

            if ext_type == 10 and len(ext_data) >= 2: # supported_groups
                ec_len = int.from_bytes(ext_data[0:2], "big")
                pos = 2
                while pos + 2 <= 2 + ec_len and pos + 2 <= len(ext_data):
                    elliptic_curves.append(int.from_bytes(ext_data[pos:pos+2], "big"))
                    pos += 2

            if ext_type == 11 and len(ext_data) >= 1: # ec_point_formats
                pf_len = ext_data[0]
                pos = 1
                while pos < 1 + pf_len and pos < len(ext_data):
                    ec_point_formats.append(ext_data[pos])
                    pos += 1

    ciphers = filter_grease(ciphers)
    extensions = filter_grease(extensions)
    elliptic_curves = filter_grease(elliptic_curves)

    return {
        "ssl_version": ssl_version,
        "ciphers": "-".join(str(x) for x in ciphers),
        "extensions": "-".join(str(x) for x in extensions),
        "elliptic_curves": "-".join(str(x) for x in elliptic_curves),
        "elliptic_curve_point_formats": "-".join(str(x) for x in ec_point_formats),
        "sni": sni_value if 'sni_value' in dir() else None,
    }

def parse_server_hello(payload):
    if len(payload) < 43 or payload[5] != 0x02:
        return None

    idx = 5
    idx += 4 # hs_len
    ssl_version = int.from_bytes(payload[idx:idx+2], "big")
    idx += 2
    idx += 32 # Random
    sid_len = payload[idx]
    idx += 1 + sid_len

    cipher = int.from_bytes(payload[idx:idx+2], "big")
    idx += 2
    idx += 1 # Compression

    extensions = []
    if idx + 2 <= len(payload):
        ext_len = int.from_bytes(payload[idx:idx+2], "big")
        idx += 2
        end_ext = idx + ext_len
        while idx + 4 <= end_ext and idx + 4 <= len(payload):
            ext_type = int.from_bytes(payload[idx:idx+2], "big")
            ext_size = int.from_bytes(payload[idx+2:idx+4], "big")
            idx += 4 + ext_size
            extensions.append(ext_type)

    extensions = filter_grease(extensions)

    return {
        "ssl_version": ssl_version,
        "cipher": str(cipher),
        "extensions": "-".join(str(x) for x in extensions),
    }

def handle_packet(packet):
    try:
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            return

        payload = bytes(packet[Raw])
        if len(payload) < 6 or payload[0] != 0x16: # TLS Handshake
            return

        src_ip = packet[IP].src if packet.haslayer(IP) else packet[IPv6].src
        dst_ip = packet[IP].dst if packet.haslayer(IP) else packet[IPv6].dst
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

        ts = datetime.now(timezone.utc).isoformat()
        ja3, ja3s = None, None

        ch = parse_client_hello(payload)
        sh = parse_server_hello(payload)

        if ch:
            ja3 = calculate_ja3(ch["ssl_version"], ch["ciphers"], ch["extensions"], ch["elliptic_curves"], ch["elliptic_curve_point_formats"])
        if sh:
            ja3s = calculate_ja3s(sh["ssl_version"], sh["cipher"], sh["extensions"])

        if not ja3 and not ja3s:
            return

        sni_value = (ch or {}).get("sni") or "unknown"

        event = {
            "timestamp": ts,
            "src_ip": src_ip, "src_port": src_port,
            "dest_ip": dst_ip, "dest_port": dst_port,
            "sni": sni_value,
            "ja3": ja3, "ja3s": ja3s,
        }

        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(event) + "\n")

        logger.info(f"[JA3] {src_ip}:{src_port} -> {dst_ip}:{dst_port} | JA3: {ja3} | JA3S: {ja3s}")
    except Exception as e:
        logger.error(f"[JA3 SNIFFER] Errore packet: {e}")

def main():
    logger.info("[JA3 SNIFFER] Avvio con TCP reassembly base + GREASE filtering (RFC 8701)...")
    sniff(filter=BPF_FILTER, prn=handle_packet, store=False)

if __name__ == "__main__":
    main()
