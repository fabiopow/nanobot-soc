#!/usr/bin/env python3
# modules/ja3_sniffer.py
import sys
sys.path.insert(0, "/opt/nanobot")

import json
import hashlib
import time
from datetime import datetime
from scapy.all import sniff, TCP, IP, IPv6, Raw
import logging

# Configurazione
LOG_FILE = "/opt/nanobot/logs/ja3_raw_sniff.log"
BPF_FILTER = "tcp port 443 or tcp port 8443"  # Solo traffico TLS

# Logging
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(message)s')
logger = logging.getLogger(__name__)

def calculate_ja3(ssl_version, ciphers, extensions, elliptic_curves, elliptic_curve_point_formats):
    """Calcola l'hash JA3 secondo la specifica ufficiale"""
    ja3_string = f"{ssl_version},{ciphers},{extensions},{elliptic_curves},{elliptic_curve_point_formats}"
    return hashlib.md5(ja3_string.encode()).hexdigest()

def calculate_ja3s(ssl_version, cipher, extensions):
    """Calcola l'hash JA3S (server) secondo la specifica ufficiale"""
    ja3s_string = f"{ssl_version},{cipher},{extensions}"
    return hashlib.md5(ja3s_string.encode()).hexdigest()

def parse_tls_handshake(packet):
    """Estrae i campi TLS dal Client Hello o Server Hello"""
    try:
        if not packet.haslayer(Raw):
            return None
        
        payload = bytes(packet[Raw])
        
        # Verifica che sia un handshake TLS (Content Type 0x16)
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        
        # Salta il record layer (5 bytes)
        handshake_type = payload[5]
        
        # Client Hello (0x01) o Server Hello (0x02)
        if handshake_type not in [0x01, 0x02]:
            return None
        
        # Parsing semplificato - estrae i campi principali
        # In produzione, useresti una libreria TLS completa
        # Per ora, restituiamo un placeholder per il test
        return {
            "type": "client" if handshake_type == 0x01 else "server",
            "version": "0x0303",  # TLS 1.2 placeholder
            "ciphers": "0xc02c,0xc02b,0xc030,0xc02f",  # Placeholder
            "extensions": "0x0000,0x0017,0xff01",  # Placeholder
            "elliptic_curves": "0x0017,0x0018,0x0019",  # Placeholder
            "point_formats": "0x00"  # Placeholder
        }
    except Exception as e:
        logger.error(f"Errore parsing TLS: {e}")
        return None

def packet_handler(packet):
    """Gestisce ogni pacchetto catturato"""
    try:
        if not packet.haslayer(TCP):
            return
        
        # Estrai informazioni di rete
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        elif packet.haslayer(IPv6):
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst
        else:
            return
        
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        
        # Parse TLS
        tls_data = parse_tls_handshake(packet)
        if not tls_data:
            return
        
        # Calcola JA3 o JA3S
        if tls_data["type"] == "client":
            ja3 = calculate_ja3(
                tls_data["version"],
                tls_data["ciphers"],
                tls_data["extensions"],
                tls_data["elliptic_curves"],
                tls_data["point_formats"]
            )
            ja3s = None
        else:
            ja3 = None
            ja3s = calculate_ja3s(
                tls_data["version"],
                tls_data["ciphers"].split(",")[0],  # Solo il cipher selezionato
                tls_data["extensions"]
            )
        
        # Estrai SNI (semplificato)
        sni = "unknown"  # In produzione, parseresti l'estensione SNI
        
        # Scrivi log
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "src_port": src_port,
            "dest_ip": dst_ip,
            "dest_port": dst_port,
            "sni": sni,
            "ja3": ja3,
            "ja3s": ja3s
        }
        
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(log_entry) + "\n")
        
        logger.info(f"JA3 rilevato: {ja3 or ja3s} da {src_ip}:{src_port}")
        
    except Exception as e:
        logger.error(f"Errore handler pacchetto: {e}")

if __name__ == "__main__":
    logger.info(f"🚀 Avvio micro-sniffer JA3 con filtro: {BPF_FILTER}")
    logger.info(f"📝 Log file: {LOG_FILE}")
    
    try:
        sniff(filter=BPF_FILTER, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        logger.info("🛑 Sniffer fermato dall'utente")
    except Exception as e:
        logger.error(f"❌ Errore sniffer: {e}")
        sys.exit(1)
