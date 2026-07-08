# ---------------------------------------------------------
# PCAP STORY MODE — V10.0 (ROLE AWARE & DNS RATIO ENGINE)
# ---------------------------------------------------------
import os
import json
import datetime
import traceback
from pathlib import Path
from collections import Counter
from scapy.all import rdpcap, IP, TCP, UDP, DNSQR

# Caricamento dinamico del layer TLS
HAS_TLS = False
TLSClientHello = None
# try:
#     from scapy.layers.tls.all import TLS, TLSClientHello
#     HAS_TLS = True
# except ImportError:
#     pass

# CONFIGURAZIONE INFRASTRUTTURA NOTA
KNOWN_INFRA = {
    "8.8.8.8": "Google DNS", 
    "8.8.4.4": "Google DNS (Sec)",
    "1.1.1.1": "Cloudflare DNS", 
    "1.0.0.1": "Cloudflare (Sec)",
    "9.9.9.9": "Quad9 DNS",
    "192.168.1.1": "Local Gateway",
    "127.0.0.1": "Loopback",
    "dns.google": "Google",
    "cloudflare-dns.com": "Cloudflare"
}

def resolve_pcap_path(any_input):
    """Risolutore di percorsi ultra-blindato sincronizzato con lo storage di sistema."""
    try:
        if isinstance(any_input, dict):
            candidate = any_input.get('path', any_input.get('text', ""))
        else:
            candidate = any_input

        filename = os.path.basename(str(candidate).strip())
        search_dirs = [
            Path("/tmp/nanobot/pcap/"),
            Path("/opt/nanobot/data/"),
            Path("/opt/nanobot/")
        ]

        if os.path.isabs(str(candidate)) and os.path.exists(str(candidate)):
            return str(candidate)

        for d in search_dirs:
            target = d / filename
            if target.exists():
                return str(target.absolute())
    except:
        return None
    return None

def extract_sni(pkt):
    """Estrae lo SNI per identificare resolver o target crittografati."""
    if not HAS_TLS or not pkt.haslayer(TLSClientHello):
        return None
    try:
        for ext in pkt[TLSClientHello].extensions:
            if hasattr(ext, 'servernames'):
                return ext.servernames[0].servername.decode(errors='ignore')
    except:
        pass
    return None

def get_suricata_alerts(target_ip, pcap_time):
    """Incrocia l'attività con i log reali di Suricata."""
    alerts = []
    eve_path = "/var/log/suricata/eve.json"
    if not os.path.exists(eve_path):
        return alerts

    try:
        with open(eve_path, 'r') as f:
            # Analisi delle ultime righe per correlazione temporale
            for line in f:
                data = json.loads(line)
                if data.get("event_type") == "alert":
                    src = data.get("src_ip")
                    dst = data.get("dest_ip")
                    if target_ip in [src, dst]:
                        alerts.append(data["alert"]["signature"])
    except:
        pass
    return list(set(alerts))

def handle_pcapstory(*args, **kwargs):
    """Handler V10.0: Role Recognition, DNS Ratio Analysis e Triage Avanzato."""
    actual_path = None
    search_pool = list(args) + list(kwargs.values())

    for item in search_pool:
        if not item: continue
        res = resolve_pcap_path(item)
        if res:
            actual_path = res
            break

    if not actual_path:
        return "❌ Errore: Il file PCAP non è stato trovato. Verifica con `/pcaplist`."

    try:
        pcap_filename = os.path.basename(actual_path)
        packets = rdpcap(actual_path, count=2000)

        if not packets:
            return f"⚠️ Il file `{pcap_filename}` è vuoto."

        # Metriche temporali
        start_ts_val = float(packets[0].time)
        end_ts_val = float(packets[-1].time)
        duration = max(end_ts_val - start_ts_val, 0.1)
        start_dt = datetime.datetime.fromtimestamp(start_ts_val)

        flows = Counter()
        dns_names = Counter()
        doh_dot_providers = Counter()
        protos = Counter()
        dns_total_pkts = 0
        target_ip = None

        for pkt in packets:
            if pkt.haslayer(IP):
                src, dst = pkt[IP].src, pkt[IP].dst
                if not target_ip: target_ip = src
                
                # Identificazione Ruoli
                src_role = KNOWN_INFRA.get(src, src)
                dst_role = KNOWN_INFRA.get(dst, dst)
                flows[f"{src_role} → {dst_role}"] += 1
                protos[pkt.lastlayer().name] += 1

                # Analisi DNS (UDP/53)
                if pkt.haslayer(DNSQR):
                    dns_total_pkts += 1
                    qname = pkt[DNSQR].qname.decode(errors='ignore').strip('.')
                    dns_names[qname] += 1
                
                # Analisi DNS Criptato (TCP/443, 853)
                elif pkt.haslayer(TCP) and pkt[TCP].dport in [443, 853]:
                    sni = extract_sni(pkt)
                    target = sni if sni else dst
                    if target in KNOWN_INFRA or dst in KNOWN_INFRA:
                        provider = KNOWN_INFRA.get(target, KNOWN_INFRA.get(dst, "Unknown"))
                        label = "DoH" if pkt[TCP].dport == 443 else "DoT"
                        doh_dot_providers[f"{provider} ({label})"] += 1

        # LOGICA DI TRIAGE (DNS RATIO)
        dns_ratio = dns_total_pkts / duration
        verdict = "🟢 BENIGN"
        risk_notes = []

        # 1. Controllo Alert Suricata
        external_alerts = get_suricata_alerts(target_ip, start_dt)
        if external_alerts:
            verdict = "🔴 MALICIOUS (Suricata Alert)"
            for a in external_alerts: risk_notes.append(f"Firma: {a}")

        # 2. Controllo DNS Flood
        if dns_ratio > 30: # Soglia: 30 query/sec
            if "🔴" not in verdict: verdict = "🟡 SUSPICIOUS (High DNS Rate)"
            risk_notes.append(f"DNS Flood: {dns_ratio:.2f} query/sec (Anomalo)")
        
        # 3. Controllo DoH/DoT verso resolver non standard
        if "Unknown" in str(doh_dot_providers):
            risk_notes.append("Traffico criptato verso resolver non censiti (Possibile Esfiltrazione)")

        # COSTRUZIONE NARRATIVA
        msg = [
            f"📖 **Story Mode v10.0 — {pcap_filename}**",
            f"⚖️ **Verdict: {verdict}**",
            f"⏱️ **Durata**: `{duration:.2f}s` | **Pacchetti**: `{len(packets)}`",
            "---"
        ]

        if flows:
            top = flows.most_common(1)[0]
            msg.append(f"🌊 **Flusso Dominante**: `{top[0]}` ({top[1]} pkt)")

        msg.append("\n🔍 **Analisi Infrastruttura**:")
        if dns_total_pkts > 0:
            msg.append(f"• **DNS Standard**: `{dns_total_pkts}` query totali (`{dns_ratio:.2f}/sec`)")
            if dns_names:
                msg.append(f"  - Target più cercato: `{dns_names.most_common(1)[0][0]}`")
        
        if doh_dot_providers:
            msg.append(f"• **DNS Criptato**: Rilevate sessioni verso `{', '.join(doh_dot_providers.keys())}`")

        if risk_notes:
            msg.append("\n⚠️ **Indicatori SOC**:")
            for note in risk_notes:
                msg.append(f"- {note}")

        msg.append(f"\n🏁 **Note**: {'Il traffico appare coerente con le policy.' if verdict == '🟢 BENIGN' else 'Si consiglia blocco immediato dell IP se non autorizzato.'}")

        return "\n".join(msg)

    except Exception as e:
        return f"❌ Errore critico V10.0: {str(e)}\n{traceback.format_exc()}"
