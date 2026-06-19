# modules/hunt/hunt_tunnel.py
# Hunt Engine - Tunneling & Exfiltration Detection (v4.6.3-Stable)

import math
import logging
from collections import Counter
from modules import threat_hunting as hunting
from modules.intelligence_v2 import IntelligenceV2
# Nota: calculate_dns_anomaly può essere usato per cross-check futuro

intel = IntelligenceV2()
logger = logging.getLogger("nanobot")

# ============================================================
#  UTILS
# ============================================================

def is_private_ip(ip):
    """Verifica se l'IP è RFC1918, Loopback o Link-Local IPv6."""
    if not ip or not isinstance(ip, str): 
        return False
    if ip.startswith(("127.", "192.168.", "10.", "169.254.", "fe80:", "::1")):
        return True
    if ip.startswith("172."):
        try:
            parts = ip.split('.')
            return 16 <= int(parts[1]) <= 31
        except: return False
    return False

# ============================================================
#  DETECTION ENGINES
# ============================================================

def detect_dns_tunnel(events):
    """Analisi entropia e frequenza DNS con Whitelist Persona-Aware."""
    suspects = {}
    WHITELIST = ["telegram.org", "microsoft.com", "google.com", "ddns.net", "akamai.net", "cloudflare.com"]
    SUSPICIOUS_TYPES = ["TXT", "NULL", "CNAME", "SRV"]

    for e in events:
        # Normalizzazione eventi (Suricata raw o aggregati)
        raw = e.get("raw", []) if isinstance(e, dict) and "raw" in e else [e]
        for ev in raw:
            if not isinstance(ev, dict) or ev.get("event_type") != "dns":
                continue

            dns = ev.get("dns", {})
            qname = dns.get("rrname") or dns.get("query")
            if not qname or any(w in qname for w in WHITELIST):
                continue

            rtype = str(dns.get("rrtype") or "A").upper()
            entropy = intel.calculate_shannon_entropy(qname)

            s = suspects.setdefault(qname, {"count": 0, "len": len(qname), "ent": entropy, "types": set()})
            s["count"] += 1
            s["types"].add(rtype)

    results = []
    for q, s in suspects.items():
        score = 0
        if any(t in SUSPICIOUS_TYPES for t in s["types"]): score += 30
        if s["ent"] > 4.5: score += 40  # Soglia entropia leggermente alzata per evitare falsi positivi
        if s["len"] > 70: score += 15
        if s["count"] > 100: score += 15
        
        if score > 35:
            results.append((q, score, s))
    return sorted(results, key=lambda x: x[1], reverse=True)[:5]

def detect_tls_tunnel(events):
    """Identifica asimmetria di traffico (Exfiltration) su TLS."""
    suspects = {}
    for e in events:
        raw = e.get("raw", []) if isinstance(e, dict) and "raw" in e else [e]
        for ev in raw:
            if not isinstance(ev, dict) or ev.get("event_type") not in ["tls", "flow"]:
                continue
            
            dst = ev.get("dest_ip")
            if is_private_ip(dst): continue

            flow = ev.get("flow", {})
            up = flow.get("bytes_toserver", 0)
            down = flow.get("bytes_toclient", 0)
            
            if up < 20000: continue # Alzata soglia minima a 20KB per ignorare l'handshake

            ratio = up / (down if down > 0 else 1)
            sni = ev.get("tls", {}).get("sni") or "N/D"
            key = (ev.get("src_ip"), dst)

            s = suspects.setdefault(key, {"count": 0, "total_up": 0, "max_ratio": 0, "sni": sni})
            s["count"] += 1
            s["total_up"] += up
            s["max_ratio"] = max(s["max_ratio"], ratio)

    results = []
    for (src, dst), s in suspects.items():
        score = 0
        if s["max_ratio"] > 25: score += 40
        if s["total_up"] > 10_000_000: score += 30 # > 10MB upload
        if s["sni"] == "N/D": score += 20
        if score > 40:
            results.append((src, dst, score, s))
    return sorted(results, key=lambda x: x[2], reverse=True)[:5]

def detect_quic_tunnel(events):
    """Rileva traffico QUIC/UDP massivo non-standard."""
    destinations = {}
    for e in events:
        raw = e.get("raw", []) if isinstance(e, dict) and "raw" in e else [e]
        for ev in raw:
            if not isinstance(ev, dict): continue
            if not (ev.get("proto") == "UDP" or ev.get("app_proto") == "quic"): continue
            
            dest = ev.get("dest_ip")
            if not dest or is_private_ip(dest): continue

            flow = ev.get("flow", {})
            traffic = flow.get("bytes_toserver", 0) + flow.get("bytes_toclient", 0)
            
            d = destinations.setdefault(dest, {"count": 0, "bytes": 0})
            d["count"] += 1
            d["bytes"] += traffic

    tunnels = []
    for dest, stats in destinations.items():
        if stats["count"] > 100: # Soglia flussi UDP
            score = 0.4
            if stats["bytes"] > 5_000_000: score += 0.4
            tunnels.append({
                "dest_ip": dest,
                "score": score,
                "reason": f"UDP Flood: {stats['count']} flow ({stats['bytes']/1024/1024:.1f}MB)"
            })
    return sorted(tunnels, key=lambda x: x['score'], reverse=True)

# ============================================================
#  REPORTING & HANDLER
# ============================================================

def build_tunnel_report(pattern, dns_tun, tls_tun, quic_tun):
    report = "🛰️ **HUNT TUNNEL v4.6.3 — XDR INTEGRATED**\n"
    report += "━━━━━━━━━━━━━━━━━━━━\n"
    report += f"🎯 Target Pattern: `{pattern}`\n\n"

    if not any([dns_tun, tls_tun, quic_tun]):
        return report + "✅ **Verdetto**: NOMINALE\n_Nessun tunnel malevolo rilevato nei flussi analizzati._"

    if dns_tun:
        report += "🔵 **DNS ANOMALIES**\n"
        for q, score, s in dns_tun:
            report += f"• `{q[:35]}...` (Risk: {score})\n"
            report += f"  └ Entropia: `{s['ent']:.2f}` | Query: `{s['count']}`\n"
        report += "\n"

    if tls_tun:
        report += "🔐 **TLS ASYMMETRY (Exfiltration)**\n"
        for src, dst, score, s in tls_tun:
            report += f"• `{dst}` (Risk: {score})\n"
            report += f"  └ Up: `{s['total_up']/1024/1024:.1f}MB` | Ratio: `{s['max_ratio']:.1f}x`\n"

    if quic_tun:
        report += "\n⚡ **QUIC/UDP TUNNELS**\n"
        for t in quic_tun:
            report += f"• `{t['dest_ip']}` (Risk: {int(t['score']*100)})\n"
            report += f"  └ {t['reason']}\n"

    report += "\n⚠️ *Nota:* Filtro Persona attivo (Telegram/Google ignorati)."
    return report

def handle_hunttunnel(parts, send_message):
    if len(parts) < 2:
        return send_message("Uso: /hunttunnel <ip_o_pattern>")

    pattern = parts[1].strip()
    events = hunting.hunt(pattern) # Assumendo che hunting.hunt gestisca il pattern IP

    if not events:
        return send_message(f"Nessun dato per `{pattern}`")

    dns_tun = detect_dns_tunnel(events)
    tls_tun = detect_tls_tunnel(events)
    quic_tun = detect_quic_tunnel(events)

    report = build_tunnel_report(pattern, dns_tun, tls_tun, quic_tun)
    send_message(report)
