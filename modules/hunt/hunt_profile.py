# modules/hunt/hunt_profile.py
# Hunt Engine - Persona Aware (v4.6.2)

import logging
from collections import Counter
import modules.intelligence as intel
from modules.profile import calculate_dns_anomaly
from modules.narrative_engine import generate_narrative

logger = logging.getLogger("nanobot")

def _clean_str(s):
    if not s: return "N/D"
    try: return str(s).encode('utf-8', 'ignore').decode('utf-8')
    except: return "N/D"

# ============================================================
#  HANDLE /HUNTIP  —  Persona Engine + XDR Fusion
# ============================================================

def handle_huntip(parts, send_message):
    """
    Analisi IP SOC-grade con Correlazione Processi e Verdetto Persona.
    """
    if len(parts) < 2:
        return send_message("Uso: /huntip <ip>")

    target_ip = parts[1].strip()
    
    # 1. Caricamento Eventi (Lookback 60m per coerenza XDR)
    events = intel.load_events(minutes=60)
    if not events:
        return send_message(f"Nessun log recente per `{target_ip}`")

    # Filtriamo gli eventi per l'IP target
    target_events = [
        e for e in events 
        if e.get("src_ip") == target_ip or e.get("dest_ip") == target_ip
    ]
    
    if not target_events:
        return send_message(f"Nessun evento trovato per `{target_ip}` nell'ultima ora.")

    # 2. XDR FUSION: Correlazione Processi Locali
    local_proc = None
    try:
        from modules.sensors.socket_shifter import build_socket_table
        _, process_list = build_socket_table()
        for p in process_list:
            if any(target_ip in str(conn) for conn in p.get('connections', [])):
                local_proc = p
                break
    except Exception as e:
        logger.debug(f"Socket correlation skipped: {e}")

    # 3. PERSONA ENGINE: Verdetto Comportamentale
    ratio, status, reasons = calculate_dns_anomaly(target_events)

    # 4. COSTRUZIONE REPORT DINAMICO
    lines = []
    lines.append(f"🎯 **IP PROFILE: {target_ip}**")
    lines.append("━━━━━━━━━━━━━━━━━━━━")

    # Status Persona
    status_icon = "🔴" if "CRITICO" in status else "🟡" if "STEALTH" in status else "🟢"
    lines.append(f"{status_icon} **Persona Status**: `{status}`")
    if reasons:
        lines.append(f"🧠 **Evidence**: `[{', '.join(reasons)}]`")
    lines.append(f"📊 **DNS Ratio**: `{ratio:.2f}`")
    
    # Sezione Processo (se l'IP è correlato a un'app locale)
    if local_proc:
        lines.append("────────────────────")
        lines.append("👤 **Processo Correlato (XDR)**")
        lines.append(f" • **Nome**: `{local_proc.get('name')}`")
        lines.append(f" • **PID**: `{local_proc.get('pid')}`")
        lines.append(f" • **User**: `{local_proc.get('username')}`")

    # 5. STATISTICHE RAPIDE
    lines.append("────────────────────")
    
    # Signature
    sigs = [e.get("alert", {}).get("signature") for e in target_events if e.get("alert")]
    if sigs:
        top_sig = Counter(sigs).most_common(1)[0]
        lines.append(f"🛡️ **Top Alert**: `{_clean_str(top_sig[0])[:40]}...`")

    # Domini
    domains = [e.get("dns", {}).get("rrname") for e in target_events if e.get("dns")]
    if domains:
        top_dom = Counter(domains).most_common(1)[0]
        lines.append(f"🌐 **Top Domain**: `{_clean_str(top_dom[0])}`")

    # 6. NARRATIVE (L'analisi del SOC Brain)
    try:
        narrative, _ = generate_narrative(target_ip, target_events)
        lines.append("\n💡 **SOC Insight**")
        lines.append(f"_{narrative[:250]}..._")
    except:
        pass

    lines.append("━━━━━━━━━━━━━━━━━━━━")
    lines.append(f"✅ Analisi completata ({len(target_events)} eventi)")

    return send_message("\n".join(lines))


# ============================================================
#  LE ALTRE FUNZIONI RIMANGONO IDENTICHE
# ============================================================

def build_top_signature_report(title, results, top_n=20):
    from collections import Counter

    sig_counts = Counter([r["signature"] for r in results])
    total = sum(sig_counts.values())

    top = sig_counts.most_common(top_n)
    other_count = total - sum([c for _, c in top])

    lines = []
    lines.append(f"🔍 {title}")
    lines.append(f"Eventi totali: *{total}*")
    lines.append(f"Signature uniche: *{len(sig_counts)}*")
    lines.append("──────────────────────────────\n")
    lines.append("*TOP SIGNATURE*")

    rank = 1
    for sig, count in top:
        perc = (count / total) * 100 if total > 0 else 0
        clean_sig = _clean_str(sig)
        lines.append(f"{rank}. `{clean_sig}` — {count} eventi ({perc:.1f}%)")
        rank += 1

    if other_count > 0:
        perc = (other_count / total) * 100 if total > 0 else 0
        lines.append(f"{rank}. *Altri* — {other_count} eventi ({perc:.1f}%)")

    return "\n".join(lines)


def handle_huntsig(parts, send_message):
    try:
        from modules import intelligence as intel
    except ImportError as e:
        return send_message(f"❌ Errore importazione intelligence: {str(e)}")

    events = intel.load_events(hours=24)
    if not events:
        return send_message("⚠️ Nessun log disponibile.")

    if len(parts) < 2:
        send_message("⏳ Analisi globale delle signature in corso...")
        temp_sigs = []
        for e in events:
            if not isinstance(e, dict): continue

            s = e.get("alert", {}).get("signature")
            if not s:
                dns = e.get("dns", {})
                if isinstance(dns, list) and dns: s = dns[0].get("rrname")
                elif isinstance(dns, dict): s = dns.get("rrname") or dns.get("query")

            if not s:
                s = e.get("tls", {}).get("sni") or e.get("event_type")

            if s: temp_sigs.append({"signature": str(s)})

        rep = build_top_signature_report("🏆 Top Signature Globali", temp_sigs, top_n=10)
        return send_message(rep + "\n\n💡 Usa `/huntsig <pattern>` per filtrare.")

    pattern = parts[1].lower().strip()
    results = []
    for e in events:
        if not isinstance(e, dict): continue
        if pattern in str(e).lower():
            sig = e.get("alert", {}).get("signature") or e.get("event_type") or "Unknown"
            results.append({
                "signature": str(sig),
                "count": 1,
                "details": {
                    "IP": [e.get("src_ip")],
                    "Protocol": [str(e.get("proto") or e.get("event_type"))]
                }
            })

    if not results:
        return send_message(f"❌ Nessun evento trovato per `{pattern}`")

    report = build_top_signature_report(f"🔎 Hunting Signature — {pattern}", results)
    return send_message(report)


def handle_huntclass(parts, send_message):
    import sys
    import os

    root_path = "/opt/nanobot"
    if root_path not in sys.path:
        sys.path.append(root_path)

    try:
        from modules import intelligence as intel
    except ImportError:
        return send_message("❌ Errore: Modulo intelligence non trovato.")

    if len(parts) < 2:
        return send_message("⚠️ Uso: `/huntclass <keyword>`\n_Esempi: dns, tls, policy, alert, drop_")

    target = " ".join(parts[1:]).lower()
    send_message(f"📡 *Omni-Scanning* per: `{target}`...")

    events = intel.load_events(hours=24)
    if not events:
        return send_message("⚠️ Nessun log disponibile per l'analisi.")

    aggregator = {}
    total_found = 0

    for e in events:
        if not isinstance(e, dict): continue

        ev_type = str(e.get("event_type", "")).lower()
        alert = e.get("alert", {})
        category_ids = str(alert.get("category", "")).lower()
        signature = str(alert.get("signature", "")).lower()
        ip = e.get("src_ip")

        if not ip: continue

        if target in ev_type or target in category_ids or target in signature:
            if ip not in aggregator:
                aggregator[ip] = {"count": 0, "sigs": set()}

            aggregator[ip]["count"] += 1
            total_found += 1

            friendly_name = "Unknown"
            if ev_type == "alert":
                friendly_name = alert.get("signature", "Generic Alert")
            elif ev_type == "dns":
                dns = e.get("dns", {})
                friendly_name = f"DNS: {dns.get('rrname') or dns.get('query') or 'query'}"
            elif ev_type == "tls":
                friendly_name = f"TLS: {e.get('tls', {}).get('sni', 'Encrypted')}"
            elif ev_type == "http":
                friendly_name = f"HTTP: {e.get('http', {}).get('hostname', 'Web Traffic')}"
            else:
                friendly_name = f"Type: {ev_type.upper()}"

            aggregator[ip]["sigs"].add(friendly_name)

    if not aggregator:
        return send_message(f"🔍 Nessun match per `{target}` nelle ultime 24 ore.")

    report = f"🏷️ *HUNTING CATEGORIA — {target.upper()}*\n"
    report += f"Host Unici: *{len(aggregator)}* | Eventi: *{total_found}*\n"
    report += "──────────────────────────────\n\n"

    sorted_hosts = sorted(aggregator.items(), key=lambda x: x[1]['count'], reverse=True)[:10]

    for idx, (ip, data) in enumerate(sorted_hosts, 1):
        pct = (data['count'] / total_found) * 100
        risk = "🔴 HIGH" if pct >= 40 else "🟠 MED" if pct >= 15 else "🟢 LOW"

        bar_len = int((pct / 100) * 15)
        bar = "█" * bar_len + "░" * (15 - bar_len)

        report += f"*{idx}. {ip}* — {data['count']} ev ({pct:.1f}%) {risk}\n`{bar}`\n"

        clean_sigs = [str(s).replace('_', ' ').replace('*', '')[:35] for s in list(data['sigs'])[:2]]
        report += f"  └ Dettagli: {', '.join(clean_sigs)}\n\n"

    report += "──────────────────────────────\n"
    report += "✅ Analisi multi-protocollo completata."

    return send_message(report)


def handle_huntport(parts, send_message):
    import sys
    root_path = "/opt/nanobot"
    if root_path not in sys.path: sys.path.append(root_path)

    try:
        from modules import intelligence as intel
    except ImportError:
        return send_message("❌ Errore: Modulo intelligence non trovato.")

    events = intel.load_events(hours=24)
    if not events: return send_message("⚠️ Nessun dato nelle ultime 24 ore.")

    COMMON_PORTS = {
        80: "HTTP", 443: "HTTPS/QUIC", 53: "DNS", 22: "SSH", 445: "SMB",
        9200: "Elastic", 3389: "RDP", 8080: "Proxy", 5060: "SIP"
    }

    target_port = parts[1] if len(parts) >= 2 else None
    stats = {}
    total_port_events = 0

    for e in events:
        if not isinstance(e, dict): continue
        p = e.get("dest_port")
        if not p: continue
        if target_port and str(p) != str(target_port): continue

        if p not in stats:
            stats[p] = {"count": 0, "hosts": {}}

        stats[p]["count"] += 1
        total_port_events += 1

        ip = e.get("src_ip", "unknown")
        if ip not in stats[p]["hosts"]:
            stats[p]["hosts"][ip] = {"c": 0, "sigs": set()}

        stats[p]["hosts"][ip]["c"] += 1
        sig = e.get("alert", {}).get("signature") or e.get("event_type")
        if sig: stats[p]["hosts"][ip]["sigs"].add(sig)

    if not stats: return send_message(f"🔍 Nessun match per porta `{target_port or 'all'}`")

    report = "🔌 *HUNTING PORTE & SERVIZI*"
    if target_port: report += f" (Porta {target_port})"
    report += "\n──────────────────────────────\n\n"

    sorted_ports = sorted(stats.items(), key=lambda x: x[1]['count'], reverse=True)[:5]

    for p, p_data in sorted_ports:
        srv = COMMON_PORTS.get(int(p), "Unknown")
        report += f"*Porta {p}* ({srv}) — {p_data['count']} ev\n"

        sorted_hosts = sorted(p_data["hosts"].items(), key=lambda x: x[1]['c'], reverse=True)[:3]
        for ip, h_data in sorted_hosts:
            pct = (h_data['c'] / p_data['count']) * 100
            bar = "█" * int(pct/10) + "░" * (10 - int(pct/10))
            report += f"  ├ `{bar}` *{ip}* ({pct:.1f}%)\n"
            clean_sigs = [str(s).replace('_', ' ')[:30] for s in list(h_data['sigs'])[:2]]
            report += f"  └─ Sigs: _{', '.join(clean_sigs)}_\n"
        report += "\n"

    report += "──────────────────────────────\n"
    report += "✅ `hunt_profile.py` Validato."

    return send_message(report)
