# modules/hunt/hunt_trace.py
from modules import threat_hunting as hunting
from modules.hunt import hunt_core as core

def build_executive_report(attacker):
    ip = attacker["ip"]
    score = attacker["score"]
    ev = attacker["event"]
    osint = attacker["osint"] or {}

    country = osint.get("country", "N/A")
    asn = osint.get("asn", "N/A")
    provider = osint.get("provider", "N/A")
    risk = osint.get("risk_label", "Unknown")

    classification = core.classify_endpoint(ip, osint)
    class_label = core.classify_label(classification)
    risk_badge = core.risk_badge_from_score(score)

    # Temporal pattern
    temporal = core.temporal_pattern_from_events([ev], ip_key="ip", filter_ip=ip)

    # Internal trace
    # (per il report executive usiamo tutti gli eventi, non solo ev)
    internal_traces = core.internal_trace(attacker.get("all_events", []), ip)

    # MITRE
    mitre_tags = core.mitre_from_events(ev, internal_traces)

    # Executive header
    report = "🛡️ THREAT REPORT — ULTRA EXECUTIVE\n"
    report += "────────────────────────────────────\n\n"

    report += f"{class_label}\n"
    report += f"IP: {ip}\n"
    report += f"Threat Score: {score:.1f}/100 ({risk_badge})\n"
    report += f"Origine: {country} ({asn} - {provider})\n"
    report += f"Reputazione OSINT: {risk}\n\n"

    report += "📊 *Comportamento osservato*\n"
    report += f"• Pattern temporale: {temporal['desc']}\n"

    total_events = ev.get("count", 0)
    report += f"• Volume eventi correlati: {total_events}\n"

    # Internal impact
    report += "\n🏠 *Impatto sugli host interni*\n"
    for t in internal_traces:
        report += f"• {t}\n"

    # MITRE
    report += "\n🧬 *MITRE ATT&CK mapping*\n"
    for tag in mitre_tags:
        report += f"• {tag}\n"

    # Executive recommendation
    report += "\n🏁 *Raccomandazione executive*\n"
    if classification in ("EXTERNAL_THREAT", "CLOUD_THREAT"):
        report += (
            "• Valutare isolamento degli host interni coinvolti.\n"
            f"• Considerare blocco dell'IP {ip} a livello di firewall o proxy.\n"
            "• Programmare PCAP mirato per confermare natura del traffico.\n"
        )
    elif classification == "CLOUD_SHADOW":
        report += (
            "• Endpoint cloud con comportamento anomalo: valutare se è legato a servizi legittimi.\n"
            "• Se non riconosciuto, considerare blocco temporaneo e analisi dei processi sugli host.\n"
        )
    elif classification == "INTERNAL_SHADOW":
        report += (
            "• Host interno con comportamento anomalo: priorità alta per analisi forense locale.\n"
            "• Verificare processi attivi, connessioni in uscita e cronologia esecuzioni.\n"
        )
    else:
        report += (
            "• Endpoint non classificato come minaccia certa: monitorare e correlare con altri eventi.\n"
        )

    return report

def handle_hunttrace(parts, send_message):
    if len(parts) < 2:
        return "Uso: /hunttrace <pattern>"

    pattern = " ".join(parts[1:]).lower().strip()
    if not pattern:
        return "Uso: /hunttrace <pattern>"

    events = hunting.hunt(pattern)
    if not events:
        send_message(f"Nessun evento trovato per il pattern `{pattern}`")
        return None

    # Identifica miglior candidato
    top = core.pick_top_attacker(events)
    if not top:
        send_message("Nessun attaccante chiaramente identificabile nel pattern corrente.")
        return None

    # Passiamo tutti gli eventi per la parte di internal trace
    top["all_events"] = events

    report = build_executive_report(top)
    send_message(report)
    return None
