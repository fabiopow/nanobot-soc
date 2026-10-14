# modules/hunt/hunt_pcap.py
from modules.hunt import hunt_core as core
from modules.hunt import hunt_summary

def _pcap_command(ip, patterns):
    # QUIC
    if any("QUIC" in p for p in patterns):
        return (
            f"tcpdump -i any host {ip} and udp port 443 -s0 -vvv "
            f"-w /tmp/{ip.replace('.', '_')}_quic.pcap",
            "Cattura QUIC (UDP/443) con payload completo",
            90
        )

    # DNS
    if any("DNS" in p for p in patterns):
        return (
            f"tcpdump -i any host {ip} and port 53 -s0 -vvv "
            f"-w /tmp/{ip.replace('.', '_')}_dns.pcap",
            "Cattura DNS anomalo",
            60
        )

    # TLS generico
    if any("443" in p or "TLS" in p for p in patterns):
        return (
            f"tcpdump -i any host {ip} and tcp port 443 -s0 -vvv "
            f"-w /tmp/{ip.replace('.', '_')}_tls.pcap",
            "Cattura TLS sospetto",
            90
        )

    # fallback
    return (
        f"tcpdump -i any host {ip} -s0 -vvv "
        f"-w /tmp/{ip.replace('.', '_')}_generic.pcap",
        "Cattura generica per analisi comportamentale",
        60
    )

def _pcap_checklist(ip):
    return [
        "• Verifica processi attivi durante la cattura:",
        "  - ps aux | grep -v root | grep -v systemd",
        "  - top -H -p <pid>",
        "",
        "• Verifica connessioni in tempo reale:",
        "  - ss -tpn | grep {}".format(ip),
        "  - lsof -i -nP | grep {}".format(ip),
        "",
        "• Verifica DNS:",
        "  - tcpdump -i any port 53 -vvv",
        "",
        "• Verifica QUIC:",
        "  - ss -uap | grep 443",
        "",
        "• Persistenza:",
        "  - systemctl list-timers",
        "  - crontab -l",
        "  - ls ~/.config/autostart",
    ]

def handle_huntpcap(parts, send_message):
    if len(parts) < 2:
        return send_message("Uso: /huntpcap <host>")

    ip = parts[1].strip()

    # Recupera correlazione completa
    events, top_trace, shadows, quic_tun = hunt_summary._collect_raw("all")
    correlated = core.correlate_entities(top_trace, shadows, quic_tun)

    entity = next((c for c in correlated if c["ip"] == ip), None)
    if not entity:
        return send_message(f"Nessuna entità correlata trovata per {ip}")

    cmd, reason, duration = _pcap_command(ip, entity["patterns"])
    checklist = _pcap_checklist(ip)

    # Costruzione report
    report = "🛰️ AUTO‑PCAP — ULTRA EXECUTIVE\n"
    report += "────────────────────────────────────\n\n"
    report += f"Host: {ip}\n"
    report += f"Classe: {core.classify_label(entity['class'])}\n"
    report += f"Super‑Score: {entity['super_score']:.1f}/100 ({entity['badge']})\n\n"

    report += "📌 *Comando tcpdump consigliato*\n"
    report += f"{cmd}\n\n"
    report += f"Durata consigliata: {duration} secondi\n"
    report += f"Motivo: {reason}\n\n"

    report += "🔍 *Checklist PCAP*\n"
    for line in checklist:
        report += line + "\n"

    report += "\n🏁 *Raccomandazione executive*\n"
    if entity["super_score"] >= 60:
        report += "• Eseguire cattura immediata e isolare l'host.\n"
    elif entity["super_score"] >= 40:
        report += "• Eseguire cattura e monitorare.\n"
    else:
        report += "• Cattura consigliata per analisi comportamentale.\n"

    send_message(report)
    return None
