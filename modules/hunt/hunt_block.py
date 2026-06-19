#modules/hunt/hunt_block.py
from modules.hunt import hunt_core as core
from modules.hunt import hunt_summary
from modules import threat_hunting as hunting
from modules.ban_manager import is_whitelisted

def _generate_firewall_rules(ip):
    return {
        "iptables": [
            f"iptables -A OUTPUT -s {ip} -j DROP",
            f"iptables -A INPUT -d {ip} -j DROP",
        ],
        "ufw": [
            f"ufw deny out from {ip}",
            f"ufw deny in to {ip}",
        ],
        "p": [
            f"block in quick from {ip}",
            f"block out quick to {ip}",
        ],
        "windows": [
            f'netsh advfirewall firewall add rule name="Block {ip}" dir=out action=block remoteip={ip}',
            f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}',
        ]
    }

def _generate_forensic_checklist(ip, patterns):
    checks = []

    # QUIC / UDP 443
    if any("QUIC" in p for p in patterns):
        checks.append("• Verifica processi che usano UDP/443:\n"
                      "  - lsof -i UDP:443 -nP\n"
                      "  - ss -uap | grep 443\n"
                      "  - netstat -anu | grep 443")

    # Beaconing
    if any("Beaconing" in p or "periodiche" in p for p in patterns):
        checks.append("• Verifica connessioni periodiche:\n"
                      "  - tcpdump -i any -nn host {} and port 443\n"
                      "  - journalctl --since '10 min ago' | grep network".format(ip))

    # DNS
    if any("DNS" in p for p in patterns):
        checks.append("• Analisi DNS:\n"
                      "  - tcpdump -i any port 53 -vvv\n"
                      "  - grep -Ri dns /var/log")

    # Shadow endpoint
    if any("shadow" in p.lower() for p in patterns):
        checks.append("• Verifica processi con connessioni persistenti verso un solo endpoint:\n"
                      "  - ss -tpn | grep {}".format(ip))

    # Default forensic set
    checks.append("• Verifica persistenza:\n"
                  "  - systemctl list-timers\n"
                  "  - crontab -l\n"
                  "  - ls ~/.config/autostart")

    checks.append("• Verifica processi sospetti:\n"
                  "  - ps aux | grep -v root | grep -v systemd\n"
                  "  - top -H -p <pid>")

    return checks

def _build_block_report(ip, entity):
    # --- SAFETY CHECK ---
    # Verifichiamo se l'IP è protetto prima di suggerire azioni distruttive
    protected = is_whitelisted(ip)
    # --------------------

    fw = _generate_firewall_rules(ip)
    checklist = _generate_forensic_checklist(ip, entity["patterns"])

    # Header dinamico basato sullo stato di protezione
    if protected:
        report = "🛡️ HUNTBLOCK — HOST PROTETTO (WHITELIST)\n"
    else:
        report = "🛑 HUNTBLOCK — ULTRA EXECUTIVE ACTION\n"
    
    report += "────────────────────────────────────\n\n"
    
    status_label = "PROTETTO" if protected else "SELEZIONATO"
    report += f"Host {status_label}: {ip}\n"
    report += f"Classe: {core.classify_label(entity['class'])}\n"
    report += f"Super‑Score: {entity['super_score']:.1f}/100 ({entity['badge']})\n\n"

    # Se l'host è in whitelist, blocchiamo i suggerimenti del firewall
    if protected:
        report += "⚠️  AZIONE BLOCCATA DALLA WHITELIST\n"
        report += "Questo host fa parte della rete sicura o è un endpoint critico.\n"
        report += "Le regole di isolamento (iptables/UFW) sono state omesse.\n"
    else:
        report += "📌 *Regole firewall suggerite*\n"
        report += "Linux (iptables):\n"
        for r in fw["iptables"]:
            report += f"  {r}\n"
        report += "\nUFW:\n"
        for r in fw["ufw"]:
            report += f"  {r}\n"
        report += "\nPF (BSD/pfSense/OPNsense):\n"
        for r in fw["p"]:
            report += f"  {r}\n"
        report += "\nWindows Defender Firewall:\n"
        for r in fw["windows"]:
            report += f"  {r}\n"

    report += "\n🔍 *Checklist forense dinamica*\n"
    for c in checklist:
        report += f"{c}\n\n"

    report += "🏁 *Raccomandazione executive*\n"
    
    if protected:
        report += (
            "• Verificare se l'attività anomala è dovuta a un test o a una compromissione.\n"
            "• Non isolare l'host se è un gateway o un server di gestione.\n"
            "• Ispezionare i log locali immediatamente.\n"
        )
    elif entity["super_score"] >= 60:
        report += (
            "• Isolare immediatamente l'host dalla rete.\n"
            "• Eseguire acquisizione PCAP mirata.\n"
            "• Procedere con analisi forense completa.\n"
        )
    elif entity["super_score"] >= 40:
        report += (
            "• Monitorare strettamente l'host.\n"
            "• Eseguire verifica processi e connessioni.\n"
            "• Considerare isolamento se emergono ulteriori anomalie.\n"
        )
    else:
        report += (
            "• Nessuna evidenza critica, ma l'host mostra comportamenti anomali.\n"
            "• Eseguire controlli forensi di base.\n"
        )

    return report

def handle_huntblock(parts, send_message):
    if len(parts) < 2:
        return "Uso: /huntblock <host>"

    ip = parts[1].strip()

    # Recuperiamo correlazione completa
    events, top_trace, shadows, quic_tun = hunt_summary._collect_raw("all")
    correlated = core.correlate_entities(top_trace, shadows, quic_tun)

    # Trova l'host richiesto
    entity = next((c for c in correlated if c["ip"] == ip), None)
    if not entity:
        send_message(f"Nessuna entità correlata trovata per {ip}")
        return None

    report = _build_block_report(ip, entity)
    send_message(report)
    return None

def handle_huntblock_auto(parts, send_message):
    # 1. Recupera correlazione completa su TUTTI i pattern
    events, top_trace, shadows, quic_tun = hunt_summary._collect_raw("all")
    correlated = core.correlate_entities(top_trace, shadows, quic_tun)

    # 2. Filtra per score critico (>= 80)
    critical = [c for c in correlated if c["super_score"] >= 80]

    if not critical:
        send_message("✅ Nessun host con livello CRITICAL rilevato.")
        return None

    # 3. Logica di filtraggio Whitelist
    to_process = []
    whitelisted_hosts = []
    
    for c in critical:
        if is_whitelisted(c["ip"]):
            whitelisted_hosts.append(c)
        else:
            to_process.append(c)

    # Inizio costruzione del Report
    report = "🛑 AUTO‑BLOCK REPORT — CRITICAL THREATS\n"
    report += "────────────────────────────────────\n\n"
    report += f"Host critici identificati: {len(critical)}\n"
    
    if whitelisted_hosts:
        report += f"🛡️ Host in Whitelist (Ignorati): {len(whitelisted_hosts)}\n"
    
    report += f"🚫 Host pronti per isolamento: {len(to_process)}\n\n"

    # Se ci sono host whitelisted, facciamo un breve elenco senza dettagli tecnici
    if whitelisted_hosts:
        report += "⚠️ *Attenzione (Host Protetti)*:\n"
        for w in whitelisted_hosts:
            report += f"• {w['ip']} (Score: {w['super_score']:.1f}) - Azione saltata.\n"
        report += "\n"

    # Se non ci sono host esterni/non protetti, inviamo il report ridotto
    if not to_process:
        report += "🏁 Tutti gli host critici sono protetti. Nessuna azione firewall suggerita."
        send_message(report)
        return None

    # 4. Elaborazione dettagliata solo per host NON in whitelist
    for c in to_process:
        ip = c["ip"]
        fw = _generate_firewall_rules(ip)
        checklist = _generate_forensic_checklist(ip, c["patterns"])

        report += f"🔴 {ip} — TARGET ESTERNO ({c['super_score']:.1f})\n"
        report += f"Classe: {core.classify_label(c['class'])}\n\n"

        report += "📌 *Regole firewall generate*\n"
        for r in fw["iptables"]:
            report += f"  {r}\n"
        for r in fw["ufw"]:
            report += f"  {r}\n"
        for r in fw["p"]:
            report += f"  {r}\n"
        for r in fw["windows"]:
            report += f"  {r}\n"

        report += "\n🔍 *Checklist forense*\n"
        for chk in checklist:
            report += f"{chk}\n"

        report += "\n🏁 *Azione consigliata*\n"
        report += "• ISOLAMENTO IMMEDIATO confermato.\n"
        report += "• Eseguire acquisizione PCAP.\n"
        report += "• Avviare procedura di Incident Response.\n\n"

    send_message(report)
    return None
