import re
from modules.intel_basic import lookup_whois
from modules.geoip import get_params as get_geoip
from modules.osint import osint_lookup
from modules.suricata_engine import get_suricata_frequency

def is_private_ip(ip: str) -> bool:
    """Riconoscimento IP privati RFC 1918 e Loopback."""
    priv_regex = re.compile(r'^(127\.0\.0\.1)|(10\..*)|(172\.(1[6-9]|2[0-9]|3[0-1])\..*)|(192\.168\..*)$')
    return bool(priv_regex.match(ip))

def _generate_sparkline(data: list) -> str:
    """Genera un istogramma testuale per i trend di attività."""
    if not data or sum(data) == 0: return "No activity"
    chars = [' ', ' ', '▂', '▃', '▄', '▅', '▆', '▇', '█']
    max_val = max(data)
    return "".join(chars[int((v / max_val) * (len(chars) - 1))] for v in data)

def run_whois(target: str) -> str:
    """Esegue l'analisi WHOIS con Triage Action Plan in stile Enterprise v3.1."""
    if is_private_ip(target):
        return (
            f"🏠 <b>INTERNAL NODE:</b> <code>{target}</code>\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            "📍 <b>Zone:</b> <code>Trusted LAN</code>\n"
            "🛡️ <b>Risk:</b> ✅ <b>SAFE</b>\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            "⚡️ <b>TRIAGE ACTION PLAN:</b>\n"
            f"└─ <code>/huntip {target}</code> (Local traffic inspection)"
        )

    try:
        # 1. Intelligence & Attribuzione
        raw_whois = lookup_whois(target)
        # Regex per catturare l'org su diversi formati WHOIS
        org = re.search(r'(?i)(OrgName|Organization|descr|owner|netname):\s*(.*)', raw_whois)
        org_name = org.group(2).strip()[:35] if org else "Unknown Organization"

        geo = get_geoip(target)
        osint = osint_lookup(target, {"geoip": geo})

        # 2. Telemetria (Suricata Logs)
        history = get_suricata_frequency(target, days=7)
        sparkline = _generate_sparkline(history)
        total_hits = sum(history)

        # 3. UI Logic
        badge = osint.get('risk_badge', '⚪')
        risk_label = osint.get('risk', 'N/D').split(' – ')[0].upper()
        hits_display = f"⚠️ <b>{total_hits} events (HIGH)</b>" if total_hits > 100 else f"<code>{total_hits} events</code>"

        # ---------------------------------------------------------
        # COSTRUZIONE REPORT (V3.1 - COMPLETO E FUNZIONANTE)
        # ---------------------------------------------------------
        report = [
            f"📑 <b>INTEL REPORT:</b> <code>{target}</code>",
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            "<b>[ 🆔 IDENTITY ]</b>",
            f"🏢 <b>Org:</b> <code>{org_name}</code>",
            f"🌍 <b>Loc:</b> {geo.get('flag', '🏳️')} <code>{geo.get('city', 'N/D')}, {geo.get('country', 'N/D')}</code>",
            "",
            "<b>[ 🛡️ SECURITY ]</b>",
            f"🚦 <b>Verdict:</b> {badge} <b>{risk_label}</b>",
            f"🧬 <b>Patterns:</b> <i>{', '.join(osint.get('patterns', ['None']))}</i>",
            "",
            "<b>[ 📊 ACTIVITY TREND (7D) ]</b>",
            f"📈 <b>Graph:</b> <code>[{sparkline}]</code>",
            f"🔢 <b>Total:</b> {hits_display}",
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            "⚡️ <b>TRIAGE ACTION PLAN:</b>"
        ]

        # Logica Triage dinamica (Check Rischio per decidere i comandi)
        is_high_risk = any(x in risk_label.upper() for x in ["ALTO", "CRITICO", "ELEVATO", "MODERATO"])

        if not is_high_risk and total_hits < 20:
            # Profilo Basso Rischio / Silenzioso
            report.append(f"├─ <code>/profile {target}</code> (Resilient profiling)")
            report.append(f"├─ <code>/advisor {target}</code> (AI context analysis)")
            report.append(f"└─ <code>/huntip {target}</code> (Targeted search)")
        else:
            # Profilo Sospetto o Critico
            report.append(f"├─ <code>/summary {target}</code> (CTI & Kill Chain)")
            report.append(f"├─ <code>/advisor {target}</code> (AI Threat mitigation)")
            report.append(f"├─ <code>/correlate {target}</code> (SOC Brain Analysis)")
            report.append(f"└─ <code>/ban {target}</code> (Enforcement block)")

        return "\n".join(report)

    except Exception as e:
        return f"❌ <b>Error:</b> <code>{str(e)}</code>"
