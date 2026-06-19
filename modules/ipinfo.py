import traceback
from modules.intel_basic import lookup_asn, lookup_whois, detect_ioc
from modules.intel_advanced import build_timeline_and_patterns, check_torproject, check_abuseipdb, check_blocklist_de
from modules.intelligence import load_events
from modules.risk_score import calculate_risk
from logger import log_error, log_debug


# ---------------------------------------------------------
# IPINFO — REPORT COMPLETO (con chunking Telegram)
# ---------------------------------------------------------

def build_ipinfo_report(ip):
    lines = []
    lines.append(f"🧠 *IP Intelligence Report — `{ip}`*")
    lines.append("")

    # -----------------------------------------------------
    # 1. ASN / GEO / ISP
    # -----------------------------------------------------
    try:
        asn = lookup_asn(ip)
    except Exception as e:
        asn = None
        log_error(f"[IPINFO] ASN error: {e}")

    lines.append("🌍 *Network Info*")

    if isinstance(asn, dict):
        lines.append(f"- Paese: `{asn.get('country', 'N/A')}`")
        lines.append(f"- ISP: `{asn.get('isp', 'N/A')}`")
        lines.append(f"- ASN: `{asn.get('asn', 'N/A')}`")
    else:
        lines.append("- ASN/GeoIP: `N/A`")

    lines.append("")

    # -----------------------------------------------------
    # 2. WHOIS
    # -----------------------------------------------------
    try:
        whois = lookup_whois(ip)
    except Exception as e:
        whois = None
        log_error(f"[IPINFO] WHOIS error: {e}")

    lines.append("📄 *WHOIS*")
    if whois:
        short = whois[:300].replace("\n", " ")
        lines.append(f"`{short}...`")
    else:
        lines.append("`N/A`")

    lines.append("")

    # -----------------------------------------------------
    # 3. RISK SCORE
    # -----------------------------------------------------
    try:
        risk = calculate_risk(ip)
    except Exception as e:
        risk = {"score": 0, "level": "N/A", "reasons": ["errore risk_score"]}
        log_error(f"[IPINFO] RiskScore error: {e}")

    lines.append("🔥 *Risk Score*")
    lines.append(f"- Score: *{risk.get('score', 0)}/100*")
    lines.append(f"- Livello: *{risk.get('level', 'N/A')}*")

    reasons = risk.get("reasons", [])
    reasons = reasons[:5]  # LIMITA A 5 MOTIVI

    if reasons:
        lines.append("- Motivi:")
        for r in reasons:
            lines.append(f"  • {r}")

    lines.append("")

    # -----------------------------------------------------
    # 4. THREAT INTEL ESTERNA
    # -----------------------------------------------------
    lines.append("🛡 *Threat Intel*")

    try:
        tor = check_torproject(ip)
        lines.append(f"- Tor Project: `{tor.get('details', 'N/A')}`")
    except:
        lines.append("- Tor Project: `errore`")

    try:
        abuse = check_abuseipdb(ip)
        lines.append(f"- AbuseIPDB: `{abuse.get('details', 'N/A')}`")
    except:
        lines.append("- AbuseIPDB: `errore`")

    try:
        bl = check_blocklist_de(ip)
        lines.append(f"- Blocklist.de: `{bl.get('details', 'N/A')}`")
    except:
        lines.append("- Blocklist.de: `errore`")

    lines.append("")

    # -----------------------------------------------------
    # 5. EVENTI SURICATA
    # -----------------------------------------------------
    try:
        events = load_events(ip_filter=ip)
    except Exception as e:
        events = []
        log_error(f"[IPINFO] load_events error: {e}")

    lines.append("📡 *Eventi Suricata*")
    if not events:
        lines.append("`Nessun evento trovato.`")
    else:
        count = len(events)
        lines.append(f"- Totale eventi: *{count}* (mostro solo i primi 5)")

        for e in events[:5]:
            ts = e.get("timestamp")
            sig = e.get("signature") or "unknown"
            proto = e.get("app_proto") or e.get("proto") or "?"
            lines.append(f"  • `{ts}` — {sig} ({proto})")

    lines.append("")

    # 6. TIMELINE / MITRE / PATTERN
    try:
        timeline, patterns, mitre_list, class_counts = build_timeline_and_patterns(ip)
    except Exception as e:
        log_error(f"[IPINFO] timeline error: {e}")
        timeline, patterns, mitre_list, class_counts = [], [], [], {}

    lines.append("🕒 *Timeline (Top 5)*")
    if not timeline:
        lines.append("`Nessuna timeline disponibile.`")
    else:
        for entry in timeline[:5]:
            # FIX RADICALE: Verifichiamo il tipo di entry prima di accedere
            if isinstance(entry, dict):
                ts = entry.get('ts', '00:00:00')
                # Proviamo tutte le chiavi possibili per 'info'
                sig = entry.get('info') or entry.get('sig') or entry.get('signature') or 'N/A'
                cls = entry.get('cls', 'noise')
            else:
                # Caso estremo: se non è un dict, proviamo a convertirlo o usiamo fallback
                ts, sig, cls = ('00:00:00', str(entry), 'noise')
            
            lines.append(f"  • `{ts}` — {sig} ({cls.upper()})")

    # -----------------------------------------------------
    # CHUNKING TELEGRAM (risolve il problema)
    # -----------------------------------------------------
    final = "\n".join(lines)

    chunks = []
    while len(final) > 3500:
        chunks.append(final[:3500])
        final = final[3500:]
    chunks.append(final)

    return chunks
