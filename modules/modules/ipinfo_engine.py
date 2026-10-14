# /opt/nanobot/modules/ipinfo_engine.py
# FULL ENGINE v4.0 - JSON-STREAMING SOC-GRADE CORRELATION

import logging
import subprocess
import shlex
from modules.intel_extended import build_extended_intel

# Configurazione Percorsi
EVE_PATH = "/var/log/suricata/eve.json"

def run_ipinfo(ip):
    """Genera il report SOC-grade standard (OSINT + Local Suricata)"""
    try:
        # 1. Recupero Intel Estesa (OSINT)
        full_report = build_extended_intel(ip)

        # 2. Aggiunta automatica della narrativa di correlazione locale
        from modules.correlation import correlate_ip
        extra_data = correlate_ip(ip)

        if extra_data and "summary" in extra_data:
            narrative = extra_data["summary"].get("narrative", "")
            full_report += f"\n\n🔗 <b>Correlazione Host:</b>\n{narrative}"

        return full_report
    except Exception as e:
        logging.error(f"ERRORE IPINFO: {e}")
        return f"❌ Errore nel recupero del report per {ip}: {e}"

def build_ipinfo_correlate(ip):
    from modules.correlation import correlate_ip
    from logger import log_error
    lines = []

    # 1. DATA ACQUISITION
    # Recupero info OSINT (Esterne)
    try:
        # Tenta di recuperare i dati esterni (ASN, Geo, Reputation)
        raw_ipinfo = run_ipinfo(ip)
        header = "\n".join(raw_ipinfo.split("\n")[:12])
    except Exception as e:
        # Se le API esterne falliscono, non interrompere il bot
        log_error(f"[IPINFO-CORRELATE] OSINT Error: {e}")
        header = f"🧠 *IP Intelligence Report — `{ip}`*\n⚠️ Info OSINT non disponibili (API Timeout/Error)"

    # Recupero info Correlazione (Locali da Suricata)
    try:
        data = correlate_ip(ip) or {}
    except Exception as e:
        log_error(f"[IPINFO-CORRELATE] Correlation Error: {e}")
        # Se fallisce la correlazione locale, restituiamo errore perché mancano i dati base
        return f"❌ Errore critico correlazione locale: {e}"

    # Estrazione dati con fallback aggressivo (Anti-NoneType)
    summary = data.get("summary") or {}
    t_classes = summary.get("target_classes") or {}
    t_sigs = summary.get("target_signatures") or {}
    related = data.get("related") or []

    # Calcolo sicuro del volume: sum() solo se è un dizionario/lista
    total_ev = sum(t_classes.values()) if hasattr(t_classes, 'values') else 0

    # 2. HEADER
    lines.append(f"🟦 *IPINFO — Profilo sintetico*\n{header}\n")

    # 3. CORRELAZIONI
    lines.append(f"{'─'*36}\n🔗 *Correlazioni multi-IP*")
    if not related:
        lines.append("\nL'IP non condivide pattern con altri host locali (Isolato).")
    else:
        # Mostriamo i primi 5 correlati
        for r in related[:5]:
            lines.append(f"\n• `{r.get('ip')}` (Score: {r.get('score')})")

    # 4. DETTAGLIO EVENTI
    lines.append(f"\n{'─'*36}\n🔍 *Dettaglio Eventi Rilevati*")
    if t_sigs:
        lines.append("\n• *Alert Signature:*")
        # Mostriamo le prime 10 signature per non intasare Telegram
        for sig, count in list(t_sigs.items())[:10]:
            lines.append(f"    - `{sig}` × {count}")
    elif t_classes:
        lines.append("\n⚠️ Alert specifici non estratti, ma rilevate classi di traffico:")
        for cls, count in t_classes.items():
            lines.append(f"    - Classe `{cls}`: *{count}* eventi")
    else:
        lines.append("\nNessun dato di dettaglio trovato.")

    # 5. RISK ASSESSMENT
    # Calcolo base del rischio: correlazioni + varietà di signature
    base_risk = min(100, (len(related)*10) + (len(t_sigs)*5))
    if total_ev > 1000: base_risk += 15
    if "suspicious" in str(t_classes).lower(): base_risk += 15

    # Cap a 100
    base_risk = min(100, base_risk)

    badge = "🔴 *CRITICAL*" if base_risk >= 80 else "🟠 *HIGH*" if base_risk >= 60 else "🟡 *MEDIUM*" if base_risk >= 30 else "🟢 *LOW*"

    lines.append(f"\n{'─'*36}\n🎯 *Risk Assessment*")
    lines.append(f"\n• *Volume Analizzato:* {total_ev}")
    lines.append(f"• *Risk Score:* *{base_risk}/100*\n• *Verdict:* {badge}")

    # 6. ANALISI NARRATIVA (Presa dal modulo correlation)
    lines.append(f"\n{'─'*36}\n📖 *Analisi Narrativa*")

    narrativa_finale = summary.get("narrative")
    if narrativa_finale:
        lines.append(f"\n{narrativa_finale}")
    else:
        lines.append("\nAnalisi dinamica non disponibile per questo host.")

    # 7. HOST PROFILE
    h = summary.get("profile") or {}
    lines.append(f"\n{'─'*36}\n🖥️ *Host Profile*")
    lines.append(f"\n• *Hostname:* `{h.get('hostname','N/A')}`")
    lines.append(f"• *OS Target:* {h.get('os','Unknown')}")

    lines.append(f"\n{'─'*36}\n📌 *Final Verdict:* {badge}")

    return "\n".join(lines)


def get_detailed_report(ip):
    """Alias per compatibilità con nanobot.py"""
    return run_ipinfo(ip)
