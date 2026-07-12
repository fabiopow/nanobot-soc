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
    """
    MOTORE DI CORRELAZIONE REALE (JSON-BASED).
    Estrae relazioni tra l'IP target e la rete interna direttamente da eve.json.
    """
    try:
        # 1. Recupero Peer Interni (Chi ha parlato con l'IP target)
        # Analizziamo le ultime 50.000 righe per trovare i flussi verso il target
        safe_ip = shlex.quote(ip)
        cmd_peers = f"tail -n 50000 {EVE_PATH} | grep {safe_ip} | jq -r 'select(.dest_ip == \"{ip}\" and (.src_ip | startswith(\"192.168.\"))) | .src_ip' | sort | uniq -c | sort -nr | head -n 5"
        output_peers = subprocess.check_output(cmd_peers, shell=True).decode().strip()
        
        peers = []
        if output_peers:
            for line in output_peers.split('\n'):
                parts = line.split()
                if len(parts) >= 2:
                    peers.append((parts[1], parts[0])) # (IP, Count)

        # 2. Recupero Signature attive sul target
        cmd_sigs = f"tail -n 20000 {EVE_PATH} | grep {safe_ip} | jq -r 'select(.event_type == \"alert\" and (.src_ip == \"{ip}\" or .dest_ip == \"{ip}\")) | .alert.signature' | sort | uniq -c | sort -nr | head -n 5"
        output_sigs = subprocess.check_output(cmd_sigs, shell=True).decode().strip()
        
        sigs = []
        if output_sigs:
            for line in output_sigs.split('\n'):
                parts = line.split(None, 1)
                if len(parts) >= 2:
                    sigs.append((parts[1], parts[0])) # (Signature, Count)

        # --- COSTRUZIONE REPORT DINAMICO ---
        report = []
        report.append("🟦 <b>IPINFO — Analisi Correlata Live</b>")
        report.append(f"🧠 Target: <code>{ip}</code>")
        report.append("📂 Source: <code>eve.json</code> (Live Streaming)\n")

        report.append("🔗 <b>Internal Peers (Relazioni Locali)</b>")
        if peers:
            for p_ip, count in peers:
                report.append(f"  • <code>{p_ip}</code> (Eventi: {count})")
        else:
            report.append("  <i>Nessun peer interno rilevato negli ultimi log.</i>")

        report.append("\n────────────────────────────────────")
        report.append("🔍 <b>DEBUG — Profilo Alert</b>")

        report.append("\n<b>Top Signature rilevate:</b>")
        if sigs:
            for s_name, count in sigs:
                report.append(f"  • {s_name} [x{count}]")
        else:
            report.append("  Nessun alert specifico trovato nel buffer.")

        report.append("\n────────────────────────────────────")
        report.append("📊 <b>GRAPH — Cluster Correlazioni</b>")
        report.append(f"<b>{ip}</b>")
        if peers:
            for i, (p_ip, _) in enumerate(peers):
                char = "└──" if i == len(peers)-1 else "├──"
                report.append(f"  {char} <code>{p_ip}</code>")
        else:
            report.append("  └── (Nodo Isolato)")

        report.append("\n────────────────────────────────────")
        report.append("📖 <b>ANALISI NARRATIVA</b>")
        if len(peers) > 2:
            report.append(f"⚠️ <b>Pattern Critico:</b> Rilevato traffico da {len(peers)} host interni verso {ip}. Sospetto movimento laterale o C2.")
        elif len(peers) > 0:
            report.append(f"✅ Attività limitata. L'IP interagisce con {len(peers)} host della rete.")
        else:
            report.append("✅ Nessuna correlazione interna rilevata. L'IP non ha interagito con host 192.168.x.x recentemente.")

        report.append("\n📌 <b>Verdict:</b> " + ("🔴 SOSPETTO" if len(peers) > 2 or len(sigs) > 0 else "🟢 PULITO"))

        return "\n".join(report)

    except Exception as e:
        logging.error(f"ERRORE CORRELATE JSON: {e}")
        return f"❌ Errore nel motore di correlazione JSON: {e}"

def get_detailed_report(ip):
    """Alias per compatibilità con nanobot.py"""
    return run_ipinfo(ip)
