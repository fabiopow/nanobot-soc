# modules/dashboard.py

import os
from datetime import datetime, timedelta

# === DASHBOARD SAFETY CONTROLS ===
DASH_COOLDOWN = {}
DASH_COOLDOWN_SECONDS = 2       # evita polling aggressivo
DASH_LAST_DATA = {}

def _cooldown(key):
    """Cooldown per endpoint dashboard."""
    now = datetime.now().timestamp()
    last = DASH_COOLDOWN.get(key, 0)
    if now - last < DASH_COOLDOWN_SECONDS:
        return True
    DASH_COOLDOWN[key] = now
    return False


# ---------------------------------------------------------
# 1) ANALISI ERRORI CRITICI (COUNT)
# ---------------------------------------------------------
def count_critical_errors(log_path="/var/log/nanobot/nanobot.log"):
    """
    Conta gli errori critici nelle ultime 24 ore.
    Non solleva eccezioni: ritorna 0 in caso di problemi.
    """

    # cooldown
    if _cooldown("critical_errors"):
        return DASH_LAST_DATA.get("critical_errors", 0)

    try:
        if not os.path.exists(log_path):
            DASH_LAST_DATA["critical_errors"] = 0
            return 0

        now = datetime.now()
        cutoff = now - timedelta(hours=24)
        count = 0

        with open(log_path, "r", errors="ignore") as f:
            for line in f:
                try:
                    ts_str = " ".join(line.split(" ", 2)[:2])
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                    if ts < cutoff:
                        continue
                except:
                    continue

                if any(x in line for x in ["CRITICAL", "ERROR", "Traceback", "Unhandled"]):
                    count += 1

        DASH_LAST_DATA["critical_errors"] = count
        return count

    except Exception:
        return 0


# ---------------------------------------------------------
# 2) ESTRATTO ULTIMI ERRORI CRITICI (CHECKERRORS)
# ---------------------------------------------------------
def check_last_errors(args=None, log_path="/var/log/nanobot/nanobot.log"):
    """
    Analizzatore avanzato degli errori critici del Nanobot.
    Supporta:
      /checkerrors last 10
      /checkerrors since 2026-05-25
      /checkerrors between 2026-05-25 10:00 2026-05-25 11:00
    """

    # cooldown
    if _cooldown("check_last_errors"):
        return DASH_LAST_DATA.get("check_last_errors", "🟢 Nessun errore critico trovato.")

    try:
        if not os.path.exists(log_path):
            DASH_LAST_DATA["check_last_errors"] = "❌ Log non trovato."
            return "❌ Log non trovato."

        patterns = ["CRITICAL", "ERROR", "Traceback", "Unhandled"]
        critical_lines = []

        with open(log_path, "r", errors="ignore") as f:
            for line in f:
                if any(p in line for p in patterns):
                    critical_lines.append(line.strip())

        if not critical_lines:
            DASH_LAST_DATA["check_last_errors"] = "🟢 Nessun errore critico trovato nel log."
            return "🟢 Nessun errore critico trovato nel log."

        if not args:
            last_five = critical_lines[-5:]
            formatted = "\n".join(f"• `{l}`" for l in last_five)
            out = f"🛑 *Ultimi 5 errori critici*\n{formatted}"
            DASH_LAST_DATA["check_last_errors"] = out
            return out

        parts = args.split()

        # /checkerrors last N
        if parts[0] == "last" and len(parts) == 2 and parts[1].isdigit():
            n = int(parts[1])
            last_n = critical_lines[-n:]
            formatted = "\n".join(f"• `{l}`" for l in last_n)
            out = f"🛑 *Ultimi {n} errori critici*\n{formatted}"
            DASH_LAST_DATA["check_last_errors"] = out
            return out

        # /checkerrors since YYYY-MM-DD
        if parts[0] == "since" and len(parts) == 2:
            try:
                cutoff = datetime.strptime(parts[1], "%Y-%m-%d")
            except:
                return "❌ Formato data non valido. Usa YYYY-MM-DD."

            results = []
            for line in critical_lines:
                try:
                    ts_str = " ".join(line.split(" ", 2)[:2])
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                    if ts >= cutoff:
                        results.append(line)
                except:
                    continue

            if not results:
                out = "🟢 Nessun errore critico dopo quella data."
                DASH_LAST_DATA["check_last_errors"] = out
                return out

            formatted = "\n".join(f"• `{l}`" for l in results[-50:])
            out = f"🛑 *Errori critici dal {parts[1]}*\n{formatted}"
            DASH_LAST_DATA["check_last_errors"] = out
            return out

        # /checkerrors between YYYY-MM-DD HH:MM YYYY-MM-DD HH:MM
        if parts[0] == "between" and len(parts) == 5:
            try:
                start = datetime.strptime(parts[1] + " " + parts[2], "%Y-%m-%d %H:%M")
                end = datetime.strptime(parts[3] + " " + parts[4], "%Y-%m-%d %H:%M")
            except:
                return "❌ Formato non valido."

            results = []
            for line in critical_lines:
                try:
                    ts_str = " ".join(line.split(" ", 2)[:2])
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                    if start <= ts <= end:
                        results.append(line)
                except:
                    continue

            if not results:
                out = "🟢 Nessun errore critico in quell'intervallo."
                DASH_LAST_DATA["check_last_errors"] = out
                return out

            formatted = "\n".join(f"• `{l}`" for l in results[-100:])
            out = (
                f"🛑 *Errori critici tra {parts[1]} {parts[2]} e {parts[3]} {parts[4]}*\n"
                f"{formatted}"
            )
            DASH_LAST_DATA["check_last_errors"] = out
            return out

        # Parametri non validi
        out = (
            "❌ Parametri non validi per /checkerrors.\n\n"
            "Formati supportati:\n"
            "• /checkerrors last N\n"
            "• /checkerrors since YYYY-MM-DD\n"
            "• /checkerrors between YYYY-MM-DD HH:MM YYYY-MM-DD HH:MM\n"
            "• /checkerrors\n"
        )
        DASH_LAST_DATA["check_last_errors"] = out
        return out

    except Exception as e:
        return f"❌ Errore durante l'analisi del log: `{e}`"


# ---------------------------------------------------------
# 3) DASHBOARD PRINCIPALE
# ---------------------------------------------------------
def build_dashboard():
    import json

    # cooldown
    if _cooldown("build_dashboard"):
        return DASH_LAST_DATA.get("build_dashboard", "📊 Dashboard in cooldown...")

    try:
        # PSI
        try:
            with open("/opt/nanobot/data/persona_stability.json", "r") as f:
                psi_data = json.load(f)
        except:
            psi_data = {"psi": "N/D", "class": "N/D"}

        # Suricata cache
        try:
            from modules.cache import CACHE
            cache_loaded = bool(CACHE.get("loaded", False))
            ip_index = CACHE.get("ip_index", {}) or {}
            cache_status = "🟢 Loaded" if cache_loaded else "🟡 Disattivata"
        except:
            ip_index = {}
            cache_status = "🔴 Non disponibile"

        # Wazuh
        try:
            from modules.wazuh_client import wazuh_status
            wazuh_state = "🟢 Online" if wazuh_status() else "🔴 Offline"
        except:
            wazuh_state = "🔴 Non disponibile"

        # SQLite
        try:
            from modules.sqlite_ban import get_ban_stats
            bans, recidivi = get_ban_stats()
        except:
            bans, recidivi = "N/D", "N/D"

        # Anomaly Detection (corretto import)
        try:
            from modules.anomaly_notifier import check_playbook_spam, check_ti_trigger_spam, check_critical_spike
            
            anomalies = []
            # Raccogli anomalie senza inviarle
            if check_playbook_spam():
                anomalies.append("📚 Playbook spam rilevato")
            if check_ti_trigger_spam():
                anomalies.append("🎯 TI trigger spam rilevato")
            if check_critical_spike():
                anomalies.append("📈 Critical spike rilevato")
            
            if anomalies:
                anomalies_block = "\n".join(f"• {a}" for a in anomalies)
            else:
                anomalies_block = "✅ Nessuna anomalia recente."
        except:
            anomalies_block = "Nessuna informazione disponibile."

        # Suricata stats (con fallback se cache è vuota)
        try:
            total_events = sum(int(v.get("total", 0)) for v in ip_index.values())
            total_ips = len(ip_index)
        except:
            total_events = 0
            total_ips = 0

        # Fallback: se cache è vuota, leggi direttamente da eve.json
        if total_ips == 0 or total_events == 0:
            try:
                import subprocess
                # Conta righe totali (proxy per eventi)
                result = subprocess.run(['wc', '-l', '/var/log/suricata/eve.json'], 
                                      capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    total_events = int(result.stdout.split()[0])
                
                # Conta IP unici (campiona ultime 1000 righe)
                result = subprocess.run(
                    ['tail', '-n', '1000', '/var/log/suricata/eve.json'],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    import re
                    ips = set()
                    for line in result.stdout.splitlines():
                        match = re.search(r'"src_ip":"([^"]+)"', line)
                        if match:
                            ips.add(match.group(1))
                    total_ips = len(ips)
            except:
                pass  # Mantieni i valori 0 se il fallback fallisce
        critical_errors = count_critical_errors()
        
        # Estrai dettaglio ultimi errori critici
        error_details = ""
        if critical_errors > 0:
            try:
                import subprocess
                result = subprocess.run(
                    ['grep', '-E', 'ERROR|CRITICAL', '/var/log/nanobot/nanobot.log'],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0 and result.stdout.strip():
                    last_error = result.stdout.strip().splitlines()[-1][:100]
                    error_details = f"\n_ Ultimo: `{last_error}`_"
            except:
                pass

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        msg = f"""📊 *Nanobot SOC Dashboard — v1.4 (patched)*
Ultimo aggiornamento: `{now_str}`

🟢 *Stato Sistema*
• Cache Suricata: {cache_status}
• Wazuh API: {wazuh_state}
• SQLite (ban/recidivi): 🟢 Attivo

📡 *Telemetria Suricata*
• IP indicizzati: `{total_ips}`
• Eventi totali: `{total_events}`
• Stabilità: {psi_data.get("psi")} ({psi_data.get("class")})

🚫 *Enforcement*
• Ban attivi: `{bans}`
• Host recidivi: `{recidivi}`

🛑 *Errori critici (ultime 24h)*
`{critical_errors}`{error_details}

🧠 *Anomalie Recenti*
{anomalies_block}

🔧 *Azioni rapide*
/ipstats 192.168.1.54
/hunt 192.168.1.54
/story 192.168.1.54
/explain "ET TROJAN"
/checkerrors
/clear_cache
"""

        DASH_LAST_DATA["build_dashboard"] = msg
        return msg

    except Exception as e:
        return f"❌ Errore nella generazione della dashboard: `{e}`"
