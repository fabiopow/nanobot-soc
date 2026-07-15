# modules/dashboard.py

import os
from datetime import datetime, timedelta


# ---------------------------------------------------------
# 1) ANALISI ERRORI CRITICI (COUNT)
# ---------------------------------------------------------
def count_critical_errors(log_path="/var/log/nanobot/nanobot.log"):
    """
    Conta gli errori critici nelle ultime 24 ore.
    Non solleva eccezioni: ritorna 0 in caso di problemi.
    """
    try:
        if not os.path.exists(log_path):
            return 0

        now = datetime.now()
        cutoff = now - timedelta(hours=24)
        count = 0

        with open(log_path, "r", errors="ignore") as f:
            for line in f:
                # Parsing timestamp (formato atteso: YYYY-MM-DD HH:MM:SS ...)
                try:
                    ts_str = " ".join(line.split(" ", 2)[:2])
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                    if ts < cutoff:
                        continue
                except:
                    continue

                # Filtra errori critici
                if any(x in line for x in ["CRITICAL", "ERROR", "Traceback", "Unhandled"]):
                    count += 1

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
    try:
        if not os.path.exists(log_path):
            return "❌ Log non trovato."

        # Carica tutte le righe critiche
        patterns = ["CRITICAL", "ERROR", "Traceback", "Unhandled"]
        critical_lines = []

        with open(log_path, "r", errors="ignore") as f:
            for line in f:
                if any(p in line for p in patterns):
                    critical_lines.append(line.strip())

        if not critical_lines:
            return "🟢 Nessun errore critico trovato nel log."

        # Se non ci sono parametri → default: ultime 5 righe
        if not args:
            last_five = critical_lines[-5:]
            formatted = "\n".join(f"• `{l}`" for l in last_five)
            return f"🛑 *Ultimi 5 errori critici*\n{formatted}"

        parts = args.split()

        # ---------------------------------------------------------
        # /checkerrors last N
        # ---------------------------------------------------------
        if parts[0] == "last" and len(parts) == 2 and parts[1].isdigit():
            n = int(parts[1])
            last_n = critical_lines[-n:]
            formatted = "\n".join(f"• `{l}`" for l in last_n)
            return f"🛑 *Ultimi {n} errori critici*\n{formatted}"

        # ---------------------------------------------------------
        # /checkerrors since YYYY-MM-DD
        # ---------------------------------------------------------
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
                return "🟢 Nessun errore critico dopo quella data."

            formatted = "\n".join(f"• `{l}`" for l in results[-50:])
            return f"🛑 *Errori critici dal {parts[1]}*\n{formatted}"

        # ---------------------------------------------------------
        # /checkerrors between YYYY-MM-DD HH:MM YYYY-MM-DD HH:MM
        # ---------------------------------------------------------
        if parts[0] == "between" and len(parts) == 5:
            try:
                start = datetime.strptime(parts[1] + " " + parts[2], "%Y-%m-%d %H:%M")
                end = datetime.strptime(parts[3] + " " + parts[4], "%Y-%m-%d %H:%M")
            except:
                return "❌ Formato non valido. Usa:\n/checkerrors between YYYY-MM-DD HH:MM YYYY-MM-DD HH:MM"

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
                return "🟢 Nessun errore critico in quell'intervallo."

            formatted = "\n".join(f"• `{l}`" for l in results[-100:])
            return (
                f"🛑 *Errori critici tra {parts[1]} {parts[2]} e {parts[3]} {parts[4]}*\n"
                f"{formatted}"
            )

        # ---------------------------------------------------------
        # Parametri non riconosciuti → Messaggio guida completo
        # ---------------------------------------------------------
        return (
            "❌ Parametri non validi per /checkerrors.\n\n"
            "ℹ Formati supportati:\n\n"
            "• /checkerrors last N\n"
            "  Mostra gli ultimi N errori critici.\n"
            "  Esempio: /checkerrors last 10\n\n"
            "• /checkerrors since YYYY-MM-DD\n"
            "  Mostra gli errori dal giorno indicato.\n"
            "  Esempio: /checkerrors since 2026-05-25\n\n"
            "• /checkerrors between YYYY-MM-DD HH:MM YYYY-MM-DD HH:MM\n"
            "  Mostra gli errori in un intervallo preciso.\n"
            "  Esempio:\n"
            "  /checkerrors between 2026-05-25 10:00 2026-05-25 11:00\n\n"
            "• /checkerrors\n"
            "  Mostra gli ultimi 5 errori critici.\n\n"
            "Usa /checkerrors help per la guida completa."
        )

    except Exception as e:
        return f"❌ Errore durante l'analisi del log: `{e}`"

# ---------------------------------------------------------
# 3) DASHBOARD PRINCIPALE
# ---------------------------------------------------------
def build_dashboard():
    import json
    try:
        with open("/opt/nanobot/data/persona_stability.json", "r") as f: psi_data = json.load(f)
    except: psi_data = {"psi": "N/D", "class": "N/D"}
    """
    Costruisce una dashboard SOC compatta in formato testo (Telegram-ready).
    Non solleva eccezioni: in caso di errore restituisce un messaggio pulito.
    """
    try:
        # -------------------------------
        # 1) STATO SORGENTI DATI / MOTORE
        # -------------------------------
        # Suricata cache
        try:
            from modules.cache import CACHE
            cache_loaded = bool(CACHE.get("loaded", False))
            ip_index = CACHE.get("ip_index", {}) or {}
            if cache_loaded:
                cache_status = "🟢 Loaded"
            else:
                cache_status = "🟡 Disattivata (RAM Safe)"
        except Exception:
            ip_index = {}
            cache_status = "🔴 Non disponibile"

        # Wazuh API
        try:
            from modules.wazuh_client import wazuh_status
            wazuh_ok = bool(wazuh_status())
            wazuh_state = "🟢 Online" if wazuh_ok else "🔴 Offline"
        except Exception:
            wazuh_state = "🔴 Non disponibile"

        # SQLite (ban / recidivi)
        bans = "N/D"
        recidivi = "N/D"
        try:
            from modules.sqlite_ban import get_ban_stats
            b, r = get_ban_stats()
            bans = str(b)
            recidivi = str(r)
        except Exception:
            pass

        # Fusion Engine (anomalie recenti)
        anomalies_block = "Nessuna informazione disponibile."
        try:
            from modules.fusion_engine import get_recent_anomalies
            anomalies = get_recent_anomalies()
            if isinstance(anomalies, list) and anomalies:
                lines = []
                for a in anomalies[:5]:
                    if isinstance(a, str):
                        lines.append(f"• {a}")
                    elif isinstance(a, dict):
                        desc = a.get("desc") or a.get("description") or str(a)
                        lines.append(f"• {desc}")
                    else:
                        lines.append(f"• {str(a)}")
                anomalies_block = "\n".join(lines)
            else:
                anomalies_block = "Nessuna anomalia recente rilevata."
        except Exception:
            pass

        # -------------------------------
        # 2) STATISTICHE SURICATA (CACHE)
        # -------------------------------
        total_events = 0
        try:
            for v in ip_index.values():
                total_events += int(v.get("total", 0))
        except Exception:
            total_events = 0

        total_ips = len(ip_index)

        # -------------------------------
        # 3) ERRORI CRITICI (LOG)
        # -------------------------------
        critical_errors = count_critical_errors()

        # -------------------------------
        # 4) TIMESTAMP
        # -------------------------------
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # -------------------------------
        # 5) COSTRUZIONE MESSAGGIO
        # -------------------------------
        msg = f"""📊 *Nanobot SOC Dashboard — v1.3*
Ultimo aggiornamento: `{now_str}`

🟢 *Stato Sistema*
• Alerting Engine / Cache Suricata: {cache_status}
• Wazuh API: {wazuh_state}
• SQLite (ban/recidivi): 🟢 Attivo

📡 *Telemetria Suricata (cache RAM)*
• IP indicizzati: `{total_ips}`
• Eventi totali (cache): `{total_events}`
  • Stabilità: {psi_data.get("psi")} ({psi_data.get("class")})

🚫 *Enforcement*
• Ban attivi: `{bans}`
• Host recidivi: `{recidivi}`

🛑 *Errori critici (ultime 24h)*
`{critical_errors}`

🧠 *Anomalie Recenti (Fusion Engine)*
{anomalies_block}

🔧 *Azioni rapide*
/ipstats 192.168.1.54
/hunt 192.168.1.54
/story 192.168.1.54
/explain "ET TROJAN"
/checkerrors
/clear_cache
"""

        return msg

    except Exception as e:
        return f"❌ Errore nella generazione della dashboard: `{e}`"
