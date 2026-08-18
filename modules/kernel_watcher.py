# /opt/nanobot/modules/kernel_watcher.py
#
# ⚠️ MODULO DORMIENTE (non collegato in nanobot.py) — v14.10.145
# Questo watcher Falco real-time è RIDONDANTE con modules/falco_engine.py,
# già operativo con 7 comandi (/falco_alerts, /falco_critical, /falco_rules,
# /falco_stats, /falco_watch, /falco_correlate, /falco_help).
#
# Differenza: questo modulo farebbe push real-time (thread in background),
# ma NON ha whitelist rumore → genererebbe spam di alert (Falco è molto rumoroso).
#
# Bug fixati in v14.10.145:
#   - typo unità systemd: falco-modern-bp → falco-modern-bpf
#   - aggiunto flag -f per real-time follow (prima il thread moriva subito)
#
# Per attivarlo in futuro: aggiungere whitelist + rate-limit, poi
#   from modules.kernel_watcher import start_kernel_watcher
#   start_kernel_watcher(queue_obj)

import json
import subprocess
import threading

# ============================================================
#  CORE: FALCO RUNTIME WATCHER
# ============================================================

def watch_kernel(queue_obj):
    """
    Legge gli alert di Falco dal Journal in tempo reale.
    Filtra solo JSON validi e genera alert SOC-grade.
    """
    print("📡 Kernel Watcher (Falco Engine) avviato...")

    # Falco modern BPF service
    cmd = ["sudo", "journalctl", "-u", "falco-modern-bpf", "-f", "-o", "cat"]

    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        for line in process.stdout:
            line = line.strip()

            # Filtra solo JSON validi
            if not (line.startswith("{") and "rule" in line):
                continue

            try:
                alert = json.loads(line)

                priority = alert.get("priority", "NOTICE")
                output = alert.get("output", "Nessun dettaglio fornito.")
                rule = alert.get("rule", "Regola Sconosciuta")

                # Emoji in base alla severità
                if priority.lower() in ["emergency", "alert", "critical", "error"]:
                    emoji = "🚨"
                else:
                    emoji = "⚠️"

                # Messaggio SOC-grade
                msg = (
                    f"{emoji} **KERNEL RUNTIME ALERT (Falco)**\n\n"
                    f"🛡️ **Regola:** `{rule}`\n"
                    f"🚩 **Priorità:** `{priority}`\n"
                    f"📝 **Dettaglio:** {output}"
                )

                # Invio al bot
                if "event_queue" in globals() or queue_obj:
                    queue_obj.put(msg)

            except json.JSONDecodeError:
                continue  # ignora righe non valide

    except Exception as e:
        print(f"❌ Errore nel Kernel Watcher: {e}")

# ============================================================
#  THREAD WRAPPER
# ============================================================
def start_kernel_watcher(queue_obj):
    """
    Avvia il watcher Falco in un thread daemon.
    """
    try:
        thread = threading.Thread(
            target=watch_kernel,
            args=(queue_obj,), # Passiamo la coda al thread
            daemon=True,
            name="FalcoWatcher-Thread"
        )
        thread.start()
        print("🟢 Kernel Watcher avviato correttamente.")
    except Exception as e:
        print(f"❌ Impossibile avviare il Kernel Watcher: {e}")
