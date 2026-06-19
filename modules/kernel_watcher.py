# /opt/nanobot/modules/kernel_watcher.py

import json
import subprocess
import threading
import time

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
    cmd = ["sudo", "journalctl", "-u", "falco-modern-bp", "-", "-o", "cat"]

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
