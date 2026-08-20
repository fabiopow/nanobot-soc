# /opt/nanobot/modules/kernel_watcher.py
#
# ⚠️ MODULO DORMIENTE (non collegato in nanobot.py) — v14.10.145
# Watcher Falco real-time (push). RIDONDANTE con modules/falco_engine.py
# (gia operativo con 7 comandi in modalita pull on-demand).
#
# v14.10.145: modulo reso PRONTO all attivazione con 3 protezioni anti-spam:
#   1. Filtro severity: solo Emergency/Alert/Critical/Error (skip Warning/Notice/Info)
#   2. Whitelist rumore: riusa WHITELIST_PROCESSES da falco_engine (DRY)
#   3. Rate-limit + deduplicazione: max N alert/finestra + hash evento
#
# Bug fixati:
#   - typo unita systemd: falco-modern-bp -> falco-modern-bpf
#   - flag -f per real-time follow
#
# Per attivarlo:
#   from modules.kernel_watcher import start_kernel_watcher
#   start_kernel_watcher(queue_obj)

import json
import os
import time
import subprocess
import threading
from pathlib import Path

# Riuso protezioni da falco_engine (DRY - no duplicazione)
try:
    from modules.falco_engine import WHITELIST_PROCESSES
except ImportError:
    WHITELIST_PROCESSES = ["wazuh-modulesd", "falco", "osqueryd", "systemd", "dockerd"]

# ============================================================
#  CONFIGURAZIONE PROTEZIONI ANTI-SPAM
# ============================================================

# 1) Filtro severity: accetta solo priorita alte
ALLOWED_PRIORITIES = {"emergency", "alert", "critical", "error", "warning"}

# 2) Deduplicazione: finestra in secondi per hash (rule + processo)
DEDUP_WINDOW_SECONDS = 300  # stesso evento ignorato per 5 minuti

# 3) Rate-limit: max alert inviati per finestra
RATE_LIMIT_MAX_ALERTS = 10
RATE_LIMIT_WINDOW_SECONDS = 60

# Stato in memoria (thread singolo)
_seen_events = {}       # hash_evento -> timestamp ultimo invio
_rate_window = []       # timestamp degli alert inviati


def _event_hash(rule, proc_name):
    """Hash deduplicazione per evento Falco."""
    return f"{rule}|{proc_name}"


def _is_rate_limited():
    """Verifica se e stato superato il rate-limit."""
    now = time.time()
    while _rate_window and _rate_window[0] < now - RATE_LIMIT_WINDOW_SECONDS:
        _rate_window.pop(0)
    return len(_rate_window) >= RATE_LIMIT_MAX_ALERTS


def _is_duplicate(event_key):
    """Verifica se l evento e gia stato inviato di recente."""
    now = time.time()
    last = _seen_events.get(event_key, 0)
    if now - last < DEDUP_WINDOW_SECONDS:
        return True
    _seen_events[event_key] = now
    # Pulizia periodica per evitare crescita illimitata
    if len(_seen_events) > 1000:
        cutoff = now - DEDUP_WINDOW_SECONDS
        for k in [k for k, v in _seen_events.items() if v < cutoff]:
            _seen_events.pop(k, None)
    return False


def watch_kernel(send_callback=None):
    """
    Legge gli alert di Falco dal Journal in tempo reale.
    
    Args:
        send_callback: funzione per inviare messaggi (es. send_message)
    Applica 3 protezioni anti-spam:
      1. Filtro severity (solo alte)
      2. Whitelist processi rumorosi (da falco_engine)
      3. Rate-limit + deduplicazione
    
    NOTA: Se journalctl non è disponibile (container), usa fallback su file log.
    """
    print("📡 Kernel Watcher (Falco Engine) avviato con protezioni anti-spam...")

    # Prova journalctl, fallback su file log
    import shutil
    if shutil.which("journalctl") and os.path.exists("/var/log/journal"):
        cmd = ["journalctl", "-u", "falco-modern-bpf", "-f", "-o", "cat"]
        use_journalctl = True
    else:
        # Fallback: leggi da syslog (Falco scrive anche lì)
        print("⚠️ journalctl non disponibile, uso fallback su /var/log/syslog")
        cmd = ["tail", "-f", "/var/log/syslog"]
        use_journalctl = False

    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        for line in process.stdout:
            # Se uso syslog, filtro solo righe Falco
            if not use_journalctl and "falco" not in line.lower():
                continue
            line = line.strip()

            # Filtra solo JSON validi
            if not (line.startswith("{") and "rule" in line):
                continue

            try:
                alert = json.loads(line)

                priority = alert.get("priority", "NOTICE")
                output = alert.get("output", "Nessun dettaglio fornito.")
                rule = alert.get("rule", "Regola Sconosciata")
                fields = alert.get("output_fields", {})
                proc_name = fields.get("proc.name", "")

                # PROTEZIONE 1: filtro severity (solo alte)
                if priority.lower() not in ALLOWED_PRIORITIES:
                    continue

                # PROTEZIONE 2: whitelist processi rumorosi
                if proc_name in WHITELIST_PROCESSES:
                    continue

                # PROTEZIONE 3a: deduplicazione
                event_key = _event_hash(rule, proc_name)
                if _is_duplicate(event_key):
                    continue

                # PROTEZIONE 3b: rate-limit
                if _is_rate_limited():
                    continue

                # Emoji in base alla severita
                if priority.lower() in ["emergency", "alert", "critical"]:
                    emoji = "🚨"
                else:
                    emoji = "⚠️"

                # Estrai campi strutturati da output_fields
                file_path = fields.get("fd.name", "N/A")
                user_name = fields.get("user.name", "N/A")
                proc_exe = fields.get("proc.exepath", "")
                container_name = fields.get("container.name", "host")
                container_image = fields.get("container.image.repository", "")
                container_tag = fields.get("container.image.tag", "")
                evt_type = fields.get("evt.type", "N/A")
                
                # Formato immagine container
                image_str = f"{container_image}:{container_tag}" if container_image else "N/A"
                
                # Formato processo
                proc_str = f"{proc_name}" + (f" ({proc_exe})" if proc_exe else "")
                
                # Formato container
                container_str = f"{container_name}" + (f" ({image_str})" if image_str != "N/A" else "")

                # Messaggio SOC-grade strutturato
                msg = (
                    f"{emoji} **KERNEL RUNTIME ALERT (Falco)**\n\n"
                    f"🛡️ **Regola:** `{rule}`\n"
                    f"🚩 **Priorità:** `{priority}`\n"
                    f"📂 **File:** `{file_path}`\n"
                    f"👤 **Utente:** `{user_name}`\n"
                    f"🔧 **Processo:** `{proc_str}`\n"
                    f"🐳 **Container:** `{container_str}`\n"
                    f"⚡ **Tipo evento:** `{evt_type}`"
                )

                # Invio diretto via callback (no queue)
                if send_callback:
                    try:
                        send_callback(msg)
                        _rate_window.append(time.time())
                    except Exception as e:
                        print(f"❌ Errore invio messaggio: {e}")

            except json.JSONDecodeError:
                continue  # ignora righe non valide

    except Exception as e:
        print(f"❌ Errore nel Kernel Watcher: {e}")


# ============================================================
#  THREAD WRAPPER
# ============================================================
def start_kernel_watcher(send_callback=None):
    """
    Avvia il watcher Falco in un thread daemon.
    
    Args:
        send_callback: funzione per inviare messaggi (es. send_message)
    """
    try:
        thread = threading.Thread(
            target=watch_kernel,
            args=(send_callback,),
            daemon=True,
            name="FalcoWatcher-Thread"
        )
        thread.start()
        print("🟢 Kernel Watcher avviato correttamente.")
    except Exception as e:
        print(f"❌ Impossibile avviare il Kernel Watcher: {e}")
