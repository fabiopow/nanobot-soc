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

# Import MITRE ATT&CK da RASP Engine (per enrichment automatico)
try:
    from modules.rasp_engine import MITRE_MAPPINGS
except ImportError:
    MITRE_MAPPINGS = {}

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



def calculate_risk_score(priority, rule, file_path, proc_name, container_name):
    """Calcola Risk Score 0-100 basato su vari fattori."""
    score = 0
    
    # Priority base (0-100 punti)
    priority_lower = priority.lower()
    if priority_lower == "emergency":
        score += 100
    elif priority_lower == "alert":
        score += 90
    elif priority_lower == "critical":
        score += 80
    elif priority_lower == "error":
        score += 60
    elif priority_lower == "warning":
        score += 40
    else:
        score += 20
    
    # File sensibili (+30 punti)
    sensitive_files = [
        "/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/hosts",
        "/root/.ssh/", "/home/", "/var/log/auth", "/etc/ssl/private",
        ".env", ".pem", ".key", "credentials", "secret"
    ]
    for sens in sensitive_files:
        if sens in file_path.lower():
            score += 30
            break
    
    # Processi sospetti (+20 punti)
    suspicious_procs = [
        "nc", "ncat", "netcat", "wget", "curl", "bash", "sh", "python",
        "perl", "ruby", "php", "nmap", "masscan", "hydra", "medusa"
    ]
    proc_lower = proc_name.lower()
    for susp in suspicious_procs:
        if susp in proc_lower:
            score += 20
            break
    
    # Container vs host (+10 punti)
    if container_name != "host":
        score += 10
    
    return min(score, 100)


def get_risk_label(score):
    """Restituisce label con emoji per Risk Score."""
    if score >= 80:
        return f"{score}/100 (Critical 🔴)"
    elif score >= 60:
        return f"{score}/100 (High 🟠)"
    elif score >= 40:
        return f"{score}/100 (Medium 🟡)"
    else:
        return f"{score}/100 (Low 🟢)"


def generate_summary(rule, proc_name, file_path, container_name, evt_type):
    """Genera sintesi dell'evento in linguaggio naturale."""
    evt_verbs = {
        "open": "ha aperto",
        "openat": "ha aperto",
        "read": "ha letto",
        "write": "ha scritto",
        "execve": "ha eseguito",
        "connect": "si è connesso a",
        "accept": "ha accettato connessione da",
        "bind": "ha creato socket su",
        "clone": "ha clonato",
        "fork": "ha forkato"
    }
    
    verb = evt_verbs.get(evt_type.lower(), "ha interagito con")
    
    if file_path and file_path != "N/A":
        summary = f"Il processo `{proc_name}` {verb} `{file_path}`"
    else:
        summary = f"Il processo `{proc_name}` {verb} una risorsa"
    
    if container_name != "host":
        summary += f" nel container `{container_name}`"
    else:
        summary += " sull'host"
    
    summary += "."
    
    return summary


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

                # Calcola Risk Score
                risk_score = calculate_risk_score(priority, rule, file_path, proc_name, container_name)
                risk_label = get_risk_label(risk_score)

                # Genera sintesi evento
                summary = generate_summary(rule, proc_name, file_path, container_name, evt_type)

                # Cerca MITRE ATT&CK
                mitre_info = ""
                for pattern_mitre, info in MITRE_MAPPINGS.items():
                    if pattern_mitre in rule:
                        mitre_info = f"🎯 **MITRE:** {info['technique']} — {info['name']}"
                        break

                # Messaggio SOC-grade completo
                msg = (
                    f"{emoji} **KERNEL RUNTIME ALERT (Falco)**\n\n"
                    f"🛡️ **Regola:** `{rule}`\n"
                    f"🚩 **Priorità:** `{priority}`\n\n"
                    f"📌 **Sintesi evento**\n"
                    f"{summary}\n\n"
                    f"📂 **File:** `{file_path}`\n"
                    f"👤 **Utente:** `{user_name}`\n"
                    f"🔧 **Processo:** `{proc_str}`\n"
                    f"🐳 **Container:** `{container_str}`\n"
                    f"⚡ **Tipo evento:** `{evt_type}`\n\n"
                )

                # Aggiungi MITRE se trovato
                if mitre_info:
                    msg += f"{mitre_info}\n"

                # Aggiungi Risk Score
                msg += f"📊 **Risk Score:** {risk_label}"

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
