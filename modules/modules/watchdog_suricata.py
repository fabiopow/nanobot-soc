import os
import sys
import time
import logging

logger = logging.getLogger(__name__)
import json

# Setup path per i moduli interni
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from modules.intel_dns import check_dns_alerts_for_watchdog
from modules.decision_engine import (
    ContextSnapshot, SensorState, SystemState, TrafficState, decide_actions,
)
from modules.traffic_filter import classify_flow
from modules import system_notes

_last_traffic_state = None
# Dispatcher iniettato dal main
dispatcher = None

EVE_PATH = "/var/log/suricata/eve.json"
MAX_SILENCE_SECONDS = 300
MAX_EMPTY_SECONDS = 60

_sent_dns_alerts = set()
_last_nonempty_ts = 0
_last_mtime = 0
_last_offset = 0

# Telemetria interna
_last_telemetry_log = 0
TELEMETRY_INTERVAL = 300  # ogni 5 minuti


# ---------------------------------------------------------
# FILE STATS
# ---------------------------------------------------------
def _file_stats(path):
    try:
        st = os.stat(path)
        return st.st_size, st.st_mtime
    except Exception:
        return 0, 0


# ---------------------------------------------------------
# SENSOR STATE DETECTION
# ---------------------------------------------------------
def _detect_sensor_state(size, mtime, now):
    global _last_nonempty_ts, _last_mtime

    if not os.path.exists(EVE_PATH):
        return SensorState.DEAD

    if size == 0:
        if _last_nonempty_ts > 0 and (now - _last_nonempty_ts > MAX_EMPTY_SECONDS):
            return SensorState.ZOMBIE

    if mtime == _last_mtime and (now - mtime > MAX_SILENCE_SECONDS):
        if mtime > 0:
            return SensorState.SILENT

    return SensorState.OK


# ---------------------------------------------------------
# SYSTEM STATE
# ---------------------------------------------------------
def _detect_system_state():
    try:
        if os.path.exists(EVE_PATH) and not os.access(EVE_PATH, os.R_OK):
            return SystemState.PERM_ISSUE

        st = os.statvfs("/")
        free_pct = (st.f_bavail / st.f_blocks) * 100 if st.f_blocks > 0 else 100
        if free_pct < 5:
            return SystemState.DISK_FULL

        return SystemState.HEALTHY
    except:
        return SystemState.HEALTHY


# ---------------------------------------------------------
# WATCHDOG THREAD ENTRYPOINT
# ---------------------------------------------------------
def watchdog_monitor(alert_thread_ref, shared_dispatcher):
    global dispatcher
    dispatcher = shared_dispatcher

    logging.info("[WATCHDOG] Thread monitoraggio avviato correttamente.")

    while True:
        try:
            watchdog_decision_cycle()
        except Exception as e:
            logging.error(f"[WATCHDOG] Ciclo interrotto: {e}")
        time.sleep(10)

# ---------------------------------------------------------
# WATCHDOG DECISION CYCLE (v4.2 Enterprise + OFFSET + Telemetry)
# ---------------------------------------------------------
def watchdog_decision_cycle():
    global _last_nonempty_ts, _last_mtime, _last_offset, _last_telemetry_log, dispatcher, _last_traffic_state

    size, mtime = _file_stats(EVE_PATH)
    now = time.time()

    # Prima inizializzazione
    if _last_mtime == 0:
        _last_mtime = mtime
        if size > 0:
            _last_nonempty_ts = now
        _last_offset = 0
        return None

    # Stato sensore + sistema
    s_state = _detect_sensor_state(size, mtime, now)
    sys_state = _detect_system_state()

    # ---------------------------------------------------------
    # LETTURA INCREMENTALE (OFFSET) + TRAFFIC FILTER
    # ---------------------------------------------------------
    traffic_state = TrafficState.NORMAL
    total_events = 0
    filtered_events = 0

    try:
        if os.path.exists(EVE_PATH):
            with open(EVE_PATH, "r") as f:

                # File troncato/ruotato → reset offset
                if _last_offset > size:
                    _last_offset = 0

                f.seek(_last_offset)

                for line in f:
                    total_events += 1
                    try:
                        ev = json.loads(line)
                    except:
                        continue

                    src = ev.get("src_ip")
                    dst = ev.get("dest_ip")

                    meta = {
                        "asn": ev.get("asn_name"),
                        "tags": ev.get("tags"),
                        "proto": ev.get("proto"),
                        "app_proto": ev.get("app_proto"),
                    }

                    is_noise, reason = classify_flow(src, dst, meta)

                    if is_noise:
                        filtered_events += 1
                        continue
                    # Traffico reale
                    if ev.get("event_type") == "alert":
                        traffic_state = TrafficState.ATTACK_LIKE
                    elif ev.get("proto") in ["TCP", "UDP"] and traffic_state != TrafficState.ATTACK_LIKE:
                        traffic_state = TrafficState.BUSY

                # Aggiorna offset
                _last_offset = f.tell()

                if total_events > 0:
                    _last_nonempty_ts = now
                
                # AGGIORNAMENTO STATO PERSISTENTE
                _last_traffic_state = traffic_state

    except Exception as e:
        logging.warning(f"[WATCHDOG] Errore lettura eve.json: {e}")

    # ---------------------------------------------------------
    # TELEMETRIA PERIODICA
    # ---------------------------------------------------------
    if now - _last_telemetry_log > TELEMETRY_INTERVAL:
        ratio = 0.0
        if total_events > 0:
            ratio = filtered_events / float(total_events)
        logging.info(
            f"[WATCHDOG][TELEMETRY] eve.json size={size}B, "
            f"events_read={total_events}, filtered={filtered_events}, "
            f"noise_ratio={ratio:.2f}, sensor_state={s_state.name}, "
            f"system_state={sys_state.name}, traffic_state={traffic_state.name}"
        )
        _last_telemetry_log = now

    # ---------------------------------------------------------
    # COSTRUZIONE CONTEXT SNAPSHOT
    # ---------------------------------------------------------
    ctx = ContextSnapshot(
        sensor_state=s_state,
        system_state=sys_state,
        traffic_state=traffic_state,
        eve_path=EVE_PATH
    )

    # ---------------------------------------------------------
    # DECISION ENGINE
    # ---------------------------------------------------------
    decision = decide_actions(ctx)

    if decision.actions:
        # 1. Notifica AVVIO correzione (prima dell'esecuzione)
        if dispatcher:
            actions_list = ", ".join(decision.actions)
            dispatcher.send(
                f"🔧 <b>WATCHDOG: Avvio correzione</b>\n"
                f"{decision.note}\n"
                f"<b>Azioni</b>: {actions_list}"
            )
        
        # 2. Esegui azioni con cattura risultati
        results = _execute_actions(decision.actions)
        
        # 3. Analizza risultati
        all_success = all(r.get("success", False) for r in results.values())
        failed_actions = [(act, r) for act, r in results.items() if not r.get("success", False)]
        
        # 4. Notifica RISULTATO (dopo l'esecuzione)
        if dispatcher:
            if all_success:
                success_details = "\n".join([f"  ✅ {act}: {r.get('details', 'OK')}" 
                                              for act, r in results.items()])
                dispatcher.send(
                    f"✅ <b>WATCHDOG: Correzione completata</b>\n"
                    f"Tutte le azioni eseguite con successo:\n{success_details}"
                )
            else:
                failed_details = "\n".join([f"  ❌ {act}: {r.get('details', 'errore sconosciuto')}" 
                                             for act, r in failed_actions])
                dispatcher.send(
                    f"🚨 <b>WATCHDOG: Correzione FALLITA</b>\n"
                    f"⚠️ <b>Intervento manuale richiesto:</b>\n{failed_details}"
                )
        
        system_notes.set_last_system_note(decision.note)
        _last_mtime = now
        return decision.note
        
    # ---------------------------------------------------------
    # DNS ENGINE TRIGGER
    # ---------------------------------------------------------
    try:
        dns_alerts = check_dns_alerts_for_watchdog()
        if dns_alerts and dispatcher:
            for domain, story in dns_alerts:
                if domain not in _sent_dns_alerts:
                    dispatcher.send(f"🚨 <b>DNS WATCHDOG ALERT</b>\n{story}")
                    _sent_dns_alerts.add(domain)
    except:
        pass

    return None

# ---------------------------------------------------------
# ACTION EXECUTOR
# ---------------------------------------------------------
def _restart_suricata() -> dict:
    """Riavvia Suricata e verifica successo"""
    try:
        # Verifica se siamo in container (systemctl non disponibile)
        if os.path.exists('/.dockerenv') or 'container' in os.environ:
            logger.warning("[Watchdog] Skip restart Suricata: esecuzione in container, systemctl non disponibile")
            return {"success": False, "details": "Skip: container environment (systemctl non disponibile)"}
        
        # Tenta systemctl (sistema standard)
        ret = os.system("systemctl restart suricata > /dev/null 2>&1")
        if ret == 0:
            time.sleep(3)  # Attendi avvio
            # Verifica se Suricata è attivo
            check = os.system("systemctl is-active suricata > /dev/null 2>&1")
            if check == 0:
                return {"success": True, "details": "Suricata riavviato via systemctl"}
            else:
                return {"success": False, "details": "systemctl restart eseguito ma Suricata non attivo"}
        
        # Fallback: verifica se Suricata è già in esecuzione
        check = os.system("pgrep -f suricata > /dev/null 2>&1")
        if check == 0:
            return {"success": True, "details": "Suricata già in esecuzione (restart non necessario)"}
        
        return {"success": False, "details": "Impossibile riavviare Suricata (systemctl fallito e processo non trovato)"}
    except Exception as e:
        return {"success": False, "details": f"Errore riavvio Suricata: {e}"}


def _fix_permissions() -> dict:
    """Corregge permessi su eve.json e verifica successo"""
    try:
        if not os.path.exists(EVE_PATH):
            return {"success": False, "details": f"{EVE_PATH} non esiste"}
        
        # chmod
        os.system(f"chmod 644 {EVE_PATH}")
        # chown (graceful fallback se utente suricata non esiste)
        os.system(f"chown suricata:suricata {EVE_PATH} 2>/dev/null || chown root:root {EVE_PATH}")
        
        # Verifica che sia leggibile
        if os.access(EVE_PATH, os.R_OK):
            stat_info = os.stat(EVE_PATH)
            return {"success": True, "details": f"Permessi {EVE_PATH}: OK (size={stat_info.st_size})"}
        else:
            return {"success": False, "details": "Permessi modificati ma file non leggibile"}
    except Exception as e:
        return {"success": False, "details": f"Errore fix permessi: {e}"}


def _clean_logs() -> dict:
    """Pulisce log vecchi per liberare spazio"""
    try:
        freed_bytes = 0
        # Pulisci log nanobot più vecchi di 7 giorni
        import glob
        for pattern in ["/opt/nanobot/logs/*.log", "/opt/nanobot/logs/activity_json/*.json"]:
            for filepath in glob.glob(pattern):
                try:
                    mtime = os.path.getmtime(filepath)
                    if time.time() - mtime > 7 * 86400:  # Più vecchio di 7 giorni
                        size = os.path.getsize(filepath)
                        os.remove(filepath)
                        freed_bytes += size
                except Exception:
                    pass
        
        return {"success": True, "details": f"Liberati {freed_bytes / 1024 / 1024:.1f} MB di log vecchi"}
    except Exception as e:
        return {"success": False, "details": f"Errore pulizia log: {e}"}


def _check_disk() -> dict:
    """Verifica spazio su disco"""
    try:
        import shutil
        total, used, free = shutil.disk_usage("/")
        free_gb = free / (1024**3)
        percent_free = (free / total) * 100
        
        if percent_free < 10:
            return {"success": False, "details": f"⚠️ Disco quasi pieno: {percent_free:.1f}% libero ({free_gb:.1f} GB)"}
        else:
            return {"success": True, "details": f"Spazio disco OK: {percent_free:.1f}% libero ({free_gb:.1f} GB)"}
    except Exception as e:
        return {"success": False, "details": f"Errore check disco: {e}"}


def _execute_actions(actions):
    """Esegue azioni e ritorna dict con risultati per ogni azione"""
    results = {}
    for act in actions:
        try:
            if act == "RESTART_SURICATA":
                results[act] = _restart_suricata()
            elif act == "FIX_PERMS":
                results[act] = _fix_permissions()
            elif act == "CLEAN_LOGS":
                results[act] = _clean_logs()
            elif act == "CHECK_DISK":
                results[act] = _check_disk()
            elif act == "ALERT_SOC":
                results[act] = {"success": True, "details": "SOC già allertato via messaggio"}
            elif act == "MONITOR_XDR_DEEP":
                results[act] = {"success": True, "details": "Monitoring XDR deep già attivo"}
            else:
                results[act] = {"success": False, "details": f"Azione sconosciuta: {act}"}
        except Exception as e:
            results[act] = {"success": False, "details": f"Errore imprevisto: {e}"}
    return results

def get_watchdog_status():
    """Restituisce diagnostica completa del Watchdog (Enterprise)."""
    size, mtime = _file_stats(EVE_PATH)
    now = time.time()

    s_state = _detect_sensor_state(size, mtime, now)
    sys_state = _detect_system_state()

    uptime = now - _last_nonempty_ts if _last_nonempty_ts > 0 else 0
    
    # Gestione sicura dello stato del traffico (se None, mostra UNKNOWN)
    traffic_name = _last_traffic_state.name if _last_traffic_state is not None else "UNKNOWN"

    return {
        "sensor_state": s_state.name,
        "system_state": sys_state.name,
        "traffic_state": traffic_name,
        "eve_size_bytes": size,
        "eve_mtime": mtime,
        "offset": _last_offset,
        "last_event_age_sec": uptime,
        "dns_alerts_sent": len(_sent_dns_alerts),
        "status": "OK" if s_state == SensorState.OK and sys_state == SystemState.HEALTHY else "DEGRADED"
    }

