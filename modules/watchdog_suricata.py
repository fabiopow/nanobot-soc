import os
import sys
import time
import logging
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
        if os.path.exists(EVE_PATH) and not os.access(EVE_PATH, os.W_OK):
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
        _execute_actions(decision.actions)
        system_notes.set_last_system_note(decision.note)

        if dispatcher:
            dispatcher.send(f"⚠️ <b>SOC WATCHDOG ACTION</b>\n{decision.note}")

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
def _execute_actions(actions):
    for act in actions:
        if act == "RESTART_SURICATA":
            os.system("systemctl restart suricata")

        elif act == "FIX_PERMS":
            os.system(f"chmod 666 {EVE_PATH}")
            os.system(f"chown suricata:suricata {EVE_PATH}")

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

