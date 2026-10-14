"""
Gestione schedulazioni per investigazioni automatiche
Storage JSON-based per semplicità e portabilità
"""
import json
import os
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import logging

from .auto_discovery import get_active_ips

logger = logging.getLogger(__name__)

SCHEDULES_FILE = "/opt/nanobot/modules/auto_investigate/data/schedules.json"


def _ensure_data_dir():
    """Crea directory data se non esiste"""
    os.makedirs(os.path.dirname(SCHEDULES_FILE), exist_ok=True)


def _load_schedules() -> Dict:
    """Carica schedulazioni da JSON"""
    _ensure_data_dir()
    
    if not os.path.exists(SCHEDULES_FILE):
        return {"schedules": []}
    
    try:
        with open(SCHEDULES_FILE, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"[Schedule] Errore caricamento: {e}")
        return {"schedules": []}


def _save_schedules(data: Dict):
    """Salva schedulazioni su JSON"""
    try:
        _ensure_data_dir()
        with open(SCHEDULES_FILE, 'w') as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        logger.error(f"[Schedule] Errore salvataggio: {e}")


def add_schedule(
    target: str,
    frequency: str,
    time_str: str,
    pipeline: str = "full",
    auto_discovery: bool = False
) -> Dict:
    """
    Aggiunge nuova schedulazione.
    
    Args:
        target: IP, hostname o username (o "auto" per auto-discovery)
        frequency: "daily" o "weekly"
        time_str: formato HH:MM (es. "03:00")
        pipeline: tipo di pipeline (full, run, host, user, campaign, baseline)
        auto_discovery: se True, investiga tutti gli IP attivi
    
    Returns:
        Dizionario con id e dettagli schedulazione
    """
    # Validazione time_str
    try:
        hour, minute = map(int, time_str.split(':'))
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError
    except:
        return {"error": "Formato ora non valido. Usa HH:MM (es. 03:00)"}
    
    # Validazione frequency
    if frequency not in ["daily", "weekly", "monthly"]:
        return {"error": "Frequenza non valida. Usa 'daily', 'weekly' o 'monthly'"}
    
    # Validazione pipeline
    valid_pipelines = ["full", "run", "host", "user", "campaign", "baseline"]
    if pipeline not in valid_pipelines:
        return {"error": f"Pipeline non valida. Usa: {', '.join(valid_pipelines)}"}
    
    # Calcola next_run
    now = datetime.now()
    target_time = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    
    # Se l'ora è già passata oggi, schedula per domani
    if target_time <= now:
        target_time += timedelta(days=1)
    
    # Se weekly, trova il prossimo giorno (domenica = 0)
    if frequency == "weekly":
        days_until_sunday = (6 - now.weekday()) % 7
        if days_until_sunday == 0 and target_time <= now:
            days_until_sunday = 7
        target_time += timedelta(days=days_until_sunday)
    
    # Se monthly, trova il primo giorno del prossimo mese
    elif frequency == "monthly":
        # Se siamo già passati il giorno 1 di questo mese, vai al prossimo mese
        if now.day > 1 or target_time <= now:
            if now.month == 12:
                target_time = target_time.replace(year=now.year + 1, month=1, day=1)
            else:
                target_time = target_time.replace(month=now.month + 1, day=1)
    
    # Crea schedulazione
    schedule = {
        "id": f"sched_{uuid.uuid4().hex[:8]}",
        "target": target,
        "frequency": frequency,
        "time": time_str,
        "pipeline": pipeline,
        "auto_discovery": auto_discovery,
        "next_run": target_time.isoformat(),
        "created": now.isoformat(),
        "last_run": None,
        "last_error": None,
        "enabled": True
    }
    
    # Log se auto-discovery
    if auto_discovery:
        logger.info(f"[Schedule] Creata schedulazione con auto-discovery: {schedule['id']}")
    
    # Salva
    data = _load_schedules()
    data["schedules"].append(schedule)
    _save_schedules(data)
    
    logger.info(f"[Schedule] Aggiunta schedulazione: {schedule['id']}")
    return schedule


def remove_schedule(schedule_id: str) -> bool:
    """Rimuove schedulazione per ID"""
    data = _load_schedules()
    original_count = len(data["schedules"])
    
    data["schedules"] = [s for s in data["schedules"] if s["id"] != schedule_id]
    
    if len(data["schedules"]) < original_count:
        _save_schedules(data)
        logger.info(f"[Schedule] Rimossa schedulazione: {schedule_id}")
        return True
    
    return False


def list_schedules() -> List[Dict]:
    """Lista tutte le schedulazioni attive"""
    data = _load_schedules()
    return [s for s in data["schedules"] if s.get("enabled", True)]


def get_due_schedules() -> List[Dict]:
    """Ritorna schedulazioni dovute (next_run <= now)"""
    now = datetime.now()
    data = _load_schedules()
    
    due = []
    for schedule in data["schedules"]:
        if not schedule.get("enabled", True):
            continue
        
        # KILL SWITCH: filtra schedulazioni auto-discovery (causa loop TG)
        if "auto" in schedule.get("id", "").lower():
            continue
        if schedule.get("auto_discovery", False):
            continue
        
        try:
            next_run = datetime.fromisoformat(schedule["next_run"])
            if next_run <= now:
                due.append(schedule)
        except Exception as e:
            logger.error(f"[Schedule] Errore parsing next_run per {schedule['id']}: {e}")
    
    return due


def update_next_run(schedule_id: str, frequency: str, time_str: str):
    """Aggiorna next_run dopo esecuzione"""
    now = datetime.now()
    hour, minute = map(int, time_str.split(':'))
    
    target_time = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    
    if frequency == "daily":
        target_time += timedelta(days=1)
    elif frequency == "weekly":
        target_time += timedelta(days=7)
    elif frequency == "monthly":
        # Prossimo mese, giorno 1
        if now.month == 12:
            target_time = target_time.replace(year=now.year + 1, month=1, day=1)
        else:
            target_time = target_time.replace(month=now.month + 1, day=1)
    
    data = _load_schedules()
    for schedule in data["schedules"]:
        if schedule["id"] == schedule_id:
            schedule["next_run"] = target_time.isoformat()
            schedule["last_run"] = now.isoformat()
            break
    
    _save_schedules(data)
    logger.info(f"[Schedule] Aggiornato next_run per {schedule_id}: {target_time}")


def get_schedule(schedule_id: str) -> Optional[Dict]:
    """Ritorna schedulazione per ID"""
    data = _load_schedules()
    for schedule in data["schedules"]:
        if schedule["id"] == schedule_id:
            return schedule
    return None

def update_last_error(schedule_id: str, error_msg: Optional[str]):
    """Aggiorna campo last_error dopo esecuzione"""
    data = _load_schedules()
    for schedule in data["schedules"]:
        if schedule["id"] == schedule_id:
            schedule["last_error"] = error_msg
            break
    _save_schedules(data)
    if error_msg:
        logger.warning(f"[Schedule] Errore per {schedule_id}: {error_msg[:100]}")
