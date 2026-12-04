#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 33+ — Purple Team Cron Scheduler
======================================
Esecuzioni automatiche periodiche di scenari Purple Team.

Autore: Nanobot SOC Team
"""

import json
import logging
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("nanobot.purple_team_cron")


# ============================================================
# CRON CONFIGURATION
# ============================================================

CRON_CONFIG_PATH = "data/purple_team_cron.json"


def _load_cron_config() -> Dict:
    """Carica configurazione cron"""
    try:
        path = Path(CRON_CONFIG_PATH)
        if path.exists():
            with open(path) as f:
                return json.load(f)
    except Exception as e:
        logger.warning(f"[PT Cron] Errore caricamento config: {e}")
    
    # Config default
    return {
        "enabled": True,
        "last_run": None,
        "scheduled_scenarios": [
            {
                "scenario_id": "T1110_brute_force_ssh",
                "frequency": "daily",
                "hour": "03:00",
                "dry_run": True,
                "enabled": True
            },
            {
                "scenario_id": "T1046_port_scanning",
                "frequency": "weekly",
                "day_of_week": 0,  # Lunedì
                "hour": "04:00",
                "dry_run": True,
                "enabled": True
            },
            {
                "scenario_id": "T1071_c2_beaconing",
                "frequency": "daily",
                "hour": "02:30",
                "dry_run": True,
                "enabled": True
            },
            {
                "scenario_id": "T1595_active_scanning",
                "frequency": "daily",
                "hour": "05:00",
                "dry_run": True,
                "enabled": True
            },
            {
                "scenario_id": "T1486_ransomware_sim",
                "frequency": "weekly",
                "day_of_week": 6,  # Domenica
                "hour": "06:00",
                "dry_run": True,
                "enabled": True
            }
        ]
    }


def _save_cron_config(config: Dict):
    """Salva configurazione cron"""
    try:
        Path("data").mkdir(exist_ok=True)
        with open(CRON_CONFIG_PATH, 'w') as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        logger.error(f"[PT Cron] Errore salvataggio: {e}")


def get_due_scenarios() -> List[Dict]:
    """Ritorna scenari da eseguire ora"""
    config = _load_cron_config()
    
    if not config.get("enabled", False):
        return []
    
    now = datetime.now()
    last_run_str = config.get("last_run")
    last_run = datetime.fromisoformat(last_run_str) if last_run_str else datetime.min
    
    due = []
    
    for sched in config.get("scheduled_scenarios", []):
        if not sched.get("enabled", False):
            continue
        
        scenario_id = sched.get("scenario_id")
        frequency = sched.get("frequency", "daily")
        hour_str = sched.get("hour", "03:00")
        
        try:
            hour, minute = map(int, hour_str.split(':'))
        except:
            continue
        
        # Determina se è dovuto
        is_due = False
        
        if frequency == "hourly":
            # Esegui ogni ora se è passato >= 1 ora
            if (now - last_run) >= timedelta(hours=1):
                is_due = True
        
        elif frequency == "daily":
            # Esegui una volta al giorno all'ora specificata
            scheduled_time = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if last_run < scheduled_time <= now:
                is_due = True
        
        elif frequency == "weekly":
            # Esegui una volta a settimana nel giorno specificato
            target_day = sched.get("day_of_week", 0)
            if now.weekday() == target_day:
                scheduled_time = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
                if last_run < scheduled_time <= now:
                    is_due = True
        
        if is_due:
            due.append({
                "scenario_id": scenario_id,
                "dry_run": sched.get("dry_run", True),
                "frequency": frequency
            })
    
    return due


def run_scheduled_scenarios() -> Dict:
    """Esegue scenari programmati"""
    due = get_due_scenarios()
    
    if not due:
        return {"executed": 0, "results": []}
    
    from modules.purple_team_engine import get_purple_team_engine
    engine = get_purple_team_engine()
    
    results = []
    
    for sched in due:
        scenario_id = sched["scenario_id"]
        dry_run = sched["dry_run"]
        
        logger.info(f"[PT Cron] Esecuzione programmata: {scenario_id}")
        
        try:
            result = engine.execute_scenario(scenario_id, dry_run=dry_run)
            results.append({
                "scenario_id": scenario_id,
                "execution_id": result.execution_id,
                "status": result.status.value,
                "detection_result": result.detection_result.value,
                "dry_run": dry_run
            })
        except Exception as e:
            logger.error(f"[PT Cron] Errore {scenario_id}: {e}")
            results.append({
                "scenario_id": scenario_id,
                "error": str(e)
            })
    
    # Aggiorna last_run
    config = _load_cron_config()
    config["last_run"] = datetime.now().isoformat()
    _save_cron_config(config)
    
    return {
        "executed": len(results),
        "results": results,
        "timestamp": datetime.now().isoformat()
    }


def get_cron_status() -> Dict:
    """Stato dello scheduler"""
    config = _load_cron_config()
    
    due = get_due_scenarios()
    
    return {
        "enabled": config.get("enabled", False),
        "last_run": config.get("last_run"),
        "scheduled_count": len(config.get("scheduled_scenarios", [])),
        "enabled_count": sum(1 for s in config.get("scheduled_scenarios", []) if s.get("enabled")),
        "due_now": len(due),
        "schedules": config.get("scheduled_scenarios", [])
    }


def update_cron_schedule(scenario_id: str, frequency: str = "daily", hour: str = "03:00", 
                         dry_run: bool = True, enabled: bool = True) -> bool:
    """Aggiorna/aggiungi schedulazione"""
    config = _load_cron_config()
    
    # Rimuovi esistente
    config["scheduled_scenarios"] = [
        s for s in config.get("scheduled_scenarios", [])
        if s.get("scenario_id") != scenario_id
    ]
    
    # Aggiungi nuova
    config["scheduled_scenarios"].append({
        "scenario_id": scenario_id,
        "frequency": frequency,
        "hour": hour,
        "dry_run": dry_run,
        "enabled": enabled
    })
    
    _save_cron_config(config)
    logger.info(f"[PT Cron] Aggiornata schedulazione: {scenario_id}")
    return True


def toggle_cron(enabled: bool) -> bool:
    """Attiva/disattiva scheduler"""
    config = _load_cron_config()
    config["enabled"] = enabled
    _save_cron_config(config)
    return True


# ============================================================
# MAIN (per test diretto)
# ============================================================

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    print("🧪 Test Purple Team Cron")
    print("=" * 60)
    
    status = get_cron_status()
    print(f"\n📊 Status:")
    print(f"   • Enabled: {status['enabled']}")
    print(f"   • Scheduled: {status['scheduled_count']}")
    print(f"   • Due now: {status['due_now']}")
    
    due = get_due_scenarios()
    print(f"\n📋 Due scenarios: {len(due)}")
    for d in due:
        print(f"   • {d['scenario_id']} (dry_run: {d['dry_run']})")
    
    print("\n✅ Test completato")
