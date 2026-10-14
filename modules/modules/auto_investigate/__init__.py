"""
Auto-Investigate Module
SOC autonomo che indaga automaticamente sugli alert
"""

from .store import (
    init_table,
    init_cooldown_table,
    is_enabled,
    enable,
    disable,
    get_setting,
)
from .trigger import on_alert, run_manual
from .cooldown import clear_cooldown

# Inizializza tabelle all'import
init_table()
init_cooldown_table()

__all__ = [
    "on_alert",
    "run_manual",
    "is_enabled",
    "enable",
    "disable",
    "clear_cooldown",
    "get_setting",
]

# Avvia scheduler worker all'import del modulo
from .scheduler_worker import start_scheduler
start_scheduler()
