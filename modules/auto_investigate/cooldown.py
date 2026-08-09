"""
Gestione cooldown PERSISTENTE su SQLite
Evita re-investigazioni ripetute dello stesso target.
Sopravvive ai restart del bot.
"""
import time
import logging
from .store import (
    get_cooldown_timestamp,
    set_cooldown_timestamp,
    clear_cooldown_timestamp,
    cleanup_expired_cooldowns,
)
from .config import COOLDOWN_MINUTES

logger = logging.getLogger(__name__)


def is_in_cooldown(target: str) -> bool:
    """
    Controlla se il target è in periodo di cooldown.
    Ritorna True se NON possiamo investigarlo ora.
    """
    # Pulizia periodica dei cooldown scaduti (ogni chiamata, economico)
    cleanup_expired_cooldowns()

    last_investigation = get_cooldown_timestamp(target)
    if last_investigation is None:
        return False

    elapsed = time.time() - last_investigation

    if elapsed < (COOLDOWN_MINUTES * 60):
        remaining = COOLDOWN_MINUTES * 60 - elapsed
        logger.info(f"[Cooldown] {target} ancora in cooldown ({remaining:.0f}s rimanenti)")
        return True

    # Cooldown scaduto, rimuovi dal DB
    clear_cooldown_timestamp(target)
    return False


def set_cooldown(target: str):
    """Registra che abbiamo appena investigato il target"""
    set_cooldown_timestamp(target)
    logger.info(f"[Cooldown] {target} in cooldown per {COOLDOWN_MINUTES} minuti (persistente)")


def clear_cooldown(target: str):
    """Rimuove manualmente il cooldown (utile per testing)"""
    clear_cooldown_timestamp(target)
    logger.info(f"[Cooldown] Cooldown rimosso per {target}")
