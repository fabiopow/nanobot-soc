"""
Gestione persistenza stato Auto-Investigation su SQLite
"""
import sqlite3
import time
import logging
from pathlib import Path
from datetime import datetime

logger = logging.getLogger(__name__)

DB_PATH = Path("/opt/nanobot/data/nanobot_soc.db")


# ============================================================
# TABELLA SETTINGS (stato on/off, config)
# ============================================================

def init_table():
    """Crea tabella settings se non esiste"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()
        conn.close()
        logger.info("[AutoInvestigate] Tabella settings inizializzata")
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore init tabella settings: {e}")


def get_setting(key: str, default=None):
    """Leggi un setting dal DB"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = ?", (key,))
        row = cursor.fetchone()
        conn.close()
        return row[0] if row else default
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore lettura setting {key}: {e}")
        return default


def set_setting(key: str, value: str):
    """Salva un setting nel DB (upsert)"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
        """, (key, value, datetime.now().isoformat()))
        conn.commit()
        conn.close()
        logger.info(f"[AutoInvestigate] Setting salvato: {key}={value}")
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore salvataggio setting {key}: {e}")


def is_enabled() -> bool:
    """Controlla se auto-investigation è attivo"""
    return get_setting("auto_investigate_enabled", "false").lower() == "true"


def enable():
    """Attiva auto-investigation"""
    set_setting("auto_investigate_enabled", "true")


def disable():
    """Disattiva auto-investigation"""
    set_setting("auto_investigate_enabled", "false")


# ============================================================
# TABELLA COOLDOWNS (persistente, sopravvive ai restart)
# ============================================================

def init_cooldown_table():
    """Crea tabella cooldowns se non esiste"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS auto_investigate_cooldowns (
                target_ip TEXT PRIMARY KEY,
                investigated_at REAL NOT NULL
            )
        """)
        conn.commit()
        conn.close()
        logger.info("[AutoInvestigate] Tabella cooldowns inizializzata")
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore init tabella cooldowns: {e}")


def get_cooldown_timestamp(target: str):
    """Ritorna il timestamp dell'ultima investigazione, o None"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT investigated_at FROM auto_investigate_cooldowns WHERE target_ip = ?",
            (target,)
        )
        row = cursor.fetchone()
        conn.close()
        return row[0] if row else None
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore lettura cooldown {target}: {e}")
        return None


def set_cooldown_timestamp(target: str):
    """Registra il timestamp corrente come ultima investigazione"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO auto_investigate_cooldowns (target_ip, investigated_at)
            VALUES (?, ?)
            ON CONFLICT(target_ip) DO UPDATE SET
                investigated_at = excluded.investigated_at
        """, (target, time.time()))
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore salvataggio cooldown {target}: {e}")


def clear_cooldown_timestamp(target: str):
    """Rimuove il cooldown per un target"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM auto_investigate_cooldowns WHERE target_ip = ?",
            (target,)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore rimozione cooldown {target}: {e}")


def cleanup_expired_cooldowns():
    """Rimuove i cooldown scaduti (evita crescita infinita della tabella)"""
    try:
        from .config import COOLDOWN_MINUTES
        cutoff = time.time() - (COOLDOWN_MINUTES * 60)
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM auto_investigate_cooldowns WHERE investigated_at < ?",
            (cutoff,)
        )
        deleted = cursor.rowcount
        conn.commit()
        conn.close()
        if deleted > 0:
            logger.info(f"[AutoInvestigate] Puliti {deleted} cooldown scaduti")
    except Exception as e:
        logger.error(f"[AutoInvestigate] Errore cleanup cooldowns: {e}")
