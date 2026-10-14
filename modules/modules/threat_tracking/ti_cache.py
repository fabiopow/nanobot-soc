"""
Threat Intelligence Cache System - Fase 6a
Caching SQLite per feed TI con TTL configurabile.
"""
import sqlite3
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, Optional, Any

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/ti_cache.db"


def init_cache_db():
    """Inizializza database cache"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        cur.execute("""
            CREATE TABLE IF NOT EXISTS ti_cache (
                cache_key TEXT PRIMARY KEY,
                feed_name TEXT NOT NULL,
                data TEXT NOT NULL,
                cached_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL
            )
        """)
        
        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_ti_cache_feed 
            ON ti_cache(feed_name)
        """)
        
        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_ti_cache_expires 
            ON ti_cache(expires_at)
        """)
        
        conn.commit()
        conn.close()
        
        logger.info("[TI-Cache] Database initialized")
        
    except Exception as e:
        logger.error(f"[TI-Cache] Error initializing DB: {e}")


def get_cached(feed_name: str, cache_key: str = None) -> Optional[Dict]:
    """
    Recupera dati dalla cache se non scaduti.
    
    Args:
        feed_name: nome del feed (es. 'urlhaus', 'abuseipdb')
        cache_key: chiave specifica (es. IP, domain). None = tutto il feed
    
    Returns:
        Dict con dati cached o None se non presente/scaduto
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        if cache_key:
            cur.execute("""
                SELECT data, expires_at FROM ti_cache
                WHERE feed_name = ? AND cache_key = ?
                AND expires_at > datetime('now')
            """, (feed_name, cache_key))
        else:
            cur.execute("""
                SELECT data, expires_at FROM ti_cache
                WHERE feed_name = ? AND cache_key IS NULL
                AND expires_at > datetime('now')
                ORDER BY cached_at DESC LIMIT 1
            """, (feed_name,))
        
        row = cur.fetchone()
        conn.close()
        
        if row:
            return {
                "data": json.loads(row["data"]),
                "cached_at": row["expires_at"],
                "expires_at": row["expires_at"]
            }
        
        return None
        
    except Exception as e:
        logger.error(f"[TI-Cache] Error getting cache: {e}")
        return None


def set_cached(feed_name: str, data: Dict, ttl_hours: int = 24, cache_key: str = None):
    """
    Salva dati nella cache con TTL.
    
    Args:
        feed_name: nome del feed
        data: dati da cachare
        ttl_hours: ore di validità (default 24h)
        cache_key: chiave specifica (es. IP, domain). None = tutto il feed
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        now = datetime.now()
        expires = now + timedelta(hours=ttl_hours)
        
        cur.execute("""
            INSERT OR REPLACE INTO ti_cache
            (cache_key, feed_name, data, cached_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            cache_key,
            feed_name,
            json.dumps(data),
            now.isoformat(),
            expires.isoformat()
        ))
        
        conn.commit()
        conn.close()
        
        logger.debug(f"[TI-Cache] Cached {feed_name} (key: {cache_key}) for {ttl_hours}h")
        
    except Exception as e:
        logger.error(f"[TI-Cache] Error setting cache: {e}")


def cleanup_expired():
    """Rimuove entry scadute dalla cache"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        cur.execute("""
            DELETE FROM ti_cache
            WHERE expires_at < datetime('now')
        """)
        
        deleted = cur.rowcount
        conn.commit()
        conn.close()
        
        if deleted > 0:
            logger.info(f"[TI-Cache] Cleaned up {deleted} expired entries")
        
    except Exception as e:
        logger.error(f"[TI-Cache] Error cleanup: {e}")


def get_cache_stats() -> Dict:
    """Statistiche sulla cache"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        # Totale entry
        cur.execute("SELECT COUNT(*) FROM ti_cache")
        total = cur.fetchone()[0]
        
        # Entry per feed
        cur.execute("""
            SELECT feed_name, COUNT(*) as count
            FROM ti_cache
            GROUP BY feed_name
            ORDER BY count DESC
        """)
        by_feed = {row[0]: row[1] for row in cur.fetchall()}
        
        # Entry attive vs scadute
        cur.execute("""
            SELECT 
                SUM(CASE WHEN expires_at > datetime('now') THEN 1 ELSE 0 END) as active,
                SUM(CASE WHEN expires_at <= datetime('now') THEN 1 ELSE 0 END) as expired
            FROM ti_cache
        """)
        row = cur.fetchone()
        active = row[0] or 0
        expired = row[1] or 0
        
        conn.close()
        
        return {
            "total_entries": total,
            "active_entries": active,
            "expired_entries": expired,
            "by_feed": by_feed
        }
        
    except Exception as e:
        logger.error(f"[TI-Cache] Error stats: {e}")
        return {}


# Inizializza DB al primo import
init_cache_db()
