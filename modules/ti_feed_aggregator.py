"""
TI Feed Aggregator - FASE 21 (Step 1)

Aggrega feed Threat Intelligence in tempo reale:
- Abuse.ch URLhaus       → URL malevoli
- Abuse.ch ThreatFox     → IOC malware (IP, domain, URL, hash)
- Abuse.ch MalwareBazaar → hash malware (SHA256)
- OTX AlienVault pulses  → IOC sottoscritti (JSON pulito)

Storage: SQLite /opt/nanobot/data/ti_feeds.db
Lookup: ~0.3-1.2ms con indici
Capacità: 100k-500k IOC senza problemi

Design: SOLO FLAG (no auto-ban). La decisione spetta a SOAR (FASE 22).
"""

import sqlite3
import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/ti_feeds.db"

# Feed URLs (versioni "recent" per restare leggeri)
FEED_URLS = {
    "urlhaus_csv": "https://urlhaus.abuse.ch/downloads/csv_recent/",
    "threatfox_json": "https://threatfox.abuse.ch/export/json/recent/",
    "malwarebazaar_sha256": "https://bazaar.abuse.ch/export/txt/sha256/recent/",
}

# Timeout per download feed
TIMEOUT = 30.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=10000")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Crea tabelle e indici"""
    conn = _get_conn()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS ioc (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_value TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                source TEXT NOT NULL,
                confidence REAL DEFAULT 0.5,
                tags TEXT DEFAULT '[]',
                threat_type TEXT DEFAULT '',
                first_seen TEXT,
                last_seen TEXT,
                created_at TEXT,
                updated_at TEXT,
                UNIQUE(ioc_value, ioc_type, source)
            );
            CREATE INDEX IF NOT EXISTS idx_ioc_value ON ioc(ioc_value);
            CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc(ioc_type);
            CREATE INDEX IF NOT EXISTS idx_source ON ioc(source);

            CREATE TABLE IF NOT EXISTS feed_status (
                source TEXT PRIMARY KEY,
                last_update TEXT,
                status TEXT,
                ioc_count INTEGER DEFAULT 0,
                error TEXT
            );
        """)
        conn.commit()
    finally:
        conn.close()


def _upsert_ioc(conn, value, ioc_type, source, confidence=0.5,
                tags=None, threat_type="", first_seen=None):
    """Inserisce o aggiorna un IOC"""
    now = _now_iso()
    tags_json = json.dumps(tags or [])
    try:
        conn.execute("""
            INSERT INTO ioc (ioc_value, ioc_type, source, confidence, tags,
                             threat_type, first_seen, last_seen, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ioc_value, ioc_type, source) DO UPDATE SET
                last_seen = excluded.last_seen,
                updated_at = excluded.updated_at,
                confidence = MAX(confidence, excluded.confidence)
        """, (value, ioc_type, source, confidence, tags_json,
              threat_type, first_seen or now, now, now, now))
        return True
    except Exception as e:
        logger.debug(f"Upsert IOC errore: {e}")
        return False


def _set_feed_status(conn, source, status, count, error=None):
    conn.execute("""
        INSERT INTO feed_status (source, last_update, status, ioc_count, error)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(source) DO UPDATE SET
            last_update = excluded.last_update,
            status = excluded.status,
            ioc_count = excluded.ioc_count,
            error = excluded.error
    """, (source, _now_iso(), status, count, error))


# ============================================================
# FEED: URLhaus (URL malevoli)
# ============================================================
def update_urlhaus() -> Dict:
    """Scarica CSV recente URLhaus"""
    conn = _get_conn()
    count = 0
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as client:
            r = client.get(FEED_URLS["urlhaus_csv"])
            r.raise_for_status()
            lines = r.text.splitlines()

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("id,"):
                continue
            parts = line.split(",")
            if len(parts) < 6:
                continue
            # Formato: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
            url = parts[2].strip('"')
            threat = parts[5].strip('"') if len(parts) > 5 else ""
            tags = parts[6].strip('"').split(",") if len(parts) > 6 and parts[6] else []
            if url and url.startswith("http"):
                if _upsert_ioc(conn, url, "url", "urlhaus", 0.9, tags, threat):
                    count += 1

        conn.commit()
        _set_feed_status(conn, "urlhaus", "ok", count)
        conn.commit()
        logger.info(f"[TI] URLhaus: {count} IOC aggiornati")
        return {"source": "urlhaus", "status": "ok", "count": count}
    except Exception as e:
        logger.error(f"[TI] URLhaus errore: {e}")
        _set_feed_status(conn, "urlhaus", "error", count, str(e)[:200])
        conn.commit()
        return {"source": "urlhaus", "status": "error", "error": str(e)}
    finally:
        conn.close()


# ============================================================
# FEED: ThreatFox (IOC malware multi-tipo)
# ============================================================
def update_threatfox() -> Dict:
    """Scarica JSON recente ThreatFox"""
    conn = _get_conn()
    count = 0
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as client:
            r = client.get(FEED_URLS["threatfox_json"])
            r.raise_for_status()
            data = r.json()

        # ThreatFox JSON: dict con date -> list di IOC
        for date_key, iocs in data.items():
            if not isinstance(iocs, list):
                continue
            for ioc in iocs:
                ioc_value = ioc.get("ioc_value", "")
                ioc_type_raw = ioc.get("ioc_type", "")
                threat_type = ioc.get("threat_type", "")
                malware = ioc.get("malware_printable", "")
                confidence = (ioc.get("confidence_level") or 50) / 100.0

                # Mappa tipi ThreatFox -> nostri tipi
                type_map = {
                    "ip:port": "ip",
                    "domain": "domain",
                    "url": "url",
                    "md5_hash": "hash_md5",
                    "sha1_hash": "hash_sha1",
                    "sha256_hash": "hash_sha256",
                }
                ioc_type = type_map.get(ioc_type_raw, ioc_type_raw)

                # Per ip:port estrai solo IP
                if ioc_type == "ip" and ":" in ioc_value:
                    ioc_value = ioc_value.split(":")[0]

                if ioc_value and ioc_type:
                    tags = [malware] if malware else []
                    if _upsert_ioc(conn, ioc_value, ioc_type, "threatfox",
                                   confidence, tags, threat_type):
                        count += 1

        conn.commit()
        _set_feed_status(conn, "threatfox", "ok", count)
        conn.commit()
        logger.info(f"[TI] ThreatFox: {count} IOC aggiornati")
        return {"source": "threatfox", "status": "ok", "count": count}
    except Exception as e:
        logger.error(f"[TI] ThreatFox errore: {e}")
        _set_feed_status(conn, "threatfox", "error", count, str(e)[:200])
        conn.commit()
        return {"source": "threatfox", "status": "error", "error": str(e)}
    finally:
        conn.close()


# ============================================================
# FEED: MalwareBazaar (hash SHA256)
# ============================================================
def update_malwarebazaar() -> Dict:
    """Scarica SHA256 recenti MalwareBazaar"""
    conn = _get_conn()
    count = 0
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as client:
            r = client.get(FEED_URLS["malwarebazaar_sha256"])
            r.raise_for_status()
            lines = r.text.splitlines()

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # SHA256 = 64 caratteri esadecimali
            if len(line) == 64:
                if _upsert_ioc(conn, line.lower(), "hash_sha256", "malwarebazaar",
                               0.95, [], "malware"):
                    count += 1

        conn.commit()
        _set_feed_status(conn, "malwarebazaar", "ok", count)
        conn.commit()
        logger.info(f"[TI] MalwareBazaar: {count} IOC aggiornati")
        return {"source": "malwarebazaar", "status": "ok", "count": count}
    except Exception as e:
        logger.error(f"[TI] MalwareBazaar errore: {e}")
        _set_feed_status(conn, "malwarebazaar", "error", count, str(e)[:200])
        conn.commit()
        return {"source": "malwarebazaar", "status": "error", "error": str(e)}
    finally:
        conn.close()


# ============================================================
# FEED: OTX pulses (via modulo esistente)
# ============================================================
def update_otx_pulses(limit: int = 20) -> Dict:
    """Scarica IOC dai pulses OTX sottoscritti (API diretta)"""
    conn = _get_conn()
    count = 0
    try:
        # Carica API key
        api_key = None
        try:
            with open('/opt/nanobot/config/api_keys.json', 'r') as f:
                api_key = json.load(f).get('otx')
        except Exception:
            pass

        if not api_key:
            _set_feed_status(conn, "otx", "error", 0, "API key non configurata")
            conn.commit()
            return {"source": "otx", "status": "error", "error": "no api key"}

        # Chiamata diretta API OTX
        with httpx.Client(timeout=30.0, follow_redirects=True) as client:
            r = client.get(
                "https://otx.alienvault.com/api/v1/pulses/subscribed",
                headers={"X-OTX-API-KEY": api_key},
                params={"limit": limit}
            )
            r.raise_for_status()
            data = r.json()

        pulses = data.get("results", [])

        type_map = {
            "IPv4": "ip",
            "domain": "domain",
            "hostname": "domain",
            "URL": "url",
            "FileHash-MD5": "hash_md5",
            "FileHash-SHA1": "hash_sha1",
            "FileHash-SHA256": "hash_sha256",
        }

        for pulse in pulses:
            indicators = pulse.get("indicators", [])
            tags = pulse.get("tags", [])[:5]
            name = pulse.get("name", "")[:80]
            for ind in indicators:
                otype = ind.get("type", "")
                value = ind.get("indicator", "")
                ioc_type = type_map.get(otype)
                if ioc_type and value:
                    if _upsert_ioc(conn, value, ioc_type, "otx", 0.7,
                                   tags, name):
                        count += 1

        conn.commit()
        _set_feed_status(conn, "otx", "ok", count)
        conn.commit()
        logger.info(f"[TI] OTX: {count} IOC aggiornati da {len(pulses)} pulses")
        return {"source": "otx", "status": "ok", "count": count}
    except Exception as e:
        logger.error(f"[TI] OTX errore: {e}")
        _set_feed_status(conn, "otx", "error", count, str(e)[:200])
        conn.commit()
        return {"source": "otx", "status": "error", "error": str(e)}
    finally:
        conn.close()


# ============================================================
# Orchestrazione
# ============================================================
def update_all_feeds() -> Dict:
    """Aggiorna tutti i feed"""
    init_db()
    start = time.time()
    results = {
        "urlhaus": update_urlhaus(),
        "threatfox": update_threatfox(),
        "malwarebazaar": update_malwarebazaar(),
        "otx": update_otx_pulses(),
    }
    results["elapsed_seconds"] = round(time.time() - start, 2)
    results["total_ioc"] = sum(
        r.get("count", 0) for r in results.values() if isinstance(r, dict)
    )
    logger.info(f"[TI] Aggiornamento completo: {results['total_ioc']} IOC in {results['elapsed_seconds']}s")
    return results


# ============================================================
# Lookup (velocissimo, ~1ms)
# ============================================================
def lookup_ioc(value: str, ioc_type: Optional[str] = None) -> List[Dict]:
    """Cerca un IOC nei feed locali"""
    if not value:
        return []
    conn = _get_conn()
    try:
        if ioc_type:
            rows = conn.execute(
                "SELECT * FROM ioc WHERE ioc_value = ? AND ioc_type = ?",
                (value, ioc_type)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM ioc WHERE ioc_value = ?", (value,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def check_ip(ip: str) -> List[Dict]:
    return lookup_ioc(ip, "ip")

def check_domain(domain: str) -> List[Dict]:
    return lookup_ioc(domain, "domain")

def check_url(url: str) -> List[Dict]:
    return lookup_ioc(url, "url")

def check_hash(hash_value: str) -> List[Dict]:
    return lookup_ioc(hash_value.lower())


def get_feed_status() -> List[Dict]:
    """Stato di tutti i feed"""
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT * FROM feed_status ORDER BY source").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_stats() -> Dict:
    """Statistiche generali TI"""
    conn = _get_conn()
    try:
        total = conn.execute("SELECT COUNT(*) FROM ioc").fetchone()[0]
        by_type = conn.execute(
            "SELECT ioc_type, COUNT(*) c FROM ioc GROUP BY ioc_type").fetchall()
        by_source = conn.execute(
            "SELECT source, COUNT(*) c FROM ioc GROUP BY source").fetchall()
        return {
            "total_ioc": total,
            "by_type": {r["ioc_type"]: r["c"] for r in by_type},
            "by_source": {r["source"]: r["c"] for r in by_source},
            "feeds": get_feed_status(),
        }
    finally:
        conn.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("🚀 TiFeedAggregator - aggiornamento iniziale...")
    result = update_all_feeds()
    print(json.dumps(result, indent=2))
    print("\n📊 Stats:")
    print(json.dumps(get_stats(), indent=2))
