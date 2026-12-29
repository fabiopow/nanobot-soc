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
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/ti_feeds.db"

# Feed URLs (versioni "recent" per restare leggeri)
FEED_URLS = {
    # "urlhaus_csv": "https://urlhaus.abuse.ch/downloads/csv_recent/",  # 410 Gone
    "threatfox_json": "https://threatfox.abuse.ch/export/json/recent/",
    "malwarebazaar_sha256": "https://mb-api.abuse.ch/api/v1/",
}

# Timeout per download feed
TIMEOUT = 30.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=10000")
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA busy_timeout=30000')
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
            urlhaus_url = FEED_URLS.get("urlhaus_csv")
            if not urlhaus_url:
                return 0
            r = client.get(urlhaus_url)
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
    """Scarica IOC recenti da ThreatFox usando API v1"""
    conn = _get_conn()
    count = 0
    try:
        # Carica la chiave Auth-Key universale di Abuse.ch
        auth_key = None
        try:
            with open('/opt/nanobot/config/api_keys.json', 'r') as f:
                auth_key = json.load(f).get('abuse_auth_key')
        except: pass

        headers = {"Auth-Key": auth_key} if auth_key else {}
        
        # Usa la query che funziona: get_iocs degli ultimi 1 giorno
        payload = {"query": "get_iocs", "days": 1}

        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as client:
            r = client.post(
                "https://threatfox-api.abuse.ch/api/v1/", 
                json=payload, # Usa json= per inviare come application/json
                headers=headers
            )
            r.raise_for_status()
            data = r.json()

        # ThreatFox restituisce una lista diretta di IOC nel campo "data" o alla radice
        iocs = data.get("data", []) if isinstance(data, dict) else []
        
        for ioc in iocs:
            ioc_value = ioc.get("ioc", "")
            ioc_type_raw = ioc.get("ioc_type", "")
            threat_type = ioc.get("threat_type", "")
            malware = ioc.get("malware_printable", "")
            
            # Mappa tipi
            type_map = {
                "ip:port": "ip",
                "domain": "domain",
                "url": "url",
                "md5_hash": "hash_md5",
                "sha256_hash": "hash_sha256",
            }
            ioc_type = type_map.get(ioc_type_raw, ioc_type_raw)
            
            # Pulizia IP:port
            if ioc_type == "ip" and ":" in ioc_value:
                ioc_value = ioc_value.split(":")[0]

            if ioc_value and ioc_type:
                tags = [malware] if malware else []
                if _upsert_ioc(conn, ioc_value, ioc_type, "threatfox", 0.8, tags, threat_type):
                    count += 1

        conn.commit()
        _set_feed_status(conn, "threatfox", "ok", count)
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
            # Carica la chiave
            auth_key = None
            try:
                with open('/opt/nanobot/config/api_keys.json', 'r') as f:
                    auth_key = json.load(f).get('abuse_auth_key')
            except: pass
            
            headers = {"Auth-Key": auth_key} if auth_key else {}
            
            # Usa POST con selector=100 come da documentazione ufficiale
            payload = {"query": "get_recent", "selector": "100"}
            r = client.post(FEED_URLS["malwarebazaar_sha256"], data=payload, headers=headers)
            r.raise_for_status()
            data = r.json()

            if data.get("query_status") == "ok":
                for item in data.get("data", []):
                    sha256 = item.get("sha256_hash")
                    if sha256 and len(sha256) == 64:
                        if _upsert_ioc(conn, sha256.lower(), "hash_sha256", "malwarebazaar", 0.95, [], "malware"):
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
# FASE 27 Step 3: MISP Feeds (Opzione A) + Client (Opzione B)
# ============================================================

# Feed MISP pubblici statici (zero RAM, solo HTTP download)
MISP_FEED_URLS = {
    "misp_circl": "https://www.circl.lu/doc/misp/feed-osint/",
    "misp_botvrij": "https://www.botvrij.eu/data/feed-osint/",
}

# Mappa tipi Attribute MISP -> nostri tipi
MISP_TYPE_MAPPING = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "ip": "ip",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "md5": "hash_md5",
    "sha1": "hash_sha1",
    "sha256": "hash_sha256",
    "domain|ip": "domain",  # Prendi solo il domain
}


def update_misp_feeds(source: str = "misp_circl", max_events: int = 15) -> Dict:
    """
    Scarica IOC da feed MISP pubblici statici.
    
    Strategia leggera: scarica manifest.json, prende gli ultimi N eventi,
    scarica solo quei manifesti eventi. Zero RAM, solo HTTP.
    
    Args:
        source: 'misp_circl' o 'misp_botvrij'
        max_events: max eventi da processare (per limitare tempo/bandwidth)
    """
    conn = _get_conn()
    count = 0
    feed_url = MISP_FEED_URLS.get(source)
    
    if not feed_url:
        conn.close()
        return {"source": source, "status": "error", "error": "unknown source"}
    
    try:
        with httpx.Client(timeout=60.0, follow_redirects=True, verify=False) as client:
            # 1. Scarica manifest.json
            manifest_url = feed_url + "manifest.json"
            r = client.get(manifest_url)
            r.raise_for_status()
            manifest = r.json()
            
            # 2. Ordina eventi per timestamp (più recenti prima)
            # manifest è un dict: event_uuid -> metadata
            events_list = []
            for uuid, meta in manifest.items():
                timestamp = meta.get("timestamp", "0")
                try:
                    # MISP timestamp è Unix epoch (string)
                    ts = int(timestamp) if timestamp.isdigit() else 0
                except Exception:
                    ts = 0
                events_list.append((ts, uuid, meta))
            
            events_list.sort(reverse=True, key=lambda x: x[0])
            
            # 3. Processa max_events più recenti
            processed = 0
            for ts, uuid, meta in events_list[:max_events]:
                try:
                    event_url = f"{feed_url}{uuid}.json"
                    r = client.get(event_url)
                    if r.status_code != 200:
                        continue
                    
                    event = r.json()
                    event_count = _parse_misp_event(conn, event, source)
                    count += event_count
                    processed += 1
                    
                except Exception as e:
                    logger.debug(f"[TI] MISP errore evento {uuid}: {e}")
                    continue
        
        conn.commit()
        _set_feed_status(conn, source, "ok", count, 
                         f"Processed {processed} events")
        conn.commit()
        logger.info(f"[TI] {source}: {count} IOC da {processed} eventi")
        return {"source": source, "status": "ok", "count": count, "events": processed}
    
    except Exception as e:
        logger.error(f"[TI] {source} errore: {e}")
        _set_feed_status(conn, source, "error", count, str(e)[:200])
        conn.commit()
        return {"source": source, "status": "error", "error": str(e)}
    finally:
        conn.close()


def _parse_misp_event(conn, event: Dict, source: str) -> int:
    """Parsa un evento MISP e salva IOC"""
    count = 0
    
    # Estrai metadati evento
    event_tags = []
    for tag in event.get("Event", {}).get("Tag", [])[:5]:
        tag_name = tag.get("name", "")
        if tag_name:
            event_tags.append(tag_name)
    
    # Estrai Attribute
    attributes = event.get("Event", {}).get("Attribute", [])
    
    for attr in attributes:
        attr_type = attr.get("type", "")
        value = attr.get("value", "")
        
        # Mappa tipo MISP -> nostro tipo
        ioc_type = MISP_TYPE_MAPPING.get(attr_type)
        if not ioc_type or not value:
            continue
        
        # Gestisci tipi composti (es. "domain|ip")
        if "|" in value and attr_type in ["domain|ip", "ip-dst|port", "ip-src|port"]:
            value = value.split("|")[0]
        
        # Validazione base
        if ioc_type == "ip" and ":" in value:
            value = value.split(":")[0]
        
        # Confidence MISP: usiamo to_ids flag
        to_ids = attr.get("to_ids", False)
        confidence = 0.8 if to_ids else 0.5
        
        # Tag combinati (event + attribute)
        tags = event_tags.copy()
        for tag in attr.get("AttributeTag", [])[:3]:
            if isinstance(tag, dict):
                tag_name = tag.get("name", "")
                if tag_name:
                    tags.append(tag_name)
        tags = tags[:5]
        
        # Threat type da category MISP
        threat_type = attr.get("category", "")
        
        if _upsert_ioc(conn, value, ioc_type, source, confidence,
                       tags, threat_type):
            count += 1
    
    return count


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
        "misp_circl": update_misp_feeds("misp_circl"),
        # "misp_botvrij": update_misp_feeds("misp_botvrij"),  # opzionale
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
