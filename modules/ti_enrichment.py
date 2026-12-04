"""
TI Enrichment Engine - FASE 21 (Step 2)

Arricchisce automaticamente eventi Suricata con dati Threat Intelligence:
- Lookup IP/URL/domain/hash nei feed TI locali
- Aggiunge flag ti_enriched, ti_source, ti_confidence, ti_tags
- Salvataggio in nanobot_soc.db con link al feed
- SOLO FLAG (no auto-ban). La decisione spetta a SOAR (FASE 22).

Performance: ~1-3ms per lookup (SQLite indicizzato)
"""

import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

SOC_DB = "/opt/nanobot/data/nanobot_soc.db"
TI_DB = "/opt/nanobot/data/ti_feeds.db"


def _get_soc_conn():
    conn = sqlite3.connect(SOC_DB)
    conn.row_factory = sqlite3.Row
    return conn


def _get_ti_conn():
    conn = sqlite3.connect(TI_DB)
    conn.row_factory = sqlite3.Row
    return conn


def enrich_event(event: Dict) -> Dict:
    """Arricchisce un evento Suricata con dati TI"""
    enriched = event.copy()
    enriched['ti_enriched'] = False
    enriched['ti_matches'] = []

    # Estrai IP/URL/domain dall'evento Suricata
    src_ip = event.get('src_ip')
    dest_ip = event.get('dest_ip')
    http_hostname = event.get('http', {}).get('hostname')
    http_url = event.get('http', {}).get('url')
    tls_sni = event.get('tls', {}).get('sni')
    file_sha256 = event.get('fileinfo', {}).get('sha256')

    ti_conn = _get_ti_conn()
    try:
        # Lookup src_ip
        if src_ip:
            matches = _lookup_ioc(ti_conn, src_ip, 'ip')
            if matches:
                enriched['ti_matches'].extend(matches)

        # Lookup dest_ip
        if dest_ip:
            matches = _lookup_ioc(ti_conn, dest_ip, 'ip')
            if matches:
                enriched['ti_matches'].extend(matches)

        # Lookup hostname/SNI
        if http_hostname:
            matches = _lookup_ioc(ti_conn, http_hostname, 'domain')
            if matches:
                enriched['ti_matches'].extend(matches)

        if tls_sni:
            matches = _lookup_ioc(ti_conn, tls_sni, 'domain')
            if matches:
                enriched['ti_matches'].extend(matches)

        # Lookup URL
        if http_url:
            matches = _lookup_ioc(ti_conn, http_url, 'url')
            if matches:
                enriched['ti_matches'].extend(matches)

        # Lookup hash
        if file_sha256:
            matches = _lookup_ioc(ti_conn, file_sha256.lower(), 'hash_sha256')
            if matches:
                enriched['ti_matches'].extend(matches)

        # Se ci sono match, flagga l'evento
        if enriched['ti_matches']:
            enriched['ti_enriched'] = True
            # Prendi il match con confidence più alta
            best_match = max(enriched['ti_matches'], key=lambda x: x.get('confidence', 0))
            enriched['ti_source'] = best_match.get('source', 'unknown')
            enriched['ti_confidence'] = best_match.get('confidence', 0.5)
            enriched['ti_tags'] = best_match.get('tags', '[]')
            enriched['ti_threat_type'] = best_match.get('threat_type', '')

    finally:
        ti_conn.close()

    return enriched


def _lookup_ioc(conn, value: str, ioc_type: str) -> List[Dict]:
    """Lookup IOC nel database TI"""
    if not value:
        return []
    try:
        rows = conn.execute(
            "SELECT * FROM ioc WHERE ioc_value = ? AND ioc_type = ?",
            (value, ioc_type)).fetchall()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.debug(f"Lookup IOC errore: {e}")
        return []


def enrich_and_save_event(event: Dict) -> Dict:
    """Arricchisce evento e salva in nanobot_soc.db"""
    enriched = enrich_event(event)

    if enriched['ti_enriched']:
        # Salva in tabella ti_enrichments
        soc_conn = _get_soc_conn()
        try:
            soc_conn.execute("""
                INSERT INTO ti_enrichments 
                (event_id, timestamp, src_ip, dest_ip, ti_source, ti_confidence, 
                 ti_tags, ti_threat_type, raw_event)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.get('_id'),
                event.get('@timestamp'),
                event.get('src_ip'),
                event.get('dest_ip'),
                enriched.get('ti_source'),
                enriched.get('ti_confidence'),
                enriched.get('ti_tags'),
                enriched.get('ti_threat_type'),
                json.dumps(event)
            ))
            soc_conn.commit()
            logger.info(f"[TI-ENRICH] Evento arricchito: {event.get('src_ip')} → {enriched['ti_source']}")
        except Exception as e:
            logger.error(f"[TI-ENRICH] Errore salvataggio: {e}")
        finally:
            soc_conn.close()

    return enriched


def create_enrichments_table():
    """Crea tabella ti_enrichments se non esiste"""
    soc_conn = _get_soc_conn()
    try:
        soc_conn.execute("""
            CREATE TABLE IF NOT EXISTS ti_enrichments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT,
                timestamp TEXT,
                src_ip TEXT,
                dest_ip TEXT,
                ti_source TEXT,
                ti_confidence REAL,
                ti_tags TEXT,
                ti_threat_type TEXT,
                raw_event TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        soc_conn.execute("CREATE INDEX IF NOT EXISTS idx_ti_timestamp ON ti_enrichments(timestamp)")
        soc_conn.execute("CREATE INDEX IF NOT EXISTS idx_ti_source ON ti_enrichments(ti_source)")
        soc_conn.commit()
        logger.info("[TI-ENRICH] Tabella ti_enrichments creata/verificata")
    finally:
        soc_conn.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("🚀 TI Enrichment Engine - test")
    create_enrichments_table()
    
    # Test con evento fittizio
    test_event = {
        '_id': 'test_123',
        '@timestamp': datetime.now().isoformat(),
        'src_ip': '8.8.8.8',
        'dest_ip': '192.168.1.1',
        'alert': {'signature': 'Test Alert'}
    }
    
    enriched = enrich_event(test_event)
    print(f"Evento arricchito: {json.dumps(enriched, indent=2, default=str)}")
