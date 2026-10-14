"""
Auto-Discovery IP per schedulazioni automatiche
Estrae IP attivi dal DB baseline e li filtra per investigazione
"""
import sqlite3
import logging
from datetime import datetime, timedelta
from typing import List, Dict
from pathlib import Path

logger = logging.getLogger(__name__)

BASELINE_DB = "/opt/nanobot/data/baseline.db"

# Configurazione auto-discovery
MAX_AUTO_TARGETS = 20  # Max IP da investigare per esecuzione
MIN_EVENT_COUNT = 5    # Soglia minima attività
LOOKBACK_HOURS = 24    # Finestra temporale per "attivo"

# IP da escludere sempre (infrastruttura locale critica)
ALWAYS_EXCLUDE = [
    "127.0.0.1",
    "0.0.0.0",
    "255.255.255.255",
]


def get_active_ips(
    lookback_hours: int = LOOKBACK_HOURS,
    max_targets: int = MAX_AUTO_TARGETS,
    min_event_count: int = MIN_EVENT_COUNT,
    exclude_whitelist: bool = True,
) -> List[Dict]:
    """
    Estrae IP attivi dal database baseline.
    
    Args:
        lookback_hours: finestra temporale per considerare un IP "attivo"
        max_targets: numero massimo di IP da ritornare
        min_event_count: soglia minima di eventi per includere IP
        exclude_whitelist: se True, esclude IP in whitelist SOC
    
    Returns:
        Lista di dict con chiavi: ip, event_count, avg_hourly, last_update
    """
    try:
        if not Path(BASELINE_DB).exists():
            logger.warning(f"[AutoDiscovery] DB non trovato: {BASELINE_DB}")
            return []
        
        conn = sqlite3.connect(BASELINE_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Calcola soglia temporale
        threshold = datetime.now() - timedelta(hours=lookback_hours)
        threshold_str = threshold.strftime("%Y-%m-%d %H:%M:%S")
        
        # Query: IP attivi con attività recente
        query = """
            SELECT 
                ip,
                COUNT(DISTINCT proto) as proto_count,
                SUM(event_count) as total_events,
                AVG(avg_hourly) as avg_activity,
                MAX(last_update) as last_seen
            FROM ip_stats
            WHERE last_update > ?
            GROUP BY ip
            HAVING total_events >= ?
            ORDER BY total_events DESC, avg_activity DESC
            LIMIT ?
        """
        
        cur.execute(query, (threshold_str, min_event_count, max_targets * 2))  # Prendiamo 2x per poi filtrare
        
        candidates = []
        for row in cur.fetchall():
            ip = row["ip"]
            
            # Escludi IP sempre esclusi
            if ip in ALWAYS_EXCLUDE:
                continue
            
            # Escludi IP multicast/broadcast
            if ip.startswith("224.") or ip.startswith("255."):
                continue
            
            candidates.append({
                "ip": ip,
                "proto_count": row["proto_count"],
                "event_count": row["total_events"],
                "avg_hourly": round(row["avg_activity"], 2) if row["avg_activity"] else 0,
                "last_seen": row["last_seen"],
            })
        
        conn.close()
        
        # Filtra whitelist se richiesto
        if exclude_whitelist:
            candidates = _filter_whitelist(candidates)
        
        # Limita a max_targets
        result = candidates[:max_targets]
        
        logger.info(f"[AutoDiscovery] Trovati {len(result)} IP attivi (su {len(candidates)} candidati)")
        return result
    
    except Exception as e:
        logger.error(f"[AutoDiscovery] Errore estrazione IP attivi: {e}", exc_info=True)
        return []


def _filter_whitelist(candidates: List[Dict]) -> List[Dict]:
    """Esclude IP in whitelist SOC (ban/soc categories)"""
    try:
        from modules.whitelist_manager import load_whitelist
        
        # Carica whitelist ban e soc
        whitelist_ips = set()
        for category in ["ban", "soc"]:
            try:
                wl = load_whitelist(category)
                if wl:
                    whitelist_ips.update([ip.lower() for ip in wl])
            except Exception:
                pass
        
        if not whitelist_ips:
            return candidates
        
        filtered = []
        excluded_count = 0
        
        for c in candidates:
            if c["ip"].lower() not in whitelist_ips:
                filtered.append(c)
            else:
                excluded_count += 1
        
        if excluded_count > 0:
            logger.info(f"[AutoDiscovery] Esclusi {excluded_count} IP in whitelist")
        
        return filtered
    
    except Exception as e:
        logger.warning(f"[AutoDiscovery] Errore filtro whitelist: {e}")
        return candidates


def format_auto_discovery_report(ips: List[Dict]) -> str:
    """Formatta report leggibile degli IP scoperti"""
    if not ips:
        return "Nessun IP attivo trovato"
    
    lines = [
        f"🔍 **Auto-Discovery: {len(ips)} IP attivi trovati**",
        "",
    ]
    
    for i, entry in enumerate(ips[:10], 1):  # Mostra solo primi 10
        lines.append(
            f"{i}. `{entry['ip']}` — {entry['event_count']} eventi, "
            f"{entry['avg_hourly']}/h, ultimo: {entry['last_seen']}"
        )
    
    if len(ips) > 10:
        lines.append(f"... e altri {len(ips) - 10} IP")
    
    return "\n".join(lines)
