"""
Threat Actor Reputation Scorer - Fase 6b
Calcola reputation score (0-100) per threat actors basato su multipli fattori.

Pesi:
- Ricorrenza (sessioni): 15%
- Feed TI hits: 25%
- JA3 reputation: 15%
- ASN reputation: 10%
- Severity alerts: 15%
- Durata attività: 10%
- Geo risk: 10%
"""
import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, List
from .ti_alerting import check_and_send_ti_alerts_for_actor

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/threat_tracking.db"


def calculate_reputation_score(actor_id: str) -> Dict:
    """
    Calcola reputation score per un threat actor.
    
    Args:
        actor_id: ID dell'attore
    
    Returns:
        Dict con score totale e breakdown dei fattori
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Recupera dati attore
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        
        if not actor:
            conn.close()
            return {"error": "Actor not found"}
        
        breakdown = {}
        total_score = 0.0
        
        # 1. Ricorrenza (15%) - basato su numero sessioni
        total_sessions = actor["total_sessions"] or 0
        recurrence_score = min(100.0, total_sessions * 10.0)  # 10 sessioni = 100
        breakdown["recurrence"] = {
            "score": recurrence_score,
            "weight": 0.15,
            "weighted": recurrence_score * 0.15,
            "details": f"{total_sessions} sessioni"
        }
        total_score += recurrence_score * 0.15
        
        # 2. Feed TI hits (25%) - basato su lookup TI
        from .ti_lookup import lookup_ip
        
        # Recupera IP associati all'attore
        cur.execute("""
            SELECT DISTINCT source_ip FROM attack_sessions
            WHERE actor_id = ?
            LIMIT 10
        """, (actor_id,))
        ips = [row["source_ip"] for row in cur.fetchall()]
        
        ti_hits = 0
        ti_details = []
        
        for ip in ips:
            try:
                result = lookup_ip(ip)
                hits = result.get("hits", [])
                ti_hits += len(hits)
                
                for hit in hits:
                    ti_details.append({
                        "ip": ip,
                        "feed": hit.get("feed"),
                        "type": hit.get("type")
                    })
            except Exception as e:
                logger.debug(f"[Reputation] TI lookup failed for {ip}: {e}")
        
        ti_score = min(100.0, ti_hits * 20.0)  # 5 hits = 100
        breakdown["ti_feeds"] = {
            "score": ti_score,
            "weight": 0.25,
            "weighted": ti_score * 0.25,
            "details": f"{ti_hits} TI hits",
            "hits": ti_details
        }
        total_score += ti_score * 0.25
        
        # 3. JA3 reputation (15%) - basato su fingerprint JA3
        cur.execute("""
            SELECT ja3_fingerprints FROM attack_sessions
            WHERE actor_id = ? AND ja3_fingerprints IS NOT NULL
        """, (actor_id,))
        
        ja3_hashes = set()
        for row in cur.fetchall():
            try:
                fingerprints = json.loads(row["ja3_fingerprints"])
                if isinstance(fingerprints, list):
                    ja3_hashes.update(fingerprints)
            except:
                pass
        
        # TODO: Implementare lookup JA3 su feed TI
        # Per ora score basato su numero di JA3 unici (più = più sofisticato)
        ja3_score = min(100.0, len(ja3_hashes) * 15.0)
        breakdown["ja3"] = {
            "score": ja3_score,
            "weight": 0.15,
            "weighted": ja3_score * 0.15,
            "details": f"{len(ja3_hashes)} JA3 unici"
        }
        total_score += ja3_score * 0.15
        
        # 4. ASN reputation (10%) - basato su ASN associati
        cur.execute("""
            SELECT DISTINCT source_asn FROM attack_sessions
            WHERE actor_id = ? AND source_asn IS NOT NULL
        """, (actor_id,))
        asns = [row["source_asn"] for row in cur.fetchall()]
        
        # TODO: Implementare lookup ASN reputation
        # Per ora score basato su numero di ASN diversi (più = più distribuito)
        asn_score = min(100.0, len(asns) * 25.0)
        breakdown["asn"] = {
            "score": asn_score,
            "weight": 0.10,
            "weighted": asn_score * 0.10,
            "details": f"{len(asns)} ASN diversi"
        }
        total_score += asn_score * 0.10
        
        # 5. Severity alerts (15%) - basato su severità massima
        cur.execute("""
            SELECT MAX(severity_max) as max_severity, COUNT(*) as alert_count
            FROM attack_sessions
            WHERE actor_id = ?
        """, (actor_id,))
        severity_row = cur.fetchone()
        
        severity_map = {"CRITICAL": 100, "HIGH": 75, "MEDIUM": 50, "LOW": 25, "UNKNOWN": 0}
        max_severity = severity_row["max_severity"] or "UNKNOWN"
        severity_score = severity_map.get(max_severity, 0)
        
        breakdown["severity"] = {
            "score": severity_score,
            "weight": 0.15,
            "weighted": severity_score * 0.15,
            "details": f"Max: {max_severity}"
        }
        total_score += severity_score * 0.15
        
        # 6. Durata attività (10%) - giorni tra first_seen e last_seen
        first_seen = actor["first_seen"]
        last_seen = actor["last_seen"]
        
        if first_seen and last_seen:
            try:
                first_dt = datetime.fromisoformat(first_seen.replace(' ', 'T'))
                last_dt = datetime.fromisoformat(last_seen.replace(' ', 'T'))
                days_active = (last_dt - first_dt).days
                duration_score = min(100.0, days_active * 5.0)  # 20 giorni = 100
            except:
                duration_score = 0.0
                days_active = 0
        else:
            duration_score = 0.0
            days_active = 0
        
        breakdown["duration"] = {
            "score": duration_score,
            "weight": 0.10,
            "weighted": duration_score * 0.10,
            "details": f"{days_active} giorni attivi"
        }
        total_score += duration_score * 0.10
        
        # 7. Geo risk (10%) - basato su paesi ad alto rischio
        cur.execute("""
            SELECT source_country FROM attack_sessions
            WHERE actor_id = ? AND source_country IS NOT NULL
        """, (actor_id,))
        countries = [row["source_country"] for row in cur.fetchall()]
        
        high_risk_countries = {"RU", "CN", "KP", "IR", "SY", "BY"}
        high_risk_count = sum(1 for c in countries if c in high_risk_countries)
        geo_score = min(100.0, high_risk_count * 25.0)
        
        breakdown["geo"] = {
            "score": geo_score,
            "weight": 0.10,
            "weighted": geo_score * 0.10,
            "details": f"{high_risk_count} paesi high-risk"
        }
        total_score += geo_score * 0.10
        
        # Arrotonda score finale
        total_score = round(total_score, 2)
        
        conn.close()
        
        return {
            "actor_id": actor_id,
            "score": total_score,
            "breakdown": breakdown,
            "ti_hits_count": ti_hits,
            "calculated_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[Reputation] Error calculating score for {actor_id}: {e}", exc_info=True)
        return {"error": str(e)}


def update_actor_reputation(actor_id: str) -> bool:
    """
    Calcola e aggiorna reputation score nel database.
    
    Args:
        actor_id: ID dell'attore
    
    Returns:
        True se successo, False altrimenti
    """
    try:
        result = calculate_reputation_score(actor_id)
        
        if "error" in result:
            return False
        
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        cur.execute("""
            UPDATE threat_actors
            SET reputation_score = ?, ti_hits_count = ?
            WHERE actor_id = ?
        """, (result["score"], result["ti_hits_count"], actor_id))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[Reputation] Updated {actor_id}: score={result['score']}, ti_hits={result['ti_hits_count']}")
        
        # Trigger TI alerts se ci sono TI hits
        if result.get("ti_hits_count", 0) > 0:
            try:
                check_and_send_ti_alerts_for_actor(actor_id)
            except Exception as e:
                logger.debug(f"[Reputation] TI alerts skipped: {e}")
        
        return True
        
    except Exception as e:
        logger.error(f"[Reputation] Error updating {actor_id}: {e}")
        return False


def calculate_all_reputations() -> Dict:
    """
    Calcola reputation score per tutti gli attori.
    
    Returns:
        Dict con statistiche
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        cur.execute("SELECT actor_id FROM threat_actors")
        actors = [row[0] for row in cur.fetchall()]
        
        conn.close()
        
        updated = 0
        failed = 0
        
        for actor_id in actors:
            if update_actor_reputation(actor_id):
                updated += 1
            else:
                failed += 1
        
        return {
            "total": len(actors),
            "updated": updated,
            "failed": failed
        }
        
    except Exception as e:
        logger.error(f"[Reputation] Error calculating all: {e}")
        return {"error": str(e)}
