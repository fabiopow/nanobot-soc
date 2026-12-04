"""
Threat Actor Timeline Generator - Fase 6c
Genera timeline cronologiche di eventi per threat actors.

Eventi inclusi:
- Sessioni di attacco
- Alert rilevati
- Feed TI hits
- Cambiamenti infrastruttura
- Correlazioni con campagne
"""
import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/threat_tracking.db"


def generate_timeline(actor_id: str, limit: int = 100) -> Dict:
    """
    Genera timeline completa per un threat actor.
    
    Args:
        actor_id: ID dell'attore
        limit: numero massimo di eventi
    
    Returns:
        Dict con timeline e statistiche
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Recupera dati base attore
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        
        if not actor:
            conn.close()
            return {"error": "Actor not found"}
        
        events = []
        
        # 1. Sessioni di attacco
        cur.execute("""
            SELECT 
                session_id,
                start_time,
                source_ip,
                source_asn,
                source_country,
                severity_max,
                alert_count,
                duration_seconds,
                ttps_used,
                ja3_fingerprints,
                target_ports
            FROM attack_sessions
            WHERE actor_id = ?
            ORDER BY start_time DESC
            LIMIT ?
        """, (actor_id, limit))
        
        for session in cur.fetchall():
            event = {
                "timestamp": session["start_time"],
                "type": "ATTACK_SESSION",
                "severity": session["severity_max"],
                "details": {
                    "session_id": session["session_id"],
                    "source_ip": session["source_ip"],
                    "source_asn": session["source_asn"],
                    "source_country": session["source_country"],
                    "alert_count": session["alert_count"],
                    "duration_seconds": session["duration_seconds"]
                }
            }
            
            # Parse JSON fields
            try:
                ttps = json.loads(session["ttps_used"]) if session["ttps_used"] else []
                event["details"]["ttps"] = ttps
            except:
                event["details"]["ttps"] = []
            
            try:
                ja3s = json.loads(session["ja3_fingerprints"]) if session["ja3_fingerprints"] else []
                event["details"]["ja3_fingerprints"] = ja3s
            except:
                event["details"]["ja3_fingerprints"] = []
            
            try:
                ports = json.loads(session["target_ports"]) if session["target_ports"] else []
                event["details"]["target_ports"] = ports
            except:
                event["details"]["target_ports"] = []
            
            events.append(event)
        
        # 2. Feed TI hits (da reputation_scorer)
        from .reputation_scorer import calculate_reputation_score
        rep_data = calculate_reputation_score(actor_id)
        
        if "breakdown" in rep_data and "ti_feeds" in rep_data["breakdown"]:
            ti_data = rep_data["breakdown"]["ti_feeds"]
            if ti_data.get("score", 0) > 0 and "hits" in ti_data:
                for hit in ti_data["hits"]:
                    event = {
                        "timestamp": rep_data.get("calculated_at", datetime.now().isoformat()),
                        "type": "TI_FEED_HIT",
                        "severity": "HIGH",
                        "details": {
                            "feed": hit.get("feed"),
                            "ip": hit.get("ip"),
                            "type": hit.get("type"),
                            "confidence": hit.get("confidence")
                        }
                    }
                    events.append(event)
        
        # 3. Correlazioni con campagne
        try:
            cur.execute("""
                SELECT 
                    c.campaign_id,
                    c.name,
                    c.start_date as first_seen,
                    c.cluster_type,
                    c.risk_score
                FROM campaigns c
                INNER JOIN campaign_actor_links cal ON c.campaign_id = cal.campaign_id
                WHERE cal.actor_id = ?
                ORDER BY c.start_date DESC
            """, (actor_id,))
        except sqlite3.OperationalError:
            # Tabella campaign_actor_links potrebbe non esistere, prova query alternativa
            cur.execute("""
                SELECT 
                    campaign_id,
                    name,
                    start_date as first_seen,
                    cluster_type,
                    risk_score
                FROM campaigns
                WHERE actor_ids LIKE ?
                ORDER BY start_date DESC
            """, (f'%{actor_id}%',))
        
        for campaign in cur.fetchall():
            event = {
                "timestamp": campaign["first_seen"],
                "type": "CAMPAIGN_LINK",
                "severity": "HIGH" if campaign["risk_score"] and campaign["risk_score"] > 70 else "MEDIUM",
                "details": {
                    "campaign_id": campaign["campaign_id"],
                    "campaign_name": campaign["name"],
                    "cluster_type": campaign["cluster_type"],
                    "risk_score": campaign["risk_score"]
                }
            }
            events.append(event)
        
        # 4. Cambiamenti infrastruttura (ASN/IP unici nel tempo)
        cur.execute("""
            SELECT 
                MIN(start_time) as first_seen,
                source_ip,
                source_asn,
                source_country,
                COUNT(*) as session_count
            FROM attack_sessions
            WHERE actor_id = ?
            GROUP BY source_ip, source_asn
            ORDER BY first_seen ASC
        """, (actor_id,))
        
        for infra in cur.fetchall():
            event = {
                "timestamp": infra["first_seen"],
                "type": "INFRASTRUCTURE_CHANGE",
                "severity": "LOW",
                "details": {
                    "source_ip": infra["source_ip"],
                    "source_asn": infra["source_asn"],
                    "source_country": infra["source_country"],
                    "session_count": infra["session_count"]
                }
            }
            events.append(event)
        
        conn.close()
        
        # Ordina eventi per timestamp (più recente prima)
        events.sort(key=lambda x: x["timestamp"], reverse=True)
        
        # Limita al numero richiesto
        events = events[:limit]
        
        # Calcola statistiche
        stats = _calculate_timeline_stats(events)
        
        return {
            "actor_id": actor_id,
            "actor_data": dict(actor),
            "events": events,
            "stats": stats,
            "generated_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[Timeline] Error generating timeline for {actor_id}: {e}", exc_info=True)
        return {"error": str(e)}


def _calculate_timeline_stats(events: List[Dict]) -> Dict:
    """Calcola statistiche dalla timeline"""
    stats = {
        "total_events": len(events),
        "event_types": defaultdict(int),
        "severity_counts": defaultdict(int),
        "time_span_days": 0,
        "unique_ips": set(),
        "unique_asns": set(),
        "unique_countries": set()
    }
    
    if not events:
        return stats
    
    for event in events:
        # Conta tipi evento
        stats["event_types"][event["type"]] += 1
        
        # Conta severità
        stats["severity_counts"][event.get("severity", "UNKNOWN")] += 1
        
        # Estrai dettagli infrastruttura
        details = event.get("details", {})
        if "source_ip" in details:
            stats["unique_ips"].add(details["source_ip"])
        if "source_asn" in details:
            stats["unique_asns"].add(details["source_asn"])
        if "source_country" in details:
            stats["unique_countries"].add(details["source_country"])
    
    # Calcola time span
    if len(events) >= 2:
        try:
            first = datetime.fromisoformat(events[-1]["timestamp"].replace(' ', 'T'))
            last = datetime.fromisoformat(events[0]["timestamp"].replace(' ', 'T'))
            stats["time_span_days"] = (last - first).days
        except:
            pass
    
    # Converti set in count
    stats["unique_ips_count"] = len(stats["unique_ips"])
    stats["unique_asns_count"] = len(stats["unique_asns"])
    stats["unique_countries_count"] = len(stats["unique_countries"])
    
    # Rimuovi set non serializzabili
    del stats["unique_ips"]
    del stats["unique_asns"]
    del stats["unique_countries"]
    
    return stats


def get_timeline_summary(actor_id: str) -> Dict:
    """
    Genera riassunto della timeline.
    
    Args:
        actor_id: ID dell'attore
    
    Returns:
        Dict con riassunto
    """
    timeline = generate_timeline(actor_id, limit=1000)
    
    if "error" in timeline:
        return timeline
    
    stats = timeline.get("stats", {})
    events = timeline.get("events", [])
    
    # Estrai eventi recenti (ultimi 10)
    recent_events = events[:10]
    
    # Estrai eventi critici
    critical_events = [e for e in events if e.get("severity") in ["CRITICAL", "HIGH"]]
    
    return {
        "actor_id": actor_id,
        "summary": {
            "total_events": stats.get("total_events", 0),
            "time_span_days": stats.get("time_span_days", 0),
            "unique_ips": stats.get("unique_ips_count", 0),
            "unique_asns": stats.get("unique_asns_count", 0),
            "unique_countries": stats.get("unique_countries_count", 0),
            "critical_events_count": len(critical_events),
            "event_type_breakdown": dict(stats.get("event_types", {}))
        },
        "recent_events": recent_events,
        "critical_events": critical_events[:10]
    }
