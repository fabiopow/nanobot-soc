"""
API Campaign Drilldown - Dettagli completi campagna
Endpoint: /auto-investigate/api/campaigns/{campaign_id}/details
"""
from fastapi import APIRouter, HTTPException
import sqlite3
from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

router = APIRouter()
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

@router.get("/auto-investigate/api/campaigns/{campaign_id}/details")
async def get_campaign_details(campaign_id: str):
    """
    Ritorna dettagli completi di una campagna:
    - Info base campagna
    - Attori correlati con classificazione
    - Infrastrutture con geo
    - Sessioni di attacco
    - TTPs e JA3 usati
    - Timeline attività
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # 1. Info campagna
        cursor.execute("""
            SELECT * FROM campaigns WHERE campaign_id = ?
        """, (campaign_id,))
        campaign = cursor.fetchone()
        
        if not campaign:
            conn.close()
            raise HTTPException(status_code=404, detail="Campagna non trovata")
        
        campaign_data = dict(campaign)
        
        # 2. Attori correlati
        cursor.execute("""
            SELECT 
                ta.actor_id,
                ta.classification,
                ta.reputation_score,
                ta.total_sessions,
                ta.first_seen,
                ta.last_seen,
                cal.correlation_score
            FROM campaign_actor_links cal
            JOIN threat_actors ta ON cal.actor_id = ta.actor_id
            WHERE cal.campaign_id = ?
            ORDER BY cal.correlation_score DESC
        """, (campaign_id,))
        actors = [dict(row) for row in cursor.fetchall()]
        
        # 3. Infrastrutture con geo
        cursor.execute("""
            SELECT 
                ci.ip,
                ci.asn,
                ci.provider,
                ci.country,
                ci.occurrence_count,
                ci.first_seen,
                ci.last_seen,
                i.latitude,
                i.longitude
            FROM campaign_infrastructure ci
            LEFT JOIN infrastructure i ON ci.asn = i.asn AND ci.country = i.country
            WHERE ci.campaign_id = ?
            ORDER BY ci.occurrence_count DESC
        """, (campaign_id,))
        infrastructure = [dict(row) for row in cursor.fetchall()]
        
        # 4. Sessioni di attacco (dagli attori correlati)
        actor_ids = [a['actor_id'] for a in actors]
        sessions = []
        if actor_ids:
            placeholders = ','.join(['?' for _ in actor_ids])
            cursor.execute(f"""
                SELECT 
                    session_id,
                    actor_id,
                    source_ip,
                    source_country,
                    start_time,
                    duration_seconds,
                    alert_count,
                    severity_max,
                    ttps_used,
                    ja3_fingerprints,
                    latitude,
                    longitude
                FROM attack_sessions
                WHERE actor_id IN ({placeholders})
                ORDER BY start_time DESC
                LIMIT 100
            """, actor_ids)
            sessions = [dict(row) for row in cursor.fetchall()]
        
        # 5. Aggrega TTPs e JA3
        all_ttps = set()
        all_ja3 = set()
        for session in sessions:
            if session.get('ttps_used'):
                try:
                    import json
                    ttps = json.loads(session['ttps_used'])
                    all_ttps.update(ttps)
                except:
                    pass
            if session.get('ja3_fingerprints'):
                try:
                    import json
                    ja3s = json.loads(session['ja3_fingerprints'])
                    all_ja3.update(ja3s)
                except:
                    pass
        
        # 6. Timeline attività (ultimi 30 giorni)
        cursor.execute("""
            SELECT 
                DATE(start_time) as date,
                COUNT(*) as session_count,
                SUM(alert_count) as total_alerts,
                MAX(severity_max) as max_severity
            FROM attack_sessions
            WHERE actor_id IN ({placeholders})
              AND start_time >= datetime('now', '-30 days')
            GROUP BY DATE(start_time)
            ORDER BY date DESC
        """.format(placeholders=placeholders if actor_ids else "'none'"), actor_ids if actor_ids else [])
        timeline = [dict(row) for row in cursor.fetchall()]
        
        conn.close()
        
        return {
            "campaign": campaign_data,
            "actors": actors,
            "infrastructure": infrastructure,
            "sessions": sessions,
            "ttps": list(all_ttps),
            "ja3_fingerprints": list(all_ja3),
            "timeline": timeline,
            "stats": {
                "total_actors": len(actors),
                "total_infrastructure": len(infrastructure),
                "total_sessions": len(sessions),
                "total_ttps": len(all_ttps),
                "total_ja3": len(all_ja3)
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in campaign drilldown: {e}")
        raise HTTPException(status_code=500, detail=str(e))
