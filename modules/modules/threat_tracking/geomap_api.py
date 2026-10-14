"""
API Geomap per Campaign Intelligence Dashboard
Endpoint: /auto-investigate/api/threat-tracking/geomap
"""
from fastapi import APIRouter, HTTPException
import sqlite3
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)

router = APIRouter()
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

@router.get("/auto-investigate/api/threat-tracking/geomap")
async def get_geomap_data():
    """
    Ritorna dati geospatial per la mappa nella struttura attesa dal frontend
    Struttura: {nodes: [{lat, lng, country, actor_id, classification, risk_score}]}
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Query per ottenere punti geo con classification
        cursor.execute("""
            SELECT DISTINCT
                s.source_ip as ip,
                s.latitude as lat,
                s.longitude as lng,
                s.source_country as country,
                s.actor_id,
                a.classification,
                a.reputation_score as risk_score
            FROM attack_sessions s
            JOIN threat_actors a ON s.actor_id = a.actor_id
            WHERE s.latitude IS NOT NULL 
              AND s.longitude IS NOT NULL
            ORDER BY s.start_time DESC
            LIMIT 500
        """)
        
        nodes = []
        for row in cursor.fetchall():
            nodes.append({
                "ip": row["ip"],
                "lat": row["lat"],
                "lng": row["lng"],
                "country": row["country"] or "Unknown",
                "actor_id": row["actor_id"],
                "classification": row["classification"] or "UNKNOWN",
                "risk_score": row["risk_score"] or 0.0
            })
        
        conn.close()
        
        return {
            "nodes": nodes,
            "total": len(nodes)
        }
        
    except Exception as e:
        logger.error(f"Error in geomap API: {e}")
        raise HTTPException(status_code=500, detail=str(e))
