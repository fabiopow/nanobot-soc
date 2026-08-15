"""
API Geospatial per Campaign Intelligence
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import sqlite3
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)

router = APIRouter()
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

class GeoPoint(BaseModel):
    ip: str
    latitude: float
    longitude: float
    country: str
    city: str
    actor_id: str
    classification: str
    risk_score: float

@router.get("/auto-investigate/api/campaigns/geospatial")
async def get_geospatial_data():
    """
    Ritorna dati geospatial per la mappa
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Query per ottenere punti geo con classification
        cursor.execute("""
            SELECT DISTINCT
                s.source_ip as ip,
                s.latitude,
                s.longitude,
                s.source_country as country,
                'Unknown' as city,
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
        
        points = []
        for row in cursor.fetchall():
            points.append({
                "ip": row["ip"],
                "latitude": row["latitude"],
                "longitude": row["longitude"],
                "country": row["country"],
                "city": row["city"],
                "actor_id": row["actor_id"],
                "classification": row["classification"],
                "risk_score": row["risk_score"]
            })
        
        conn.close()
        
        # Raggruppa per country per stats
        country_stats = {}
        for p in points:
            country = p["country"]
            if country not in country_stats:
                country_stats[country] = 0
            country_stats[country] += 1
        
        return {
            "points": points,
            "total": len(points),
            "countries": country_stats
        }
        
    except Exception as e:
        logger.error(f"Error in geospatial API: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/auto-investigate/api/campaigns/stats")
async def get_campaign_stats():
    """
    Ritorna statistiche campagne
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM campaigns")
        total = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM campaigns WHERE status = 'ACTIVE'")
        active = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            "total_campaigns": total,
            "active_campaigns": active
        }
        
    except Exception as e:
        logger.error(f"Error in campaign stats API: {e}")
        raise HTTPException(status_code=500, detail=str(e))
