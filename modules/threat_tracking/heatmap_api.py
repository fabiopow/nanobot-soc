"""
API Heatmap Avanzata - Densità geografica
Endpoint: /auto-investigate/api/threat-tracking/geomap/heatmap
"""
from fastapi import APIRouter
import sqlite3
from typing import Dict, List
import logging

logger = logging.getLogger(__name__)

router = APIRouter()
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

@router.get("/auto-investigate/api/threat-tracking/geomap/heatmap")
async def get_heatmap_data():
    """
    Ritorna dati aggregati per heatmap:
    - Punti con intensità (count sessioni)
    - Aggregazione per paese
    - Aggregazione per ASN
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # 1. Punti heatmap (aggregati per coordinate)
        cursor.execute("""
            SELECT 
                latitude,
                longitude,
                COUNT(*) as intensity,
                SUM(alert_count) as total_alerts,
                source_country as country,
                source_asn as asn
            FROM attack_sessions
            WHERE latitude IS NOT NULL AND longitude IS NOT NULL
            GROUP BY latitude, longitude, source_country, source_asn
            ORDER BY intensity DESC
        """)
        
        points = []
        for row in cursor.fetchall():
            points.append({
                "lat": row["latitude"],
                "lng": row["longitude"],
                "intensity": row["intensity"],
                "total_alerts": row["total_alerts"] or 0,
                "country": row["country"] or "Unknown",
                "asn": row["asn"] or "Unknown"
            })
        
        # 2. Aggregazione per paese
        cursor.execute("""
            SELECT 
                source_country as country,
                COUNT(*) as session_count,
                SUM(alert_count) as total_alerts,
                MAX(severity_max) as max_severity
            FROM attack_sessions
            WHERE source_country IS NOT NULL AND source_country != ''
            GROUP BY source_country
            ORDER BY session_count DESC
        """)
        
        countries = [dict(row) for row in cursor.fetchall()]
        
        # 3. Aggregazione per ASN
        cursor.execute("""
            SELECT 
                source_asn as asn,
                COUNT(*) as session_count,
                SUM(alert_count) as total_alerts,
                source_country as country
            FROM attack_sessions
            WHERE source_asn IS NOT NULL AND source_asn != ''
            GROUP BY source_asn, source_country
            ORDER BY session_count DESC
            LIMIT 20
        """)
        
        asns = [dict(row) for row in cursor.fetchall()]
        
        conn.close()
        
        return {
            "points": points,
            "countries": countries,
            "asns": asns,
            "stats": {
                "total_points": len(points),
                "total_countries": len(countries),
                "total_asns": len(asns)
            }
        }
        
    except Exception as e:
        logger.error(f"Error in heatmap API: {e}")
        return {"points": [], "countries": [], "asns": [], "error": str(e)}
