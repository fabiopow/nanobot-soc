"""
API Attack Routes - Linee di attacco tra nodi
Endpoint: /auto-investigate/api/threat-tracking/geomap/routes
"""
from fastapi import APIRouter
import sqlite3
import logging

logger = logging.getLogger(__name__)

router = APIRouter()
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

@router.get("/auto-investigate/api/threat-tracking/geomap/routes")
async def get_attack_routes():
    """
    Ritorna linee di attacco tra:
    - Attori → IP (sessioni)
    - IP → ASN
    - ASN → Campagne
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # 1. Rotte attore → IP (da sessioni)
        cursor.execute("""
            SELECT 
                ta.actor_id,
                ta.classification,
                ta.reputation_score,
                s.source_ip,
                s.latitude,
                s.longitude,
                s.source_country,
                s.source_asn,
                s.start_time
            FROM attack_sessions s
            JOIN threat_actors ta ON s.actor_id = ta.actor_id
            WHERE s.latitude IS NOT NULL AND s.longitude IS NOT NULL
            ORDER BY s.start_time DESC
            LIMIT 200
        """)
        
        routes = []
        for row in cursor.fetchall():
            routes.append({
                "type": "actor_to_ip",
                "from": {
                    "id": row["actor_id"],
                    "type": "actor",
                    "label": row["actor_id"][:20] + "...",
                    "classification": row["classification"]
                },
                "to": {
                    "id": row["source_ip"],
                    "type": "ip",
                    "label": row["source_ip"],
                    "lat": row["latitude"],
                    "lon": row["longitude"],
                    "country": row["source_country"],
                    "asn": row["source_asn"]
                },
                "risk_score": row["reputation_score"],
                "timestamp": row["start_time"]
            })
        
        # 2. Rotte IP → Campagna (da campaign_infrastructure)
        cursor.execute("""
            SELECT 
                ci.ip,
                ci.campaign_id,
                c.family,
                c.cluster_type,
                c.risk_score,
                i.latitude,
                i.longitude,
                i.country
            FROM campaign_infrastructure ci
            JOIN campaigns c ON ci.campaign_id = c.campaign_id
            LEFT JOIN infrastructure i ON ci.asn = i.asn AND ci.country = i.country
            WHERE i.latitude IS NOT NULL AND i.longitude IS NOT NULL
        """)
        
        for row in cursor.fetchall():
            routes.append({
                "type": "ip_to_campaign",
                "from": {
                    "id": row["ip"],
                    "type": "ip",
                    "label": row["ip"],
                    "lat": row["latitude"],
                    "lon": row["longitude"],
                    "country": row["country"]
                },
                "to": {
                    "id": row["campaign_id"],
                    "type": "campaign",
                    "label": row["family"] or row["campaign_id"][:20],
                    "cluster_type": row["cluster_type"]
                },
                "risk_score": row["risk_score"]
            })
        
        conn.close()
        
        return {
            "routes": routes,
            "total": len(routes),
            "stats": {
                "actor_to_ip": sum(1 for r in routes if r["type"] == "actor_to_ip"),
                "ip_to_campaign": sum(1 for r in routes if r["type"] == "ip_to_campaign")
            }
        }
        
    except Exception as e:
        logger.error(f"Error in attack routes API: {e}")
        return {"routes": [], "total": 0, "error": str(e)}
