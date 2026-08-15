"""
API Clusters - Aggregazione geospaziale
Endpoint: /auto-investigate/api/threat-tracking/geomap/clusters
"""
from fastapi import APIRouter
import sqlite3
import logging

logger = logging.getLogger(__name__)

router = APIRouter()
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

@router.get("/auto-investigate/api/threat-tracking/geomap/clusters")
async def get_clusters():
    """
    Ritorna cluster aggregati per:
    - ASN
    - Provider
    - Country
    - Campaign
    - Classification
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # 1. Cluster per ASN
        cursor.execute("""
            SELECT 
                source_asn as asn,
                COUNT(DISTINCT actor_id) as actor_count,
                COUNT(*) as session_count,
                SUM(alert_count) as total_alerts,
                MAX(reputation_score) as max_risk,
                AVG(latitude) as avg_lat,
                AVG(longitude) as avg_lon,
                source_country as country
            FROM attack_sessions s
            JOIN threat_actors ta ON s.actor_id = ta.actor_id
            WHERE s.source_asn IS NOT NULL AND s.source_asn != ''
              AND s.latitude IS NOT NULL AND s.longitude IS NOT NULL
            GROUP BY source_asn, source_country
            ORDER BY session_count DESC
            LIMIT 50
        """)
        
        asn_clusters = [dict(row) for row in cursor.fetchall()]
        
        # 2. Cluster per Provider
        cursor.execute("""
            SELECT 
                source_provider as provider,
                COUNT(DISTINCT actor_id) as actor_count,
                COUNT(*) as session_count,
                SUM(alert_count) as total_alerts,
                MAX(reputation_score) as max_risk,
                AVG(latitude) as avg_lat,
                AVG(longitude) as avg_lon
            FROM attack_sessions s
            JOIN threat_actors ta ON s.actor_id = ta.actor_id
            WHERE s.source_provider IS NOT NULL AND s.source_provider != ''
              AND s.latitude IS NOT NULL AND s.longitude IS NOT NULL
            GROUP BY source_provider
            ORDER BY session_count DESC
            LIMIT 30
        """)
        
        provider_clusters = [dict(row) for row in cursor.fetchall()]
        
        # 3. Cluster per Country
        cursor.execute("""
            SELECT 
                source_country as country,
                COUNT(DISTINCT actor_id) as actor_count,
                COUNT(*) as session_count,
                SUM(alert_count) as total_alerts,
                MAX(reputation_score) as max_risk,
                AVG(latitude) as avg_lat,
                AVG(longitude) as avg_lon
            FROM attack_sessions s
            JOIN threat_actors ta ON s.actor_id = ta.actor_id
            WHERE s.source_country IS NOT NULL AND s.source_country != ''
              AND s.latitude IS NOT NULL AND s.longitude IS NOT NULL
            GROUP BY source_country
            ORDER BY session_count DESC
        """)
        
        country_clusters = [dict(row) for row in cursor.fetchall()]
        
        # 4. Cluster per Campaign
        cursor.execute("""
            SELECT 
                c.campaign_id,
                c.family,
                c.cluster_type,
                COUNT(DISTINCT cal.actor_id) as actor_count,
                COUNT(DISTINCT ci.ip) as infrastructure_count,
                c.risk_score
            FROM campaigns c
            LEFT JOIN campaign_actor_links cal ON c.campaign_id = cal.campaign_id
            LEFT JOIN campaign_infrastructure ci ON c.campaign_id = ci.campaign_id
            GROUP BY c.campaign_id
            ORDER BY c.risk_score DESC
        """)
        
        campaign_clusters = [dict(row) for row in cursor.fetchall()]
        
        # 5. Cluster per Classification
        cursor.execute("""
            SELECT 
                classification,
                COUNT(*) as actor_count,
                SUM(total_sessions) as total_sessions,
                AVG(reputation_score) as avg_risk,
                MAX(reputation_score) as max_risk
            FROM threat_actors
            WHERE classification IS NOT NULL
            GROUP BY classification
            ORDER BY actor_count DESC
        """)
        
        classification_clusters = [dict(row) for row in cursor.fetchall()]
        
        conn.close()
        
        return {
            "asn_clusters": asn_clusters,
            "provider_clusters": provider_clusters,
            "country_clusters": country_clusters,
            "campaign_clusters": campaign_clusters,
            "classification_clusters": classification_clusters,
            "stats": {
                "total_asn_clusters": len(asn_clusters),
                "total_provider_clusters": len(provider_clusters),
                "total_country_clusters": len(country_clusters),
                "total_campaign_clusters": len(campaign_clusters),
                "total_classification_clusters": len(classification_clusters)
            }
        }
        
    except Exception as e:
        logger.error(f"Error in clusters API: {e}")
        return {
            "asn_clusters": [],
            "provider_clusters": [],
            "country_clusters": [],
            "campaign_clusters": [],
            "classification_clusters": [],
            "error": str(e)
        }
