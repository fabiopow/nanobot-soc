"""
GeoIP Enrichment per Threat Tracking
Arricchisce sessioni e infrastrutture con coordinate geografiche
"""
import sqlite3
import geoip2.database
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

GEOIP_CITY_DB = "/opt/nanobot/data/GeoLite2-City.mmdb"
DB_PATH = "/opt/nanobot/data/threat_tracking.db"

def get_geo_data(ip: str) -> dict:
    """
    Recupera dati geografici per un IP usando GeoIP2
    """
    try:
        reader = geoip2.database.Reader(GEOIP_CITY_DB)
        response = reader.city(ip)
        
        result = {
            "country": response.country.name or "Unknown",
            "city": response.city.name or "Unknown",
            "latitude": response.location.latitude,
            "longitude": response.location.longitude,
            "accuracy": response.location.accuracy_radius
        }
        
        reader.close()
        return result
        
    except Exception as e:
        logger.debug(f"GeoIP lookup failed for {ip}: {e}")
        return {
            "country": "Unknown",
            "city": "Unknown",
            "latitude": None,
            "longitude": None,
            "accuracy": None
        }

def enrich_session(session_id: str, ip: str):
    """
    Arricchisce una sessione con dati geo
    """
    geo = get_geo_data(ip)
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute("""
        UPDATE attack_sessions 
        SET latitude = ?, longitude = ?, source_country = ?
        WHERE session_id = ?
    """, (geo["latitude"], geo["longitude"], geo["country"], session_id))
    
    conn.commit()
    conn.close()
    
    return geo

def enrich_infrastructure(infra_id: str, ip: str):
    """
    Arricchisce un'infrastruttura con dati geo
    """
    geo = get_geo_data(ip)
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute("""
        UPDATE infrastructure 
        SET latitude = ?, longitude = ?, country = ?
        WHERE infra_id = ?
    """, (geo["latitude"], geo["longitude"], geo["country"], infra_id))
    
    conn.commit()
    conn.close()
    
    return geo

def enrich_all_missing():
    """
    Arricchisce tutte le sessioni e infrastrutture mancanti
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Trova sessioni senza geo
    cursor.execute("""
        SELECT session_id, source_ip 
        FROM attack_sessions 
        WHERE latitude IS NULL AND source_ip IS NOT NULL
    """)
    sessions = cursor.fetchall()
    
    enriched_sessions = 0
    for session_id, ip in sessions:
        enrich_session(session_id, ip)
        enriched_sessions += 1
    
    # Trova infrastrutture senza geo
    cursor.execute("""
        SELECT infra_id, subnet 
        FROM infrastructure 
        WHERE latitude IS NULL
    """)
    infras = cursor.fetchall()
    
    enriched_infra = 0
    for infra_id, subnet in infras:
        # Estrai primo IP dal subnet
        ip = subnet.split('/')[0] if subnet else None
        if ip:
            enrich_infrastructure(infra_id, ip)
            enriched_infra += 1
    
    conn.close()
    
    logger.info(f"Enriched {enriched_sessions} sessions, {enriched_infra} infrastructures")
    return enriched_sessions, enriched_infra

if __name__ == "__main__":
    print("🌍 Enriching missing geo data...")
    sessions, infras = enrich_all_missing()
    print(f"✅ Enriched {sessions} sessions, {infras} infrastructures")
