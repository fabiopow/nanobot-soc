"""
Threat Tracking Helper - FASE 38 STEP 4
Gestisce indicatori di minaccia persistenti per MITRE Predictor
"""
import json
import sqlite3
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/nanobot_soc.db"


def add_threat_indicator(indicator: Dict) -> bool:
    """
    Registra un indicatore di minaccia nel DB.
    
    Args:
        indicator: dict con ip, type, confidence, mitre_techniques, detected_at
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Serializza mitre_techniques come JSON
        mitre = indicator.get('mitre_techniques', [])
        if isinstance(mitre, list):
            mitre_str = json.dumps(mitre)
        else:
            mitre_str = json.dumps([mitre]) if mitre else "[]"
        
        metadata = indicator.get('metadata', {})
        metadata_str = json.dumps(metadata) if isinstance(metadata, dict) else "{}"
        
        cursor.execute("""
            INSERT INTO threat_indicators 
            (ip, type, mitre_techniques, confidence, detected_at, metadata)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            indicator.get('ip', 'unknown'),
            indicator.get('type', 'generic'),
            mitre_str,
            indicator.get('confidence', 0.0),
            indicator.get('detected_at', datetime.now().isoformat()),
            metadata_str
        ))
        
        conn.commit()
        conn.close()
        logger.info(f"[ThreatTracking] Indicatore registrato: {indicator.get('type')} per {indicator.get('ip')}")
        return True
        
    except Exception as e:
        logger.error(f"[ThreatTracking] Errore registrazione: {e}")
        return False


def get_recent_indicators(hours: int = 24, indicator_type: str = None) -> List[Dict]:
    """
    Recupera indicatori recenti.
    
    Args:
        hours: Finestra temporale
        indicator_type: Filtra per tipo (es: 'c2_beaconing', 'anomaly')
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        query = """
            SELECT ip, type, mitre_techniques, confidence, detected_at, metadata
            FROM threat_indicators
            WHERE detected_at > datetime('now', ?)
        """
        params = [f"-{hours} hours"]
        
        if indicator_type:
            query += " AND type = ?"
            params.append(indicator_type)
        
        query += " ORDER BY detected_at DESC LIMIT 100"
        
        cursor.execute(query, params)
        
        results = []
        for row in cursor.fetchall():
            results.append({
                'ip': row[0],
                'type': row[1],
                'mitre_techniques': json.loads(row[2]) if row[2] else [],
                'confidence': row[3],
                'detected_at': row[4],
                'metadata': json.loads(row[5]) if row[5] else {}
            })
        
        conn.close()
        return results
        
    except Exception as e:
        logger.error(f"[ThreatTracking] Errore recupero indicatori: {e}")
        return []


def get_observed_mitre_techniques(hours: int = 24) -> List[str]:
    """
    Estrae tutte le tecniche MITRE osservate nelle ultime X ore.
    Utile per MITRE Predictor.
    """
    indicators = get_recent_indicators(hours=hours)
    
    techniques = set()
    for ind in indicators:
        for tech in ind.get('mitre_techniques', []):
            techniques.add(tech)
    
    return list(techniques)


def cleanup_old_indicators(days: int = 30) -> int:
    """Rimuove indicatori più vecchi di X giorni."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            DELETE FROM threat_indicators
            WHERE detected_at < datetime('now', ?)
        """, (f"-{days} days",))
        
        deleted = cursor.rowcount
        conn.commit()
        conn.close()
        
        if deleted > 0:
            logger.info(f"[ThreatTracking] Rimossi {deleted} indicatori vecchi")
        
        return deleted
        
    except Exception as e:
        logger.error(f"[ThreatTracking] Errore cleanup: {e}")
        return 0


if __name__ == "__main__":
    print("🧪 Testing Threat Tracking Helper...")
    
    # Test insert
    success = add_threat_indicator({
        'ip': '192.168.1.100',
        'type': 'test',
        'mitre_techniques': ['T1071.001', 'T1573'],
        'confidence': 85.0
    })
    print(f"Insert: {'✅' if success else '❌'}")
    
    # Test retrieve
    recent = get_recent_indicators(hours=1)
    print(f"Recenti (1h): {len(recent)}")
    
    # Test MITRE extract
    techs = get_observed_mitre_techniques(hours=24)
    print(f"Tecniche osservate: {techs}")
    
    # Cleanup test
    deleted = cleanup_old_indicators(days=30)
    print(f"Eliminati (30gg): {deleted}")
