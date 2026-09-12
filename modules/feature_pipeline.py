"""
Feature Engineering Pipeline - FASE 41
Automated feature extraction + Feature Store SQLite
"""
import sqlite3
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
from collections import Counter
import hashlib
import logging

logger = logging.getLogger(__name__)

FEATURE_DB = Path('/opt/nanobot/data/feature_store.db')
SOURCE_DB = Path('/opt/nanobot/data/nanobot_soc.db')


def _init_feature_store():
    """Inizializza feature store SQLite."""
    conn = sqlite3.connect(str(FEATURE_DB))
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS features (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_type TEXT NOT NULL,        -- 'ip', 'user', 'host'
            entity_id TEXT NOT NULL,          -- IP, username, hostname
            feature_name TEXT NOT NULL,
            feature_value REAL,
            feature_type TEXT,                -- 'numeric', 'categorical', 'boolean'
            computed_at TEXT NOT NULL,
            expires_at TEXT,
            UNIQUE(entity_type, entity_id, feature_name)
        )
    ''')
    
    cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_features_entity 
        ON features(entity_type, entity_id)
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS feature_metadata (
            feature_name TEXT PRIMARY KEY,
            description TEXT,
            category TEXT,
            data_type TEXT,
            created_at TEXT,
            last_computed TEXT,
            computation_cost TEXT  -- 'low', 'medium', 'high'
        )
    ''')
    
    conn.commit()
    conn.close()


def extract_ip_features(ip: str, hours: int = 24) -> Dict:
    """
    Estrae features per un IP specifico.
    
    Features numeriche:
    - alert_count, unique_destinations, unique_ports
    - critical_ratio, high_ratio
    - hour_entropy, protocol_diversity
    - avg_events_per_hour
    
    Features categoriche:
    - dominant_severity, dominant_protocol
    - time_of_day (morning/afternoon/evening/night)
    """
    try:
        if not SOURCE_DB.exists():
            return {"ip": ip, "features": {}, "error": "Source DB not found"}
        
        conn = sqlite3.connect(str(SOURCE_DB))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Verifica tabella
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'")
        if not cursor.fetchone():
            conn.close()
            return {"ip": ip, "features": {}, "error": "No alerts table"}
        
        since = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        cursor.execute("""
            SELECT * FROM alerts
            WHERE source_ip = ? AND timestamp >= ?
        """, (ip, since))
        
        events = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        if not events:
            return {"ip": ip, "features": {}, "event_count": 0}
        
        # Estrai features
        features = {}
        
        # 1. Count features
        features['alert_count'] = len(events)
        features['unique_destinations'] = len(set(e.get('destination_ip', '') for e in events))
        features['unique_ports'] = len(set(e.get('destination_port', e.get('dst_port', 0)) for e in events))
        
        # 2. Severity features
        severities = [e.get('severity', 'UNKNOWN') for e in events]
        sev_counts = Counter(severities)
        features['critical_count'] = sev_counts.get('CRITICAL', 0) + sev_counts.get('critical', 0)
        features['high_count'] = sev_counts.get('HIGH', 0) + sev_counts.get('high', 0)
        features['critical_ratio'] = features['critical_count'] / len(events)
        features['high_severity_ratio'] = (features['critical_count'] + features['high_count']) / len(events)
        
        # 3. Temporal features
        try:
            hours_dist = Counter()
            for e in events:
                try:
                    ts = datetime.fromisoformat(e['timestamp'].replace('Z', '+00:00'))
                    hours_dist[ts.hour] += 1
                except:
                    pass
            
            # Entropy delle ore (diversità temporale)
            total = sum(hours_dist.values())
            if total > 0:
                probs = [c/total for c in hours_dist.values() if c > 0]
                hour_entropy = -sum(p * math.log(p) for p in probs)
                features['hour_entropy'] = round(hour_entropy, 3)
            else:
                features['hour_entropy'] = 0
        except:
            features['hour_entropy'] = 0
        
        # 4. Protocol diversity
        protocols = [e.get('protocol', 'unknown') for e in events]
        features['protocol_diversity'] = len(set(protocols))
        features['dominant_protocol'] = Counter(protocols).most_common(1)[0][0] if protocols else 'unknown'
        
        # 5. Activity rate
        features['avg_events_per_hour'] = round(len(events) / max(hours, 1), 3)
        
        # 6. Dominant severity
        features['dominant_severity'] = Counter(severities).most_common(1)[0][0] if severities else 'UNKNOWN'
        
        # 7. Time of day (modal)
        if hours_dist:
            peak_hour = hours_dist.most_common(1)[0][0]
            if 6 <= peak_hour < 12:
                features['time_of_day'] = 'morning'
            elif 12 <= peak_hour < 18:
                features['time_of_day'] = 'afternoon'
            elif 18 <= peak_hour < 22:
                features['time_of_day'] = 'evening'
            else:
                features['time_of_day'] = 'night'
        
        return {
            "ip": ip,
            "features": features,
            "event_count": len(events),
            "period_hours": hours,
            "computed_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Feature extraction error: {e}", exc_info=True)
        return {"ip": ip, "features": {}, "error": str(e)}


def save_features(entity_type: str, entity_id: str, features: Dict, ttl_hours: int = 24):
    """Salva features nel feature store."""
    try:
        _init_feature_store()
        
        conn = sqlite3.connect(str(FEATURE_DB))
        cursor = conn.cursor()
        
        expires_at = (datetime.now() + timedelta(hours=ttl_hours)).isoformat()
        computed_at = datetime.now().isoformat()
        
        for feature_name, value in features.items():
            if isinstance(value, (int, float)):
                feature_type = 'numeric'
                feature_value = float(value)
            elif isinstance(value, str):
                feature_type = 'categorical'
                # Hash del valore categorico per numericizzare
                feature_value = float(int(hashlib.md5(value.encode()).hexdigest()[:8], 16) % 1000)
            elif isinstance(value, bool):
                feature_type = 'boolean'
                feature_value = 1.0 if value else 0.0
            else:
                continue
            
            cursor.execute("""
                INSERT INTO features (entity_type, entity_id, feature_name, feature_value, feature_type, computed_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entity_type, entity_id, feature_name) 
                DO UPDATE SET feature_value=?, feature_type=?, computed_at=?, expires_at=?
            """, (
                entity_type, entity_id, feature_name, feature_value, feature_type, computed_at, expires_at,
                feature_value, feature_type, computed_at, expires_at
            ))
        
        conn.commit()
        conn.close()
        
    except Exception as e:
        logger.error(f"Save features error: {e}")


def get_features(entity_type: str, entity_id: str) -> Dict:
    """Recupera features per una entity."""
    try:
        _init_feature_store()
        
        conn = sqlite3.connect(str(FEATURE_DB))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT feature_name, feature_value, feature_type, computed_at
            FROM features
            WHERE entity_type = ? AND entity_id = ?
              AND (expires_at IS NULL OR expires_at > datetime('now'))
        """, (entity_type, entity_id))
        
        features = {}
        for row in cursor.fetchall():
            features[row['feature_name']] = {
                "value": row['feature_value'],
                "type": row['feature_type'],
                "computed_at": row['computed_at']
            }
        
        conn.close()
        
        return {
            "entity_type": entity_type,
            "entity_id": entity_id,
            "features": features,
            "count": len(features)
        }
        
    except Exception as e:
        logger.error(f"Get features error: {e}")
        return {"error": str(e)}


def register_feature(name: str, description: str, category: str, data_type: str, cost: str = 'low'):
    """Registra metadata per una feature."""
    try:
        _init_feature_store()
        
        conn = sqlite3.connect(str(FEATURE_DB))
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO feature_metadata 
            (feature_name, description, category, data_type, created_at, computation_cost)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (name, description, category, data_type, datetime.now().isoformat(), cost))
        
        conn.commit()
        conn.close()
        
    except Exception as e:
        logger.error(f"Register feature error: {e}")


def compute_feature_importance(target_feature: str, sample_size: int = 100) -> Dict:
    """
    Stima importanza features per predire un target.
    
    Usa variance-based importance (semplice ma efficace).
    """
    try:
        _init_feature_store()
        
        conn = sqlite3.connect(str(FEATURE_DB))
        cursor = conn.cursor()
        
        # Ottieni tutte le features con valori
        cursor.execute("""
            SELECT entity_id, feature_name, feature_value
            FROM features
            WHERE feature_type = 'numeric'
            ORDER BY entity_id
            LIMIT ?
        """, (sample_size * 20))
        
        rows = cursor.fetchall()
        conn.close()
        
        if not rows:
            return {"importance": {}, "error": "No features available"}
        
        # Raggruppa per feature
        feature_values = {}
        for entity_id, feature_name, value in rows:
            if feature_name not in feature_values:
                feature_values[feature_name] = []
            feature_values[feature_name].append(value)
        
        # Calcola variance per ogni feature
        importances = {}
        for feature, values in feature_values.items():
            if len(values) < 5:
                continue
            mean = sum(values) / len(values)
            variance = sum((x - mean) ** 2 for x in values) / len(values)
            importances[feature] = round(variance, 4)
        
        # Normalizza
        total_var = sum(importances.values())
        if total_var > 0:
            for feature in importances:
                importances[feature] = round(importances[feature] / total_var, 4)
        
        # Sort per importance
        sorted_importance = dict(sorted(importances.items(), key=lambda x: x[1], reverse=True))
        
        return {
            "target": target_feature,
            "importance": sorted_importance,
            "sample_size": sample_size,
            "computed_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Feature importance error: {e}")
        return {"error": str(e)}


def get_feature_store_stats() -> Dict:
    """Statistiche feature store."""
    try:
        _init_feature_store()
        
        conn = sqlite3.connect(str(FEATURE_DB))
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM features")
        total = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(DISTINCT entity_id) FROM features")
        entities = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(DISTINCT feature_name) FROM features")
        features = cursor.fetchone()[0]
        
        cursor.execute("""
            SELECT feature_name, COUNT(*) as count 
            FROM features 
            GROUP BY feature_name 
            ORDER BY count DESC 
            LIMIT 10
        """)
        top_features = cursor.fetchall()
        
        conn.close()
        
        return {
            "total_feature_values": total,
            "unique_entities": entities,
            "unique_features": features,
            "top_features": [{"name": f[0], "count": f[1]} for f in top_features],
            "db_path": str(FEATURE_DB)
        }
        
    except Exception as e:
        return {"error": str(e)}


import math

if __name__ == '__main__':
    print("🧪 Test Feature Pipeline...")
    
    # Estrai features per un IP
    result = extract_ip_features("192.168.1.1", hours=24)
    print(f"Features extracted: {len(result.get('features', {}))}")
    
    if result.get('features'):
        # Salva nel feature store
        save_features('ip', '192.168.1.1', result['features'])
        print("Features saved to store")
        
        # Recupera
        stored = get_features('ip', '192.168.1.1')
        print(f"Stored features: {stored.get('count')}")
        
        # Stats
        stats = get_feature_store_stats()
        print(f"Store stats: {stats}")
