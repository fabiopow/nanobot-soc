"""
Behavioral Fingerprinter - Identifica threat actors tramite comportamento
"""
import hashlib
import json
import sqlite3
from datetime import datetime
from collections import Counter
from typing import Dict, List, Optional


class BehavioralFingerprinter:
    """
    Genera impronte comportamentali uniche per threat actors basandosi su:
    - Timing patterns (ora del giorno, frequenza, durata sessioni)
    - TTP patterns (MITRE ATT&CK techniques usate)
    - JA3 fingerprints (TLS client signatures)
    - Protocol preferences (ports, services targeted)
    """
    
    def __init__(self, db_path="/opt/nanobot/data/threat_tracking.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
    
    def generate_fingerprint(self, session_data: Dict) -> str:
        """
        Genera hash fingerprint da dati sessione
        
        Args:
            session_data: dict con timing, ttps, ja3, ports, services
        
        Returns:
            SHA256 hash del fingerprint
        """
        fingerprint_data = {
            "timing": self._extract_timing_pattern(session_data),
            "ttps": sorted(session_data.get("ttps", [])),
            "ja3": sorted(session_data.get("ja3_fingerprints", [])),
            "ports": sorted(session_data.get("target_ports", [])),
            "services": sorted(session_data.get("target_services", []))
        }
        
        fingerprint_str = json.dumps(fingerprint_data, sort_keys=True)
        return hashlib.sha256(fingerprint_str.encode()).hexdigest()
    
    def _extract_timing_pattern(self, session_data: Dict) -> Dict:
        """Estrae pattern temporale dalla sessione"""
        events = session_data.get("events", [])
        if not events:
            return {"hour_distribution": {}, "day_of_week": {}, "avg_interval": 0}
        
        hours = []
        days = []
        timestamps = []
        
        for event in events:
            try:
                ts_str = event.get("timestamp") or event.get("created_at")
                if not ts_str:
                    continue
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                hours.append(ts.hour)
                days.append(ts.weekday())
                timestamps.append(ts)
            except Exception:
                continue
        
        hour_dist = Counter(hours)
        
        avg_interval = 0
        if len(timestamps) > 1:
            timestamps.sort()
            intervals = [(timestamps[i+1] - timestamps[i]).seconds 
                        for i in range(len(timestamps)-1)]
            avg_interval = sum(intervals) / len(intervals) if intervals else 0
        
        return {
            "hour_distribution": dict(hour_dist),
            "day_of_week": dict(Counter(days)),
            "avg_interval_seconds": round(avg_interval, 2),
            "peak_hour": hour_dist.most_common(1)[0][0] if hour_dist else None
        }
    
    def match_actor(self, fingerprint_hash: str, threshold: float = 0.7) -> Optional[str]:
        """
        Trova attore che matcha il fingerprint
        
        Args:
            fingerprint_hash: hash del fingerprint da matchare
            threshold: similarità minima (0-1)
        
        Returns:
            actor_id se trovato, None altrimenti
        """
        cur = self.conn.cursor()
        cur.execute("""
            SELECT actor_id, fingerprint_hash, confidence 
            FROM threat_actors 
            WHERE fingerprint_hash = ?
        """, (fingerprint_hash,))
        
        result = cur.fetchone()
        if result:
            return result["actor_id"]
        
        return None
    
    def create_or_update_actor(self, fingerprint_hash: str, session_data: Dict) -> str:
        """
        Crea nuovo attore o aggiorna esistente
        
        Returns:
            actor_id
        """
        cur = self.conn.cursor()
        
        actor_id = self.match_actor(fingerprint_hash)
        
        if actor_id:
            cur.execute("""
                UPDATE threat_actors 
                SET last_seen = CURRENT_TIMESTAMP,
                    total_sessions = total_sessions + 1
                WHERE actor_id = ?
            """, (actor_id,))
        else:
            actor_id = f"actor_{fingerprint_hash[:12]}"
            cur.execute("""
                INSERT INTO threat_actors 
                (actor_id, fingerprint_hash, first_seen, last_seen, total_sessions, confidence)
                VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1, 0.5)
            """, (actor_id, fingerprint_hash))
            
            fp_id = f"fp_{fingerprint_hash[:12]}"
            timing = self._extract_timing_pattern(session_data)
            
            cur.execute("""
                INSERT INTO behavioral_fingerprints
                (fingerprint_id, actor_id, timing_pattern, ttp_patterns, 
                 ja3_fingerprints, protocol_preferences, ports_targeted, services_targeted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                fp_id, actor_id,
                json.dumps(timing),
                json.dumps(session_data.get("ttps", [])),
                json.dumps(session_data.get("ja3_fingerprints", [])),
                json.dumps(session_data.get("protocols", [])),
                json.dumps(session_data.get("target_ports", [])),
                json.dumps(session_data.get("target_services", []))
            ))
        
        self.conn.commit()
        return actor_id
    
    def close(self):
        self.conn.close()
