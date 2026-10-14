"""
Threat Tracker - Orchestrator principale del modulo
"""
import sqlite3
import json
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from .fingerprinter import BehavioralFingerprinter
from .infrastructure import InfrastructureMapper


class ThreatTracker:
    """
    Orchestrator principale che coordina:
    - Behavioral fingerprinting
    - Infrastructure mapping
    - Session tracking
    - Actor correlation
    """
    
    def __init__(self, db_path="/opt/nanobot/data/threat_tracking.db"):
        self.db_path = db_path
        self.fingerprinter = BehavioralFingerprinter(db_path)
        self.infra_mapper = InfrastructureMapper(db_path)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
    
    def process_attack(self, ip: str, session_data: Dict, alerts: List = None) -> Dict:
        """
        Processa un attacco e traccia threat actor
        
        Args:
            ip: IP sorgente
            session_data: dati sessione (timing, ttps, ja3, etc)
            alerts: lista alert Suricata/Wazuh (opzionale)
        
        Returns:
            dict con actor_id, fingerprint, infrastructure, correlation
        """
        # 1. Genera fingerprint comportamentale
        fingerprint_hash = self.fingerprinter.generate_fingerprint(session_data)
        
        # 2. Crea/aggiorna attore
        actor_id = self.fingerprinter.create_or_update_actor(fingerprint_hash, session_data)
        
        # 3. Mappa infrastruttura
        infra = self.infra_mapper.map_infrastructure(ip, actor_id)
        
        # 4. Crea sessione di attacco
        session_id = self._create_session(actor_id, ip, infra, session_data, alerts)
        
        # 5. Log correlazione
        self._log_correlation("attack_processed", ip, actor_id, 0.8, 
                            f"Session: {session_id}, Infra: {infra['asn']}")
        
        # 6. Check se attore è nuovo o già visto
        is_new_actor = self._is_new_actor(actor_id)
        

        # ═══ HOOK ALERTING: notifiche Telegram ═══
        try:
            from .threat_tracking_alerts import alert_new_actor, alert_recurring_actor
            
            if is_new_actor:
                # Alert NUOVO attore
                session_for_alert = {
                    "source_ip": ip,
                    "severity_max": session_data.get("max_severity", "UNKNOWN"),
                    "ttps": session_data.get("ttps", []),
                    "target_ports": session_data.get("target_ports", [])
                }
                alert_new_actor(actor_id, session_for_alert)
            else:
                # Alert ATTORE RECIDIVO (se ha molte sessioni)
                cur = self.conn.cursor()
                cur.execute("""
                    SELECT total_sessions, first_seen 
                    FROM threat_actors WHERE actor_id = ?
                """, (actor_id,))
                actor_info = cur.fetchone()
                
                if actor_info and actor_info["total_sessions"] >= 3:
                    first_seen = actor_info["first_seen"]
                    days_since = 0
                    if first_seen:
                        try:
                            first_dt = datetime.fromisoformat(first_seen.replace(' ', 'T'))
                            days_since = (datetime.now() - first_dt).days
                        except:
                            pass
                    
                    alert_recurring_actor(
                        actor_id,
                        actor_info["total_sessions"],
                        days_since,
                        ip
                    )
        except Exception as e:
            import logging
            logging.getLogger(__name__).debug(f"[Tracker] Hook alerting skipped: {e}")

        return {
            "actor_id": actor_id,
            "fingerprint_hash": fingerprint_hash,
            "session_id": session_id,
            "infrastructure": infra,
            "isNewActor": is_new_actor
        }
    
    def _create_session(self, actor_id: str, ip: str, infra: Dict, 
                       session_data: Dict, alerts: List = None) -> str:
        """Crea record sessione attacco"""
        cur = self.conn.cursor()
        
        # UUID breve per garantire unicità anche se stessa sessione secondo
        unique_id = uuid.uuid4().hex[:8]
        session_id = f"session_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{unique_id}"
        
        cur.execute("""
            INSERT INTO attack_sessions
            (session_id, actor_id, source_ip, source_asn, source_country, source_provider,
             start_time, end_time, duration_seconds, ttps_used, ja3_fingerprints,
             target_ports, alert_count, severity_max)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            session_id, actor_id, ip, infra["asn"], infra["country"], infra["provider"],
            session_data.get("start_time"), session_data.get("end_time"),
            session_data.get("duration_seconds", 0),
            json.dumps(session_data.get("ttps", [])),
            json.dumps(session_data.get("ja3_fingerprints", [])),
            json.dumps(session_data.get("target_ports", [])),
            len(alerts) if alerts else session_data.get("alert_count", 0),
            session_data.get("max_severity", "UNKNOWN")
        ))
        
        self.conn.commit()
        return session_id
    
    def _is_new_actor(self, actor_id: str) -> bool:
        """Check se attore è nuovo (prima sessione)"""
        cur = self.conn.cursor()
        cur.execute("""
            SELECT total_sessions FROM threat_actors WHERE actor_id = ?
        """, (actor_id,))
        result = cur.fetchone()
        return result and result["total_sessions"] == 1
    
    def _log_correlation(self, event_type: str, ip: str, actor_id: str, 
                        confidence: float, details: str):
        """Log evento correlazione"""
        cur = self.conn.cursor()
        cur.execute("""
            INSERT INTO correlation_log
            (event_type, source_ip, actor_id, confidence, details)
            VALUES (?, ?, ?, ?, ?)
        """, (event_type, ip, actor_id, confidence, details))
        self.conn.commit()
    
    def get_actor_profile(self, actor_id: str) -> Optional[Dict]:
        """Recupera profilo completo attore"""
        cur = self.conn.cursor()
        
        # Dati base attore
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        if not actor:
            return None
        
        # Infrastrutture
        infrastructure = self.infra_mapper.get_actor_infrastructure(actor_id)
        
        # Sessioni
        cur.execute("""
            SELECT * FROM attack_sessions 
            WHERE actor_id = ? 
            ORDER BY start_time DESC 
            LIMIT 20
        """, (actor_id,))
        sessions = [dict(row) for row in cur.fetchall()]
        
        # Fingerprint
        cur.execute("""
            SELECT * FROM behavioral_fingerprints 
            WHERE actor_id = ?
        """, (actor_id,))
        fingerprint = cur.fetchone()
        
        return {
            "actor": dict(actor),
            "infrastructure": infrastructure,
            "sessions": sessions,
            "fingerprint": dict(fingerprint) if fingerprint else None
        }
    
    def get_all_actors(self, limit: int = 100) -> List[Dict]:
        """Recupera tutti gli attori (ordinati per last_seen)"""
        cur = self.conn.cursor()
        cur.execute("""
            SELECT * FROM threat_actors 
            ORDER BY last_seen DESC 
            LIMIT ?
        """, (limit,))
        return [dict(row) for row in cur.fetchall()]
    
    def close(self):
        self.fingerprinter.close()
        self.infra_mapper.close()
        self.conn.close()