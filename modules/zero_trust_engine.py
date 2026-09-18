"""
Zero Trust Network Access Engine - FASE 28 (Step 1)

Core engine per implementazione Zero Trust:
- Identity verification continua
- Session management con risk scoring
- Device posture assessment
- Policy enforcement automatico

Database: SQLite /opt/nanobot/data/zero_trust.db

Tabelle:
- zt_identities: utenti/identità del sistema
- zt_sessions: sessioni attive con metadata
- zt_devices: device registrati e posture
- zt_policies: policy JSON configurabili
- zt_alerts: alert e eventi ZTNA
"""

import sqlite3
import json
import logging
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger("zero_trust_engine")

DB_PATH = "/opt/nanobot/data/zero_trust.db"


class ZeroTrustEngine:
    """Engine core per Zero Trust Network Access"""

    def __init__(self):
        self.db_path = DB_PATH
        self._init_db()

    def _init_db(self):
        """Inizializza database con tabelle necessarie"""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Tabella zt_identities (utenti/identità del sistema)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_identities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT,
                roles TEXT DEFAULT '[]',
                groups TEXT DEFAULT '[]',
                api_keys TEXT DEFAULT '[]',
                blocked INTEGER DEFAULT 0,
                blocked_reason TEXT,
                blocked_at TEXT,
                risk_baseline REAL DEFAULT 0.0,
                last_seen TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                metadata TEXT DEFAULT '{}'
            )
        """)

        # Tabella zt_sessions (sessioni attive con risk score)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_sessions (
                id TEXT PRIMARY KEY,
                identity_id INTEGER,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                device_id TEXT,
                user_agent TEXT,
                country TEXT,
                asn TEXT,
                risk_score REAL DEFAULT 0.0,
                risk_factors TEXT DEFAULT '[]',
                status TEXT DEFAULT 'ACTIVE',
                access_level TEXT DEFAULT 'standard',
                last_activity TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                expires_at TEXT,
                terminated_at TEXT,
                termination_reason TEXT,
                metadata TEXT DEFAULT '{}',
                FOREIGN KEY (identity_id) REFERENCES zt_identities(id)
            )
        """)

        # Tabella zt_devices (device registrati e posture)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_devices (
                id TEXT PRIMARY KEY,
                identity_id INTEGER,
                device_type TEXT,
                os TEXT,
                os_version TEXT,
                fingerprint TEXT UNIQUE,
                posture_score REAL DEFAULT 50.0,
                posture_checks TEXT DEFAULT '{}',
                trusted INTEGER DEFAULT 0,
                last_seen TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                metadata TEXT DEFAULT '{}',
                FOREIGN KEY (identity_id) REFERENCES zt_identities(id)
            )
        """)

        # Tabella zt_policies (policy JSON configurabili)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                policy_type TEXT NOT NULL,
                conditions TEXT NOT NULL,
                action TEXT NOT NULL,
                priority INTEGER DEFAULT 100,
                enabled INTEGER DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabella zt_alerts (alert e eventi ZTNA)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                session_id TEXT,
                identity_id INTEGER,
                ip_address TEXT,
                title TEXT NOT NULL,
                description TEXT,
                context TEXT DEFAULT '{}',
                action_taken TEXT,
                resolved INTEGER DEFAULT 0,
                resolved_at TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES zt_sessions(id),
                FOREIGN KEY (identity_id) REFERENCES zt_identities(id)
            )
        """)

        # Indici per performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_status ON zt_sessions(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_username ON zt_sessions(username)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_risk ON zt_sessions(risk_score)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_created ON zt_sessions(created_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_type ON zt_alerts(alert_type)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON zt_alerts(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_devices_identity ON zt_devices(identity_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_identities_username ON zt_identities(username)")

        # Inserisci policy di default se non esistono
        self._init_default_policies(cursor)

        conn.commit()
        conn.close()
        logger.info("[ZTNA] Database inizializzato")

    def _init_default_policies(self, cursor):
        """Inizializza policy di default"""
        default_policies = [
            {
                'name': 'high_risk_terminate',
                'description': 'Termina automaticamente sessioni con risk score > 90',
                'policy_type': 'auto_terminate',
                'conditions': json.dumps({
                    'risk_score_min': 90,
                    'or_conditions': [
                        {'risk_factor': 'ti_match', 'value': True},
                        {'risk_factor': 'behavior_anomaly', 'value': True}
                    ]
                }),
                'action': 'terminate',
                'priority': 10
            },
            {
                'name': 'block_country_high_risk',
                'description': 'Blocca accessi da paesi ad alto rischio con risk > 70',
                'policy_type': 'auto_block',
                'conditions': json.dumps({
                    'risk_score_min': 70,
                    'country_blacklist': ['CN', 'RU', 'KP', 'IR']
                }),
                'action': 'block_ip',
                'priority': 20
            },
            {
                'name': 'require_mfa_elevated',
                'description': 'Richiedi MFA per accessi con risk score > 50',
                'policy_type': 'require_mfa',
                'conditions': json.dumps({
                    'risk_score_min': 50,
                    'access_level': ['admin', 'elevated']
                }),
                'action': 'require_mfa',
                'priority': 30
            },
            {
                'name': 'idle_timeout',
                'description': 'Termina sessioni inattive dopo 2 ore',
                'policy_type': 'timeout',
                'conditions': json.dumps({
                    'idle_minutes': 120
                }),
                'action': 'terminate',
                'priority': 50
            }
        ]

        for policy in default_policies:
            cursor.execute("""
                INSERT OR IGNORE INTO zt_policies 
                (name, description, policy_type, conditions, action, priority)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                policy['name'], policy['description'], policy['policy_type'],
                policy['conditions'], policy['action'], policy['priority']
            ))

    # ═══════════════════════════════════════════════════════════════
    # Identity Management
    # ═══════════════════════════════════════════════════════════════

    def create_or_update_identity(self, username: str, display_name: str = None,
                                  roles: List[str] = None, groups: List[str] = None) -> int:
        """Crea o aggiorna identità utente"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()
        roles_json = json.dumps(roles or ['user'])
        groups_json = json.dumps(groups or [])

        # Controlla se esiste
        cursor.execute("SELECT id FROM zt_identities WHERE username = ?", (username,))
        existing = cursor.fetchone()

        if existing:
            identity_id = existing[0]
            cursor.execute("""
                UPDATE zt_identities 
                SET display_name = COALESCE(?, display_name),
                    roles = ?, groups = ?, last_seen = ?, updated_at = ?
                WHERE id = ?
            """, (display_name, roles_json, groups_json, now, now, identity_id))
        else:
            cursor.execute("""
                INSERT INTO zt_identities 
                (username, display_name, roles, groups, last_seen)
                VALUES (?, ?, ?, ?, ?)
            """, (username, display_name or username, roles_json, groups_json, now))
            identity_id = cursor.lastrowid

        conn.commit()
        conn.close()
        logger.info(f"[ZTNA] Identity creata/aggiornata: {username} (id={identity_id})")
        return identity_id

    def block_identity(self, username: str, reason: str = "Manual block") -> bool:
        """Blocca identità utente"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_identities 
            SET blocked = 1, blocked_reason = ?, blocked_at = ?, updated_at = ?
            WHERE username = ?
        """, (reason, now, now, username))

        # Termina tutte le sessioni attive
        self._terminate_all_user_sessions(username, f"Identity blocked: {reason}")

        updated = cursor.rowcount > 0
        conn.commit()
        conn.close()

        if updated:
            logger.warning(f"[ZTNA] Identity bloccata: {username} - {reason}")
        return updated

    def unblock_identity(self, username: str) -> bool:
        """Sblocca identità utente"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_identities 
            SET blocked = 0, blocked_reason = NULL, blocked_at = NULL, updated_at = ?
            WHERE username = ?
        """, (now, username))

        updated = cursor.rowcount > 0
        conn.commit()
        conn.close()

        if updated:
            logger.info(f"[ZTNA] Identity sbloccata: {username}")
        return updated

    def get_identity(self, username: str) -> Optional[Dict]:
        """Recupera identità per username"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, username, display_name, roles, groups, blocked, blocked_reason,
                   blocked_at, risk_baseline, last_seen, created_at
            FROM zt_identities WHERE username = ?
        """, (username,))

        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return {
            'id': row[0], 'username': row[1], 'display_name': row[2],
            'roles': json.loads(row[3]) if row[3] else [],
            'groups': json.loads(row[4]) if row[4] else [],
            'blocked': bool(row[5]), 'blocked_reason': row[6],
            'blocked_at': row[7], 'risk_baseline': row[8],
            'last_seen': row[9], 'created_at': row[10]
        }

    # ═══════════════════════════════════════════════════════════════
    # Session Management
    # ═══════════════════════════════════════════════════════════════

    def create_session(self, username: str, ip_address: str, device_id: str = None,
                      user_agent: str = "", country: str = "", asn: str = "",
                      access_level: str = "standard") -> str:
        """Crea nuova sessione"""
        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=8)).isoformat()

        # Controlla se identity è bloccata
        identity = self.get_identity(username)
        if identity and identity.get('blocked'):
            # Crea alert
            self._create_alert(
                alert_type='blocked_access_attempt',
                severity='HIGH',
                session_id=session_id,
                ip_address=ip_address,
                title=f"Accesso negato: identity bloccata",
                description=f"Username {username} ha tentato di accedere ma è bloccato: {identity.get('blocked_reason')}",
                action_taken='denied'
            )
            logger.warning(f"[ZTNA] Accesso negato: {username} (blocked)")
            return None

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO zt_sessions 
            (id, username, ip_address, device_id, user_agent, country, asn,
             risk_score, status, access_level, last_activity, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'ACTIVE', ?, ?, ?, ?)
        """, (session_id, username, ip_address, device_id, user_agent, country, asn,
              access_level, now, now, expires_at))

        conn.commit()
        conn.close()

        logger.info(f"[ZTNA] Sessione creata: {session_id} per {username} da {ip_address}")
        
        # FASE 3: Registra device se fingerprint fornito
        if device_id:
            try:
                identity = self.get_identity(username)
                if identity and identity.get('id'):
                    # Infer device_type da user_agent
                    ua = (user_agent or '').lower()
                    if 'mobile' in ua or 'android' in ua or 'iphone' in ua:
                        device_type = 'mobile'
                    elif 'curl' in ua or 'python' in ua or 'requests' in ua:
                        device_type = 'api'
                    elif 'windows' in ua or 'mac' in ua or 'linux' in ua:
                        device_type = 'desktop'
                    else:
                        device_type = 'browser'
                    
                    # Infer OS da user_agent
                    if 'windows nt 10' in ua:
                        os_name = 'Windows 10'
                    elif 'windows nt 11' in ua or 'windows 11' in ua:
                        os_name = 'Windows 11'
                    elif 'windows' in ua:
                        os_name = 'Windows'
                    elif 'mac os' in ua:
                        os_name = 'macOS'
                    elif 'linux' in ua:
                        os_name = 'Linux'
                    elif 'android' in ua:
                        os_name = 'Android'
                    elif 'iphone' in ua or 'ipad' in ua:
                        os_name = 'iOS'
                    else:
                        os_name = ''
                    
                    self.register_device(
                        identity_id=identity['id'],
                        fingerprint=device_id,
                        device_type=device_type,
                        os_name=os_name,
                        os_version="",
                        metadata={'user_agent': user_agent[:500], 'last_ip': ip_address}
                    )
            except Exception as e:
                logger.debug(f"ZTNA device registration error: {e}")
        
        return session_id


    def _enrich_session_with_device(self, session: Dict) -> Dict:
        """Aggiunge device posture info alla sessione per policy evaluation."""
        if not session.get('device_id'):
            return session
        
        try:
            device = self.get_device(session['device_id'])
            if device:
                session['device_posture_score'] = device.get('posture_score', 50)
                session['device_trusted'] = device.get('trusted', False)
                session['device_type'] = device.get('device_type', 'unknown')
        except Exception as e:
            logger.debug(f"Device enrichment error: {e}")
        
        return session


    def evaluate_risk(self, session_id: str) -> Dict[str, Any]:
        """
        Valuta risk score per sessione (placeholder per Step 2).
        
        Returns:
            dict con risk_score, risk_factors, recommendation
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, username, ip_address, country, device_id, risk_score
            FROM zt_sessions WHERE id = ?
        """, (session_id,))

        row = cursor.fetchone()
        if not row:
            conn.close()
            return {'risk_score': 0, 'risk_factors': [], 'error': 'Session not found'}

        sid, username, ip_address, country, device_id, current_score = row

        # Risk scoring base (verrà esteso in Step 2)
        risk_score = 0.0
        risk_factors = []

        # Factor 1: Country (alcuni paesi ad alto rischio)
        high_risk_countries = ['CN', 'RU', 'KP', 'IR']
        if country in high_risk_countries:
            risk_score += 30
            risk_factors.append({'factor': 'high_risk_country', 'value': country, 'weight': 30})

        # Factor 2: TI match (verrà implementato in Step 2 con ti_feed_aggregator)
        # Placeholder: 0 per ora

        # Factor 3: Device posture (verrà implementato con device checks)
        # Placeholder: 0 per ora

        # Factor 4: Baseline anomaly (verrà implementato con historical data)
        # Placeholder: 0 per ora

        # Determina recommendation
        if risk_score >= 90:
            recommendation = 'TERMINATE'
        elif risk_score >= 70:
            recommendation = 'REVIEW'
        elif risk_score >= 50:
            recommendation = 'MFA_REQUIRED'
        else:
            recommendation = 'ALLOW'

        # Aggiorna sessione
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_sessions 
            SET risk_score = ?, risk_factors = ?, last_activity = ?
            WHERE id = ?
        """, (risk_score, json.dumps(risk_factors), now, session_id))

        conn.commit()
        conn.close()

        logger.info(f"[ZTNA] Risk evaluated: {session_id} -> {risk_score} ({recommendation})")
        return {
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'recommendation': recommendation,
            'session_id': session_id
        }

    def terminate_session(self, session_id: str, reason: str = "Manual termination") -> bool:
        """Termina sessione attiva"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_sessions 
            SET status = 'TERMINATED', terminated_at = ?, termination_reason = ?
            WHERE id = ? AND status = 'ACTIVE'
        """, (now, reason, session_id))

        terminated = cursor.rowcount > 0
        conn.commit()
        conn.close()

        if terminated:
            logger.warning(f"[ZTNA] Sessione terminata: {session_id} - {reason}")
            # Crea alert
            self._create_alert(
                alert_type='session_terminated',
                severity='MEDIUM',
                session_id=session_id,
                title=f"Sessione terminata",
                description=f"Reason: {reason}",
                action_taken='terminated'
            )
        return terminated

    def _terminate_all_user_sessions(self, username: str, reason: str):
        """Termina tutte le sessioni di un utente"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_sessions 
            SET status = 'TERMINATED', terminated_at = ?, termination_reason = ?
            WHERE username = ? AND status = 'ACTIVE'
        """, (now, reason, username))

        count = cursor.rowcount
        conn.commit()
        conn.close()

        if count > 0:
            logger.warning(f"[ZTNA] Terminate {count} sessioni per {username}: {reason}")

    def get_active_sessions(self, username: str = None, limit: int = 100) -> List[Dict]:
        """Recupera sessioni attive"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        query = """
            SELECT id, username, ip_address, device_id, country, asn, risk_score,
                   risk_factors, status, access_level, last_activity, created_at, expires_at
            FROM zt_sessions WHERE status = 'ACTIVE'
        """
        params = []

        if username:
            query += " AND username = ?"
            params.append(username)

        query += " ORDER BY risk_score DESC, created_at DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()

        sessions = []
        for row in rows:
            sessions.append({
                'id': row[0], 'username': row[1], 'ip_address': row[2],
                'device_id': row[3], 'country': row[4], 'asn': row[5],
                'risk_score': row[6], 'risk_factors': json.loads(row[7]) if row[7] else [],
                'status': row[8], 'access_level': row[9],
                'last_activity': row[10], 'created_at': row[11], 'expires_at': row[12]
            })

        return sessions

    # ═══════════════════════════════════════════════════════════════
    # Alerts
    # ═══════════════════════════════════════════════════════════════

    def _create_alert(self, alert_type: str, severity: str, title: str,
                     description: str = "", session_id: str = None,
                     identity_id: int = None, ip_address: str = None,
                     action_taken: str = None, context: Dict = None):
        """Crea alert ZTNA"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO zt_alerts 
            (alert_type, severity, session_id, identity_id, ip_address,
             title, description, context, action_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_type, severity, session_id, identity_id, ip_address,
            title, description, json.dumps(context or {}), action_taken
        ))

        conn.commit()
        conn.close()
        logger.info(f"[ZTNA] Alert creato: {alert_type} - {title}")

    def get_recent_alerts(self, hours: int = 24, severity: str = None, limit: int = 50) -> List[Dict]:
        """Recupera alert recenti"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

        query = """
            SELECT id, alert_type, severity, session_id, ip_address, title,
                   description, action_taken, resolved, created_at
            FROM zt_alerts WHERE created_at >= ?
        """
        params = [cutoff]

        if severity:
            query += " AND severity = ?"
            params.append(severity)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()

        alerts = []
        for row in rows:
            alerts.append({
                'id': row[0], 'alert_type': row[1], 'severity': row[2],
                'session_id': row[3], 'ip_address': row[4], 'title': row[5],
                'description': row[6], 'action_taken': row[7],
                'resolved': bool(row[8]), 'created_at': row[9]
            })

        return alerts

    # ═══════════════════════════════════════════════════════════════
    # Statistics
    # ═══════════════════════════════════════════════════════════════

    # ═══════════════════════════════════════════════════════════════
    # DEVICE ATTESTATION & POSTURE CHECK (FASE 3)
    # ═══════════════════════════════════════════════════════════════

    def register_device(self, identity_id: int, fingerprint: str,
                       device_type: str = "unknown", os_name: str = "",
                       os_version: str = "", metadata: dict = None) -> str:
        """Registra o aggiorna un dispositivo.

        Args:
            identity_id: ID dell'identity proprietaria
            fingerprint: hash univoco del dispositivo (es. MD5 di User-Agent)
            device_type: tipo (browser, mobile, api, desktop, unknown)
            os_name: sistema operativo
            os_version: versione OS
            metadata: dict con info aggiuntive

        Returns:
            device_id (fingerprint stesso)
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()
        metadata_json = json.dumps(metadata or {})

        # Controlla se esiste già
        cursor.execute("SELECT id FROM zt_devices WHERE fingerprint = ?", (fingerprint,))
        existing = cursor.fetchone()

        if existing:
            # Aggiorna last_seen
            cursor.execute("""
                UPDATE zt_devices
                SET last_seen = ?, device_type = COALESCE(NULLIF(?, 'unknown'), device_type)
                WHERE fingerprint = ?
            """, (now, device_type, fingerprint))
        else:
            # Crea nuovo device con posture iniziale
            initial_posture = self._calculate_initial_posture(device_type, os_name)
            initial_checks = json.dumps({
                'device_type': device_type,
                'os': os_name,
                'os_version': os_version,
                'first_seen': now,
                'initial_trust': initial_posture
            })

            cursor.execute("""
                INSERT INTO zt_devices
                (id, identity_id, device_type, os, os_version, fingerprint,
                 posture_score, posture_checks, trusted, last_seen, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """, (fingerprint, identity_id, device_type, os_name, os_version,
                  fingerprint, initial_posture, initial_checks, now, metadata_json))

        conn.commit()
        conn.close()

        action = "updated" if existing else "registered"
        logger.info(f"[ZTNA] Device {action}: {fingerprint[:12]}... ({device_type}/{os_name})")
        return fingerprint

    def _calculate_initial_posture(self, device_type: str, os_name: str) -> float:
        """Calcola posture score iniziale basato su device type e OS."""
        score = 50.0  # Base score

        # Bonus per device types più sicuri
        device_bonus = {
            'desktop': 10,
            'mobile': 5,
            'browser': 0,
            'api': -5,
            'unknown': -10
        }
        score += device_bonus.get(device_type, 0)

        # Bonus per OS moderni/conosciuti
        os_lower = os_name.lower() if os_name else ""
        if any(k in os_lower for k in ['windows 11', 'macos', 'linux', 'ubuntu', 'debian']):
            score += 5
        elif any(k in os_lower for k in ['windows 7', 'windows xp', 'windows 8']):
            score -= 15
        elif 'windows' in os_lower:
            score += 0  # neutro per Windows generico

        return max(0.0, min(100.0, score))

    def get_device(self, fingerprint: str) -> Optional[Dict]:
        """Recupera dispositivo per fingerprint."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT d.id, d.identity_id, d.device_type, d.os, d.os_version,
                   d.fingerprint, d.posture_score, d.posture_checks,
                   d.trusted, d.last_seen, d.created_at, d.metadata,
                   i.username
            FROM zt_devices d
            LEFT JOIN zt_identities i ON d.identity_id = i.id
            WHERE d.fingerprint = ?
        """, (fingerprint,))

        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return {
            'id': row[0],
            'identity_id': row[1],
            'device_type': row[2],
            'os': row[3],
            'os_version': row[4],
            'fingerprint': row[5],
            'posture_score': row[6],
            'posture_checks': json.loads(row[7]) if row[7] else {},
            'trusted': bool(row[8]),
            'last_seen': row[9],
            'created_at': row[10],
            'metadata': json.loads(row[11]) if row[11] else {},
            'username': row[12]
        }

    def list_devices(self, identity_id: int = None, trusted_only: bool = False,
                    limit: int = 100) -> List[Dict]:
        """Lista dispositivi, opzionalmente filtrati per identity."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        query = """
            SELECT d.id, d.identity_id, d.device_type, d.os, d.os_version,
                   d.fingerprint, d.posture_score, d.trusted, d.last_seen,
                   i.username
            FROM zt_devices d
            LEFT JOIN zt_identities i ON d.identity_id = i.id
            WHERE 1=1
        """
        params = []

        if identity_id:
            query += " AND d.identity_id = ?"
            params.append(identity_id)

        if trusted_only:
            query += " AND d.trusted = 1"

        query += " ORDER BY d.last_seen DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()

        return [{
            'id': row[0],
            'identity_id': row[1],
            'device_type': row[2],
            'os': row[3],
            'os_version': row[4],
            'fingerprint': row[5],
            'posture_score': row[6],
            'trusted': bool(row[7]),
            'last_seen': row[8],
            'username': row[9]
        } for row in rows]

    def set_device_trusted(self, fingerprint: str, trusted: bool = True) -> bool:
        """Imposta dispositivo come trusted/untrusted."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            UPDATE zt_devices
            SET trusted = ?, posture_score = CASE
                WHEN ? = 1 THEN MIN(100, posture_score + 20)
                ELSE MAX(0, posture_score - 10)
            END
            WHERE fingerprint = ?
        """, (1 if trusted else 0, 1 if trusted else 0, fingerprint))

        updated = cursor.rowcount > 0
        conn.commit()
        conn.close()

        if updated:
            logger.info(f"[ZTNA] Device {fingerprint[:12]}... trusted={trusted}")
        return updated

    def evaluate_device_posture(self, fingerprint: str) -> Dict[str, Any]:
        """Esegue valutazione completa della postura del dispositivo.

        Ritorna dict con:
        - posture_score: score finale (0-100)
        - checks: dict con singoli check
        - recommendation: allow/caution/deny
        """
        device = self.get_device(fingerprint)
        if not device:
            return {
                'posture_score': 30,
                'checks': {'device_registered': False},
                'recommendation': 'caution',
                'reason': 'Dispositivo sconosciuto'
            }

        checks = {}
        score = 50.0  # Base score

        # Check 1: Device trusted?
        if device['trusted']:
            checks['trusted_device'] = {'passed': True, 'impact': +25}
            score += 25
        else:
            checks['trusted_device'] = {'passed': False, 'impact': 0}

        # Check 2: Device type conosciuta?
        known_types = ['desktop', 'mobile', 'browser']
        if device['device_type'] in known_types:
            checks['known_device_type'] = {'passed': True, 'impact': +10}
            score += 10
        else:
            checks['known_device_type'] = {'passed': False, 'impact': -5}
            score -= 5

        # Check 3: OS supportato/moderno?
        os_name = (device.get('os') or '').lower()
        is_modern = any(k in os_name for k in ['windows 11', 'windows 10', 'macos',
                                                'ubuntu', 'debian', 'fedora',
                                                'android 1', 'ios 1'])
        if is_modern:
            checks['modern_os'] = {'passed': True, 'impact': +5}
            score += 5
        elif 'xp' in os_name or 'windows 7' in os_name:
            checks['modern_os'] = {'passed': False, 'impact': -20, 'reason': 'OS obsoleto'}
            score -= 20

        # Check 4: Attività recente?
        if device.get('last_seen'):
            try:
                last_seen = datetime.fromisoformat(device['last_seen'].replace('Z', '+00:00'))
                days_ago = (datetime.now(timezone.utc) - last_seen).days
                if days_ago <= 7:
                    checks['recent_activity'] = {'passed': True, 'impact': +5}
                    score += 5
                elif days_ago > 90:
                    checks['recent_activity'] = {'passed': False, 'impact': -10, 'reason': f'Inattivo da {days_ago}d'}
                    score -= 10
                else:
                    checks['recent_activity'] = {'passed': True, 'impact': 0}
            except:
                checks['recent_activity'] = {'passed': False, 'impact': 0}

        # Normalizza score
        score = max(0.0, min(100.0, score))

        # Determina recommendation
        if score >= 70:
            recommendation = 'allow'
        elif score >= 40:
            recommendation = 'caution'
        else:
            recommendation = 'deny'

        # Aggiorna posture_score nel DB
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE zt_devices
            SET posture_score = ?, posture_checks = ?
            WHERE fingerprint = ?
        """, (score, json.dumps(checks), fingerprint))
        conn.commit()
        conn.close()

        return {
            'posture_score': round(score, 1),
            'checks': checks,
            'recommendation': recommendation,
            'trusted': device['trusted'],
            'device_type': device['device_type']
        }


    # ═══════════════════════════════════════════════════════════════
    # CLEANUP & MAINTENANCE (FASE 1 FIX)
    # ═══════════════════════════════════════════════════════════════

    def cleanup_expired_sessions(self, max_idle_hours: int = 8) -> Dict[str, Any]:
        """Termina sessioni scadute o inattive da troppo tempo.

        Ritorna dict con contatori delle sessioni terminate per motivo.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc)
        cutoff_idle = (now - timedelta(hours=max_idle_hours)).isoformat()

        results = {
            'expired': 0,
            'idle': 0,
            'total_terminated': 0,
            'session_ids': []
        }

        # 1. Sessioni con expires_at nel passato
        cursor.execute("""
            SELECT id, username, ip_address FROM zt_sessions
            WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at < ?
        """, (now.isoformat(),))
        expired_rows = cursor.fetchall()

        for row in expired_rows:
            session_id, username, ip = row
            self._terminate_session_internal(cursor, session_id, 'expired', 'Session expired automatically')
            results['expired'] += 1
            results['session_ids'].append(session_id)

        # 2. Sessioni inattive da > max_idle_hours
        cursor.execute("""
            SELECT id, username, ip_address FROM zt_sessions
            WHERE status = 'ACTIVE'
              AND (last_activity IS NULL OR last_activity < ?)
              AND (expires_at IS NULL OR expires_at > ?)
        """, (cutoff_idle, now.isoformat()))
        idle_rows = cursor.fetchall()

        for row in idle_rows:
            session_id, username, ip = row
            self._terminate_session_internal(cursor, session_id, 'idle_timeout', f'Idle > {max_idle_hours}h')
            results['idle'] += 1
            results['session_ids'].append(session_id)

        results['total_terminated'] = results['expired'] + results['idle']
        conn.commit()
        conn.close()

        if results['total_terminated'] > 0:
            print(f"🧹 ZTNA Cleanup: terminated {results['total_terminated']} sessions "
                  f"({results['expired']} expired, {results['idle']} idle)")

        return results

    def _terminate_session_internal(self, cursor, session_id: str, reason: str, description: str):
        """Termina sessione internamente (senza ricorsione)"""
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_sessions
            SET status = 'TERMINATED', terminated_at = ?, termination_reason = ?
            WHERE id = ?
        """, (now, reason, session_id))

        # Crea alert per la terminazione
        cursor.execute("SELECT username, ip_address FROM zt_sessions WHERE id = ?", (session_id,))
        row = cursor.fetchone()
        if row:
            username, ip = row
            cursor.execute("""
                INSERT INTO zt_alerts (alert_type, severity, session_id, ip_address, title, description, action_taken, created_at)
                VALUES ('auto_terminate', 'INFO', ?, ?, ?, ?, ?, ?)
            """, (session_id, ip, f'Session auto-terminated: {reason}',
                  description, 'terminated', now))

    def notify_ip_banned(self, ip: str, reason: str, source: str = 'ban_manager') -> Dict[str, Any]:
        """Hook chiamato quando un IP viene bannato dal SOC.

        Termina tutte le sessioni attive di quell'IP e crea alert.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now(timezone.utc).isoformat()

        # Trova sessioni attive con quell'IP
        cursor.execute("""
            SELECT id, username FROM zt_sessions
            WHERE status = 'ACTIVE' AND ip_address = ?
        """, (ip,))
        active_sessions = cursor.fetchall()

        terminated = []
        for session_id, username in active_sessions:
            cursor.execute("""
                UPDATE zt_sessions
                SET status = 'TERMINATED', terminated_at = ?, termination_reason = ?
                WHERE id = ?
            """, (now, f'ip_banned:{source}', session_id))

            cursor.execute("""
                INSERT INTO zt_alerts (alert_type, severity, session_id, ip_address, title, description, action_taken, created_at)
                VALUES ('ip_banned', 'WARNING', ?, ?, ?, ?, ?, ?)
            """, (session_id, ip,
                  f'IP banned: {reason[:50]}',
                  f'Session terminated because IP was banned by {source}',
                  'terminated', now))
            terminated.append({'session_id': session_id, 'username': username})

        # Crea alert generale anche se non ci sono sessioni attive
        cursor.execute("""
            INSERT INTO zt_alerts (alert_type, severity, ip_address, title, description, action_taken, created_at)
            VALUES ('ip_banned_event', 'INFO', ?, ?, ?, ?, ?)
        """, (ip, f'IP banned by SOC: {reason[:100]}',
              f'Source: {source}. Active sessions terminated: {len(terminated)}',
              'logged', now))

        conn.commit()
        conn.close()

        return {
            'ip': ip,
            'sessions_terminated': len(terminated),
            'terminated': terminated
        }

    def get_statistics(self, hours: int = 24) -> Dict[str, Any]:
        """Ritorna statistiche ZTNA"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

        # Sessioni attive
        cursor.execute("SELECT COUNT(*) FROM zt_sessions WHERE status = 'ACTIVE'")
        active_sessions = cursor.fetchone()[0]

        # Sessioni terminate nelle ultime ore
        cursor.execute("SELECT COUNT(*) FROM zt_sessions WHERE status = 'TERMINATED' AND terminated_at >= ?", (cutoff,))
        terminated_sessions = cursor.fetchone()[0]

        # Risk score medio
        cursor.execute("SELECT AVG(risk_score) FROM zt_sessions WHERE status = 'ACTIVE'")
        avg_risk = cursor.fetchone()[0] or 0

        # Alert recenti
        cursor.execute("SELECT COUNT(*) FROM zt_alerts WHERE created_at >= ?", (cutoff,))
        alert_count = cursor.fetchone()[0]

        # Alert per severity
        cursor.execute("""
            SELECT severity, COUNT(*) FROM zt_alerts 
            WHERE created_at >= ? GROUP BY severity
        """, (cutoff,))
        alerts_by_severity = dict(cursor.fetchall())

        # Identità bloccate
        cursor.execute("SELECT COUNT(*) FROM zt_identities WHERE blocked = 1")
        blocked_identities = cursor.fetchone()[0]

        # Top paesi
        cursor.execute("""
            SELECT country, COUNT(*) FROM zt_sessions 
            WHERE created_at >= ? AND country != ''
            GROUP BY country ORDER BY COUNT(*) DESC LIMIT 10
        """, (cutoff,))
        top_countries = [{'country': row[0], 'count': row[1]} for row in cursor.fetchall()]

        # MFA Statistics (FASE 6)
        # ═══════════════════════════════════════════════════════════════
        
        # Utenti con MFA abilitato
        cursor.execute("SELECT COUNT(*) FROM zt_mfa_secrets WHERE enabled = 1")
        mfa_enabled_users = cursor.fetchone()[0]
        
        # Sessioni in stato mfa_required (pending)
        cursor.execute("SELECT COUNT(*) FROM zt_sessions WHERE access_level = 'mfa_required' AND status = 'ACTIVE'")
        mfa_pending_sessions = cursor.fetchone()[0]
        
        # Challenge MFA creati nelle ultime ore
        cursor.execute("""
            SELECT COUNT(*) FROM zt_mfa_challenges 
            WHERE created_at >= ?
        """, (cutoff,))
        mfa_challenges_24h = cursor.fetchone()[0]
        
        # Challenge MFA verificati con successo
        cursor.execute("""
            SELECT COUNT(*) FROM zt_mfa_challenges 
            WHERE verified = 1 AND created_at >= ?
        """, (cutoff,))
        mfa_verified_24h = cursor.fetchone()[0]
        
        # Challenge MFA falliti (scaduti o tentativi esauriti)
        cursor.execute("""
            SELECT COUNT(*) FROM zt_mfa_challenges 
            WHERE verified = 0 AND attempts >= 5 AND created_at >= ?
        """, (cutoff,))
        mfa_failed_24h = cursor.fetchone()[0]
        
        conn.close()

        # ═══════════════════════════════════════════════════════════════
        return {
            'active_sessions': active_sessions,
            'terminated_sessions': terminated_sessions,
            'avg_risk_score': round(avg_risk, 1),
            'alert_count': alert_count,
            'alerts_by_severity': alerts_by_severity,
            'blocked_identities': blocked_identities,
            'top_countries': top_countries,
            # MFA Statistics (FASE 6)
            'mfa_enabled_users': mfa_enabled_users,
            'mfa_pending_sessions': mfa_pending_sessions,
            'mfa_challenges_24h': mfa_challenges_24h,
            'mfa_verified_24h': mfa_verified_24h,
            'mfa_failed_24h': mfa_failed_24h,
            'mfa_success_rate': round((mfa_verified_24h / mfa_challenges_24h * 100) if mfa_challenges_24h > 0 else 0, 1),
            'time_window_hours': hours
        }


# Singleton
_zt_engine = None

def get_zt_engine():
    """Ritorna istanza singleton del Zero Trust engine"""
    global _zt_engine
    if _zt_engine is None:
        _zt_engine = ZeroTrustEngine()
    return _zt_engine


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    
    engine = get_zt_engine()

    print("🔐 Zero Trust Engine - Test")
    print("=" * 60)

    # Test creazione identità
    print("\n👤 Test creazione identità...")
    user_id = engine.create_or_update_identity(
        username='test_user',
        display_name='Test User',
        roles=['admin', 'user'],
        groups=['security']
    )
    print(f"   Identity ID: {user_id}")

    # Test creazione sessione
    print("\n🔑 Test creazione sessione...")
    session_id = engine.create_session(
        username='test_user',
        ip_address='192.168.1.100',
        country='IT',
        asn='AS12345',
        access_level='admin'
    )
    print(f"   Session ID: {session_id}")

    # Test valutazione rischio
    print("\n⚖️  Test valutazione rischio...")
    risk_result = engine.evaluate_risk(session_id)
    print(f"   Risk Score: {risk_result['risk_score']}")
    print(f"   Recommendation: {risk_result['recommendation']}")
    print(f"   Risk Factors: {len(risk_result['risk_factors'])}")

    # Test sessioni attive
    print("\n📋 Test sessioni attive...")
    sessions = engine.get_active_sessions()
    print(f"   Sessioni attive: {len(sessions)}")
    for s in sessions[:3]:
        print(f"     • {s['username']} @ {s['ip_address']} (risk: {s['risk_score']})")

    # Test alert recenti
    print("\n🚨 Test alert recenti...")
    alerts = engine.get_recent_alerts()
    print(f"   Alert: {len(alerts)}")

    # Test statistiche
    print("\n📊 Statistiche ZTNA:")
    stats = engine.get_statistics()
    print(f"   Active sessions: {stats['active_sessions']}")
    print(f"   Avg risk: {stats['avg_risk_score']}")
    print(f"   Alerts (24h): {stats['alert_count']}")

    print("\n✅ Test completato con successo")
