"""
Compliance & Audit Engine - FASE 26 (Step 1)

Gestisce audit trail strutturato con:
- Import log legacy (soar_audit.jsonl + xdr_audit.log)
- Tabella audit_events normalizzata
- Query e filtri avanzati
- Statistiche aggregate
"""

import json
import sqlite3
import logging
import re
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger("compliance_engine")

DB_PATH = "/opt/nanobot/data/compliance.db"
SOAR_AUDIT_LOG = "/opt/nanobot/logs/soar_audit.jsonl"
XDR_AUDIT_LOG = "/opt/nanobot/logs/xdr_audit.log"


class ComplianceEngine:
    """Engine per gestione compliance e audit trail"""

    def __init__(self):
        self.db_path = DB_PATH
        self._init_db()

    def _init_db(self):
        """Inizializza database con tabelle necessarie"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Tabella audit_events (normalizzata da log legacy)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                user TEXT,
                status TEXT,
                detail TEXT,
                playbook_id TEXT,
                triggered_by TEXT,
                raw_data TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabella compliance_controls (mapping framework)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS compliance_controls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                framework TEXT NOT NULL,
                control_id TEXT NOT NULL,
                control_name TEXT NOT NULL,
                description TEXT,
                status TEXT DEFAULT 'NOT_ASSESSED',
                last_assessed TEXT,
                evidence TEXT,
                notes TEXT
            )
        """)

        # Tabella policy_rules (policy configurabili)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS policy_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                rule_type TEXT NOT NULL,
                threshold INTEGER,
                time_window_hours INTEGER,
                severity TEXT DEFAULT 'MEDIUM',
                enabled INTEGER DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabella policy_violations (violazioni rilevate)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS policy_violations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                policy_id INTEGER,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                context TEXT,
                status TEXT DEFAULT 'OPEN',
                FOREIGN KEY (policy_id) REFERENCES policy_rules(id)
            )
        """)

        # Tabella compliance_reports (report generati)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS compliance_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                framework TEXT NOT NULL,
                report_type TEXT NOT NULL,
                generated_at TEXT NOT NULL,
                score REAL,
                controls_total INTEGER,
                controls_pass INTEGER,
                controls_fail INTEGER,
                violations_count INTEGER,
                report_data TEXT
            )
        """)

        # Indici per performance
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp 
            ON audit_events(timestamp)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_action 
            ON audit_events(action)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_status 
            ON audit_events(status)
        """)

        conn.commit()
        conn.close()
        logger.info("[COMPLIANCE] Database inizializzato")

    def import_legacy_logs(self) -> Dict[str, int]:
        """
        Importa log legacy (soar_audit.jsonl + xdr_audit.log) nella tabella audit_events.
        
        Returns:
            dict con conteggi importati
        """
        imported = {
            'soar_audit': 0,
            'xdr_audit': 0,
            'errors': 0
        }

        # Import soar_audit.jsonl
        try:
            imported['soar_audit'] = self._import_soar_audit()
        except Exception as e:
            logger.error(f"[COMPLIANCE] Errore import soar_audit: {e}")
            imported['errors'] += 1

        # Import xdr_audit.log
        try:
            imported['xdr_audit'] = self._import_xdr_audit()
        except Exception as e:
            logger.error(f"[COMPLIANCE] Errore import xdr_audit: {e}")
            imported['errors'] += 1

        logger.info(f"[COMPLIANCE] Import completato: {imported}")
        return imported

    def _import_soar_audit(self) -> int:
        """Importa soar_audit.jsonl"""
        if not Path(SOAR_AUDIT_LOG).exists():
            logger.warning(f"[COMPLIANCE] File non trovato: {SOAR_AUDIT_LOG}")
            return 0

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        count = 0

        with open(SOAR_AUDIT_LOG, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line.strip())
                    
                    # Verifica se già importato
                    cursor.execute("""
                        SELECT id FROM audit_events 
                        WHERE timestamp = ? AND action = ? AND target = ?
                    """, (event['timestamp'], event['action'], event.get('target', '')))
                    
                    if cursor.fetchone():
                        continue  # Già importato

                    # Inserisci evento
                    cursor.execute("""
                        INSERT INTO audit_events 
                        (timestamp, event_type, action, target, status, detail, 
                         playbook_id, triggered_by, raw_data)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        event['timestamp'],
                        'SOAR',
                        event['action'],
                        event.get('target', ''),
                        'SUCCESS',
                        event.get('result', ''),
                        event.get('playbook_id', ''),
                        event.get('triggered_by', ''),
                        json.dumps(event)
                    ))
                    count += 1

                except (json.JSONDecodeError, KeyError) as e:
                    logger.debug(f"[COMPLIANCE] Errore parsing riga: {e}")
                    continue

        conn.commit()
        conn.close()
        return count

    def _import_xdr_audit(self) -> int:
        """Importa xdr_audit.log"""
        if not Path(XDR_AUDIT_LOG).exists():
            logger.warning(f"[COMPLIANCE] File non trovato: {XDR_AUDIT_LOG}")
            return 0

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        count = 0

        # Pattern: [TIMESTAMP] AUTH: USER | ACTION: ACTION | TARGET: TARGET | TOKEN: TOKEN | STATUS: STATUS | DETAIL: DETAIL
        pattern = r'\[(.*?)\] AUTH: (.*?) \| ACTION: (.*?) \| TARGET: (.*?) \| TOKEN: (.*?) \| STATUS: (.*?) \| DETAIL: (.*?)(?:\n|$)'

        with open(XDR_AUDIT_LOG, 'r') as f:
            content = f.read()
            matches = re.findall(pattern, content, re.MULTILINE | re.DOTALL)

            for match in matches:
                timestamp, user, action, target, token, status, detail = match

                # Converti timestamp
                try:
                    dt = datetime.strptime(timestamp, '%Y-%m-%d %H:%M:%S')
                    timestamp_iso = dt.isoformat()
                except ValueError:
                    timestamp_iso = timestamp

                # Verifica se già importato
                cursor.execute("""
                    SELECT id FROM audit_events 
                    WHERE timestamp = ? AND action = ? AND target = ?
                """, (timestamp_iso, action, target))

                if cursor.fetchone():
                    continue  # Già importato

                # Inserisci evento
                cursor.execute("""
                    INSERT INTO audit_events 
                    (timestamp, event_type, action, target, user, status, detail, raw_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    timestamp_iso,
                    'XDR',
                    action,
                    target,
                    user,
                    status,
                    detail.strip(),
                    json.dumps({
                        'timestamp': timestamp,
                        'user': user,
                        'action': action,
                        'target': target,
                        'token': token,
                        'status': status,
                        'detail': detail.strip()
                    })
                ))
                count += 1

        conn.commit()
        conn.close()
        return count

    def add_audit_event(self, event_type: str, action: str, target: str = '',
                       user: str = '', status: str = 'SUCCESS', detail: str = '',
                       playbook_id: str = '', triggered_by: str = 'MANUAL') -> int:
        """
        Aggiunge un evento audit manualmente.
        
        Returns:
            id evento inserito
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        timestamp = datetime.now().isoformat()

        cursor.execute("""
            INSERT INTO audit_events 
            (timestamp, event_type, action, target, user, status, detail, 
             playbook_id, triggered_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (timestamp, event_type, action, target, user, status, detail,
              playbook_id, triggered_by))

        event_id = cursor.lastrowid
        conn.commit()
        conn.close()

        logger.info(f"[COMPLIANCE] Evento audit aggiunto: {event_type}/{action} -> {target}")
        return event_id

    def get_audit_events(self, hours: int = 24, action: str = None,
                        status: str = None, target: str = None,
                        limit: int = 1000) -> List[Dict]:
        """
        Recupera eventi audit con filtri opzionali.
        
        Args:
            hours: finestra temporale (default 24h)
            action: filtro per azione (es. 'block_ip')
            status: filtro per status (es. 'SUCCESS')
            target: filtro per target (es. IP specifico)
            limit: max risultati
            
        Returns:
            lista eventi audit
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Calcola timestamp cutoff
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()

        # Costruisci query con filtri
        query = "SELECT * FROM audit_events WHERE timestamp >= ?"
        params = [cutoff]

        if action:
            query += " AND action = ?"
            params.append(action)

        if status:
            query += " AND status = ?"
            params.append(status)

        if target:
            query += " AND target LIKE ?"
            params.append(f"%{target}%")

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        rows = cursor.fetchall()

        # Converti in dict
        events = []
        for row in rows:
            events.append({
                'id': row[0],
                'timestamp': row[1],
                'event_type': row[2],
                'action': row[3],
                'target': row[4],
                'user': row[5],
                'status': row[6],
                'detail': row[7],
                'playbook_id': row[8],
                'triggered_by': row[9],
                'raw_data': row[10],
                'created_at': row[11]
            })

        conn.close()
        return events

    def get_audit_stats(self, hours: int = 24) -> Dict[str, Any]:
        """
        Calcola statistiche aggregate sugli eventi audit.
        
        Returns:
            dict con statistiche
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()

        # Totale eventi
        cursor.execute("""
            SELECT COUNT(*) FROM audit_events WHERE timestamp >= ?
        """, (cutoff,))
        total_events = cursor.fetchone()[0]

        # Per event_type
        cursor.execute("""
            SELECT event_type, COUNT(*) FROM audit_events 
            WHERE timestamp >= ?
            GROUP BY event_type
        """, (cutoff,))
        by_type = dict(cursor.fetchall())

        # Per action
        cursor.execute("""
            SELECT action, COUNT(*) FROM audit_events 
            WHERE timestamp >= ?
            GROUP BY action
            ORDER BY COUNT(*) DESC
        """, (cutoff,))
        by_action = dict(cursor.fetchall())

        # Per status
        cursor.execute("""
            SELECT status, COUNT(*) FROM audit_events 
            WHERE timestamp >= ?
            GROUP BY status
        """, (cutoff,))
        by_status = dict(cursor.fetchall())

        # Top 10 target più frequenti
        cursor.execute("""
            SELECT target, COUNT(*) as count FROM audit_events 
            WHERE timestamp >= ? AND target != ''
            GROUP BY target
            ORDER BY count DESC
            LIMIT 10
        """, (cutoff,))
        top_targets = [{'target': row[0], 'count': row[1]} for row in cursor.fetchall()]

        # Auto vs Manual
        cursor.execute("""
            SELECT triggered_by, COUNT(*) FROM audit_events 
            WHERE timestamp >= ?
            GROUP BY triggered_by
        """, (cutoff,))
        by_trigger = dict(cursor.fetchall())

        conn.close()

        return {
            'total_events': total_events,
            'by_type': by_type,
            'by_action': by_action,
            'by_status': by_status,
            'top_targets': top_targets,
            'by_trigger': by_trigger,
            'time_window_hours': hours
        }




    # ═══════════════════════════════════════════════════════════════
    # FASE 26 Step 2: Compliance Frameworks
    # ═══════════════════════════════════════════════════════════════
    
    def init_compliance_controls(self):
        """Inizializza controlli compliance per tutti i framework"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Definizione controlli per framework
        controls = {
            'GDPR': [
                ('ART_32', 'Security of processing', 'Misure tecniche e organizzative adeguate'),
                ('ART_33', 'Breach notification', 'Notifica violazioni entro 72h'),
                ('ART_35', 'Data protection impact assessment', 'Valutazione impatto protezione dati'),
                ('ART_30', 'Records of processing activities', 'Registro attività trattamento'),
            ],
            'ISO27001': [
                ('A.12.4', 'Logging and monitoring', 'Registrazione e monitoraggio eventi'),
                ('A.16.1', 'Information security incident management', 'Gestione incidenti sicurezza'),
                ('A.9.2', 'User access management', 'Gestione accessi utenti'),
                ('A.12.6', 'Technical vulnerability management', 'Gestione vulnerabilità tecniche'),
            ],
            'PCI-DSS': [
                ('REQ_10', 'Track and monitor access', 'Tracciamento e monitoraggio accessi'),
                ('REQ_11', 'Regularly test security systems', 'Test regolari sistemi sicurezza'),
                ('REQ_12', 'Information security policy', 'Policy sicurezza informazioni'),
                ('REQ_6', 'Develop secure systems', 'Sviluppo sistemi sicuri'),
            ],
            'SOC2': [
                ('CC6.1', 'Logical and physical access controls', 'Controlli accesso logico e fisico'),
                ('CC7.2', 'System monitoring', 'Monitoraggio sistemi'),
                ('CC8.1', 'Change management', 'Gestione cambiamenti'),
                ('CC9.1', 'Risk mitigation', 'Mitigazione rischi'),
            ]
        }
        
        count = 0
        for framework, framework_controls in controls.items():
            for control_id, control_name, description in framework_controls:
                # Verifica se già esiste
                cursor.execute("""
                    SELECT id FROM compliance_controls 
                    WHERE framework = ? AND control_id = ?
                """, (framework, control_id))
                
                if not cursor.fetchone():
                    cursor.execute("""
                        INSERT INTO compliance_controls 
                        (framework, control_id, control_name, description, status)
                        VALUES (?, ?, ?, ?, 'NOT_ASSESSED')
                    """, (framework, control_id, control_name, description))
                    count += 1
        
        conn.commit()
        conn.close()
        logger.info(f"[COMPLIANCE] Inizializzati {count} controlli compliance")
        return count
    
    def assess_compliance(self, hours: int = 24) -> Dict[str, Dict]:
        """
        Valuta compliance per tutti i framework basandosi su eventi audit.
        
        Returns:
            dict con score e dettagli per framework
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Recupera tutti i controlli
        cursor.execute("""
            SELECT id, framework, control_id, control_name, description
            FROM compliance_controls
        """)
        controls = cursor.fetchall()
        
        results = {}
        now = datetime.now().isoformat()
        
        for control in controls:
            control_id, framework, ctrl_id, control_name, description = control
            
            # Valuta controllo
            status, evidence = self._assess_control(ctrl_id, framework, hours)
            
            # Aggiorna DB
            cursor.execute("""
                UPDATE compliance_controls
                SET status = ?, last_assessed = ?, evidence = ?
                WHERE id = ?
            """, (status, now, evidence, control_id))
            
            # Aggiungi a risultati
            if framework not in results:
                results[framework] = {
                    'controls': [],
                    'total': 0,
                    'pass': 0,
                    'fail': 0,
                    'warning': 0,
                    'score': 0.0
                }
            
            results[framework]['controls'].append({
                'control_id': ctrl_id,
                'control_name': control_name,
                'status': status,
                'evidence': evidence
            })
            results[framework]['total'] += 1
            
            if status == 'PASS':
                results[framework]['pass'] += 1
            elif status == 'FAIL':
                results[framework]['fail'] += 1
            elif status == 'WARNING':
                results[framework]['warning'] += 1
        
        # Calcola score per framework
        for framework, data in results.items():
            if data['total'] > 0:
                # Score = (pass + 0.5*warning) / total * 100
                score = ((data['pass'] + data['warning'] * 0.5) / data['total']) * 100
                results[framework]['score'] = round(score, 1)
        
        conn.commit()
        conn.close()
        
        logger.info(f"[COMPLIANCE] Assessment completato: {results}")
        return results
    
    def _assess_control(self, control_id: str, framework: str, hours: int) -> tuple:
        """
        Valuta un singolo controllo compliance.
        
        Returns:
            (status, evidence) dove status è PASS/WARNING/FAIL
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        # Logica assessment per controllo specifico
        if framework == 'ISO27001' and control_id == 'A.12.4':
            # Logging and monitoring: verifica presenza eventi audit
            cursor.execute("""
                SELECT COUNT(*) FROM audit_events WHERE timestamp >= ?
            """, (cutoff,))
            count = cursor.fetchone()[0]
            
            if count >= 10:
                status = 'PASS'
                evidence = f"{count} eventi audit nelle ultime {hours}h"
            elif count >= 1:
                status = 'WARNING'
                evidence = f"Solo {count} eventi audit nelle ultime {hours}h (raccomandato: >=10)"
            else:
                status = 'FAIL'
                evidence = f"Nessun evento audit nelle ultime {hours}h"
        
        elif framework == 'PCI-DSS' and control_id == 'REQ_10':
            # Track and monitor access: verifica azioni block_ip/isolate
            cursor.execute("""
                SELECT COUNT(*) FROM audit_events 
                WHERE timestamp >= ? AND action IN ('block_ip', 'isolate', 'escalate')
            """, (cutoff,))
            count = cursor.fetchone()[0]
            
            if count >= 5:
                status = 'PASS'
                evidence = f"{count} azioni di sicurezza tracciate"
            elif count >= 1:
                status = 'WARNING'
                evidence = f"Solo {count} azioni di sicurezza tracciate (raccomandato: >=5)"
            else:
                status = 'FAIL'
                evidence = "Nessuna azione di sicurezza tracciata"
        
        elif framework == 'SOC2' and control_id == 'CC7.2':
            # System monitoring: verifica eventi con status SUCCESS
            cursor.execute("""
                SELECT COUNT(*) FROM audit_events 
                WHERE timestamp >= ? AND status = 'SUCCESS'
            """, (cutoff,))
            success_count = cursor.fetchone()[0]
            
            cursor.execute("""
                SELECT COUNT(*) FROM audit_events 
                WHERE timestamp >= ? AND status = 'FAILED'
            """, (cutoff,))
            fail_count = cursor.fetchone()[0]
            
            total = success_count + fail_count
            if total == 0:
                status = 'FAIL'
                evidence = "Nessun evento audit"
            else:
                success_rate = (success_count / total) * 100
                if success_rate >= 90:
                    status = 'PASS'
                    evidence = f"Success rate: {success_rate:.1f}% ({success_count}/{total})"
                elif success_rate >= 70:
                    status = 'WARNING'
                    evidence = f"Success rate: {success_rate:.1f}% (raccomandato: >=90%)"
                else:
                    status = 'FAIL'
                    evidence = f"Success rate basso: {success_rate:.1f}%"
        
        else:
            # Default: controllo non ancora implementato
            status = 'WARNING'
            evidence = "Assessment automatico non ancora implementato per questo controllo"
        
        conn.close()
        return (status, evidence)
    
    def get_compliance_summary(self) -> Dict[str, Any]:
        """
        Ritorna summary compliance per tutti i framework.
        
        Returns:
            dict con score e dettagli per framework
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Recupera statistiche per framework
        cursor.execute("""
            SELECT framework, 
                   COUNT(*) as total,
                   SUM(CASE WHEN status = 'PASS' THEN 1 ELSE 0 END) as pass_count,
                   SUM(CASE WHEN status = 'FAIL' THEN 1 ELSE 0 END) as fail_count,
                   SUM(CASE WHEN status = 'WARNING' THEN 1 ELSE 0 END) as warning_count
            FROM compliance_controls
            GROUP BY framework
        """)
        
        frameworks = {}
        for row in cursor.fetchall():
            framework, total, pass_count, fail_count, warning_count = row
            score = ((pass_count + warning_count * 0.5) / total * 100) if total > 0 else 0
            
            frameworks[framework] = {
                'total': total,
                'pass': pass_count,
                'fail': fail_count,
                'warning': warning_count,
                'score': round(score, 1)
            }
        
        # Totale violazioni policy
        cursor.execute("""
            SELECT COUNT(*) FROM policy_violations WHERE status = 'OPEN'
        """)
        open_violations = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'frameworks': frameworks,
            'open_violations': open_violations,
            'last_assessment': datetime.now().isoformat()
        }




    # ═══════════════════════════════════════════════════════════════
    # FASE 26 Step 4: Policy Enforcement
    # ═══════════════════════════════════════════════════════════════
    
    def init_default_policies(self) -> int:
        """Inizializza policy di default"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        default_policies = [
            {
                'name': 'max_block_ip_per_hour',
                'description': 'Max 5 azioni block_ip per ora',
                'rule_type': 'action_threshold',
                'threshold': 5,
                'time_window_hours': 1,
                'severity': 'MEDIUM'
            },
            {
                'name': 'max_failed_actions',
                'description': 'Max 3 azioni FAILED consecutive',
                'rule_type': 'consecutive_failures',
                'threshold': 3,
                'time_window_hours': 1,
                'severity': 'HIGH'
            },
            {
                'name': 'manual_override_limit',
                'description': 'Max 10 override manuali (MANUAL trigger) per ora',
                'rule_type': 'trigger_threshold',
                'threshold': 10,
                'time_window_hours': 1,
                'severity': 'LOW'
            },
            {
                'name': 'critical_action_success_rate',
                'description': 'Success rate >= 80% per azioni critiche (block_ip, isolate)',
                'rule_type': 'success_rate',
                'threshold': 80,
                'time_window_hours': 24,
                'severity': 'CRITICAL'
            }
        ]
        
        count = 0
        for policy in default_policies:
            cursor.execute("""
                SELECT id FROM policy_rules WHERE name = ?
            """, (policy['name'],))
            
            if not cursor.fetchone():
                cursor.execute("""
                    INSERT INTO policy_rules 
                    (name, description, rule_type, threshold, time_window_hours, severity)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    policy['name'],
                    policy['description'],
                    policy['rule_type'],
                    policy['threshold'],
                    policy['time_window_hours'],
                    policy['severity']
                ))
                count += 1
        
        conn.commit()
        conn.close()
        logger.info(f"[COMPLIANCE] Inizializzate {count} policy di default")
        return count
    
    def check_policy_violations(self, hours: int = 24) -> List[Dict]:
        """
        Controlla violazioni policy analizzando eventi audit recenti.
        
        Returns:
            lista violazioni rilevate
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Recupera policy attive
        cursor.execute("""
            SELECT id, name, description, rule_type, threshold, time_window_hours, severity
            FROM policy_rules
            WHERE enabled = 1
        """)
        
        policies = cursor.fetchall()
        violations = []
        
        for policy in policies:
            policy_id, name, description, rule_type, threshold, time_window, severity = policy
            
            # Analizza in base al tipo di regola
            violation = self._check_single_policy(
                policy_id, name, description, rule_type, 
                threshold, time_window, severity, hours
            )
            
            if violation:
                violations.append(violation)
                
                # Salva violazione in DB
                cursor.execute("""
                    INSERT INTO policy_violations 
                    (policy_id, timestamp, severity, description, context, status)
                    VALUES (?, ?, ?, ?, ?, 'OPEN')
                """, (
                    policy_id,
                    datetime.now().isoformat(),
                    severity,
                    violation['description'],
                    json.dumps(violation['context'])
                ))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[COMPLIANCE] Rilevate {len(violations)} violazioni policy")
        return violations
    
    def _check_single_policy(self, policy_id: int, name: str, description: str,
                            rule_type: str, threshold: int, time_window: int,
                            severity: str, hours: int) -> Optional[Dict]:
        """Controlla una singola policy"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(hours=time_window)).isoformat()
        
        violation = None
        
        if rule_type == 'action_threshold':
            # Max azioni per tipo in time window
            cursor.execute("""
                SELECT action, COUNT(*) as count FROM audit_events
                WHERE timestamp >= ?
                GROUP BY action
                HAVING count > ?
            """, (cutoff, threshold))
            
            for row in cursor.fetchall():
                action, count = row
                violation = {
                    'description': f"Policy '{name}' violata: {count} azioni '{action}' nelle ultime {time_window}h (max: {threshold})",
                    'context': {
                        'action': action,
                        'count': count,
                        'threshold': threshold,
                        'time_window': time_window
                    }
                }
                break  # Prima violazione trovata
        
        elif rule_type == 'consecutive_failures':
            # Max azioni FAILED consecutive
            cursor.execute("""
                SELECT status FROM audit_events
                WHERE timestamp >= ?
                ORDER BY timestamp DESC
                LIMIT 100
            """, (cutoff,))
            
            statuses = [row[0] for row in cursor.fetchall()]
            consecutive_fails = 0
            max_consecutive = 0
            
            for status in statuses:
                if status == 'FAILED':
                    consecutive_fails += 1
                    max_consecutive = max(max_consecutive, consecutive_fails)
                else:
                    consecutive_fails = 0
            
            if max_consecutive >= threshold:
                violation = {
                    'description': f"Policy '{name}' violata: {max_consecutive} azioni FAILED consecutive (max: {threshold})",
                    'context': {
                        'consecutive_failures': max_consecutive,
                        'threshold': threshold
                    }
                }
        
        elif rule_type == 'trigger_threshold':
            # Max trigger per tipo (MANUAL/AUTO)
            cursor.execute("""
                SELECT triggered_by, COUNT(*) as count FROM audit_events
                WHERE timestamp >= ? AND triggered_by != ''
                GROUP BY triggered_by
                HAVING count > ?
            """, (cutoff, threshold))
            
            for row in cursor.fetchall():
                trigger, count = row
                violation = {
                    'description': f"Policy '{name}' violata: {count} eventi trigger '{trigger}' nelle ultime {time_window}h (max: {threshold})",
                    'context': {
                        'trigger': trigger,
                        'count': count,
                        'threshold': threshold,
                        'time_window': time_window
                    }
                }
                break
        
        elif rule_type == 'success_rate':
            # Success rate per azioni specifiche
            cursor.execute("""
                SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) as success
                FROM audit_events
                WHERE timestamp >= ? AND action IN ('block_ip', 'isolate', 'escalate')
            """, (cutoff,))
            
            row = cursor.fetchone()
            total, success = row
            
            if total >= 5:  # Minimo 5 eventi per calcolo significativo
                success_rate = (success / total * 100) if total > 0 else 0
                if success_rate < threshold:
                    violation = {
                        'description': f"Policy '{name}' violata: success rate {success_rate:.1f}% per azioni critiche (min: {threshold}%)",
                        'context': {
                            'success_rate': round(success_rate, 1),
                            'total': total,
                            'success': success,
                            'threshold': threshold
                        }
                    }
        
        conn.close()
        return violation
    
    def get_policy_violations(self, status: str = 'OPEN', limit: int = 50) -> List[Dict]:
        """Recupera violazioni policy"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT v.id, v.timestamp, v.severity, v.description, v.context, v.status,
                   r.name as policy_name, r.description as policy_description
            FROM policy_violations v
            LEFT JOIN policy_rules r ON v.policy_id = r.id
            WHERE v.status = ?
            ORDER BY v.timestamp DESC
            LIMIT ?
        """, (status, limit))
        
        violations = []
        for row in cursor.fetchall():
            violations.append({
                'id': row[0],
                'timestamp': row[1],
                'severity': row[2],
                'description': row[3],
                'context': json.loads(row[4]) if row[4] else {},
                'status': row[5],
                'policy_name': row[6] or 'Unknown',
                'policy_description': row[7] or 'N/A'
            })
        
        conn.close()
        return violations
    
    def resolve_violation(self, violation_id: int, resolution_notes: str = '') -> bool:
        """Risolvi una violazione policy"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE policy_violations
            SET status = 'RESOLVED', notes = ?
            WHERE id = ?
        """, (resolution_notes, violation_id))
        
        updated = cursor.rowcount > 0
        conn.commit()
        conn.close()
        
        if updated:
            logger.info(f"[COMPLIANCE] Violazione {violation_id} risolta")
        
        return updated
    
    def send_violation_alert(self, violation: Dict) -> bool:
        """Invia alert Telegram per violazioni CRITICAL"""
        if violation['severity'] != 'CRITICAL':
            return False
        
        try:
            import subprocess
            
            message = (
                f"🚨 VIOLAZIONE POLICY CRITICAL\n\n"
                f"Policy: {violation['policy_name']}\n"
                f"Descrizione: {violation['description']}\n"
                f"Timestamp: {violation['timestamp']}\n"
                f"Severity: {violation['severity']}"
            )
            
            # Usa nanobot telegram notifier se disponibile
            subprocess.run([
                'python3', '-c',
                f"from modules.telegram_notifier import send_telegram; send_telegram('{message}')"
            ], timeout=10, capture_output=True)
            
            logger.info(f"[COMPLIANCE] Alert Telegram inviato per violazione CRITICAL")
            return True
            
        except Exception as e:
            logger.error(f"[COMPLIANCE] Errore invio alert Telegram: {e}")
            return False



    # ═══════════════════════════════════════════════════════════════
    # FASE 26 Step 5: Export Auditor
    # ═══════════════════════════════════════════════════════════════

    def generate_audit_report(self, framework: str = None, hours: int = 24) -> Dict[str, Any]:
        """Genera report audit completo per auditor."""
        import hashlib

        summary = self.get_compliance_summary()
        violations = self.get_policy_violations(status='OPEN', limit=100)
        audit_events = self.get_audit_events(hours=hours, limit=500)

        controls = []
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        if framework:
            cursor.execute("""
                SELECT framework, control_id, control_name, status, evidence, last_assessed
                FROM compliance_controls WHERE framework = ?
            """, (framework,))
        else:
            cursor.execute("""
                SELECT framework, control_id, control_name, status, evidence, last_assessed
                FROM compliance_controls
            """)

        for row in cursor.fetchall():
            controls.append({
                'framework': row[0], 'control_id': row[1], 'control_name': row[2],
                'status': row[3], 'evidence': row[4], 'last_assessed': row[5]
            })
        conn.close()

        report_data = {
            'generated_at': datetime.now().isoformat(),
            'framework': framework or 'ALL',
            'time_window_hours': hours,
            'summary': summary,
            'controls': controls,
            'violations': violations,
            'audit_events_count': len(audit_events)
        }

        report_json = json.dumps(report_data, sort_keys=True)
        integrity_hash = hashlib.sha256(report_json.encode()).hexdigest()

        return {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'framework': framework or 'ALL',
                'time_window_hours': hours,
                'integrity_hash': integrity_hash,
                'system': 'Nanobot Compliance & Audit',
                'version': '1.0'
            },
            'summary': summary,
            'controls': controls,
            'violations': violations,
            'audit_trail': {
                'total_events': len(audit_events),
                'events': audit_events[:50]
            }
        }

    def export_compliance_html(self, framework: str = None, hours: int = 24) -> str:
        """Genera report HTML per auditor (stampabile come PDF)."""
        report = self.generate_audit_report(framework=framework, hours=hours)

        css = "body{font-family:Arial,sans-serif;margin:40px;color:#333}"
        css += "h1{color:#2c5282;border-bottom:3px solid #2c5282;padding-bottom:10px}"
        css += "h2{color:#2c5282;margin-top:30px}"
        css += ".metadata{background:#f7fafc;padding:15px;border-radius:8px;margin-bottom:30px}"
        css += ".stats{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin:20px 0}"
        css += ".stat-card{background:#edf2f7;padding:20px;border-radius:8px;text-align:center}"
        css += ".stat-value{font-size:2em;font-weight:bold;color:#2c5282}"
        css += "table{width:100%;border-collapse:collapse;margin:20px 0}"
        css += "th{background:#2c5282;color:white;padding:12px;text-align:left}"
        css += "td{padding:10px;border-bottom:1px solid #e2e8f0}"
        css += "tr:nth-child(even){background:#f7fafc}"
        css += ".status-PASS{color:#38a169;font-weight:bold}"
        css += ".status-FAIL{color:#e53e3e;font-weight:bold}"
        css += ".status-WARNING{color:#d69e2e;font-weight:bold}"
        css += ".footer{margin-top:40px;padding-top:20px;border-top:2px solid #e2e8f0;color:#718096;font-size:0.9em}"

        html_parts = []
        html_parts.append('<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8">')
        html_parts.append(f'<title>Compliance Report - {report["metadata"]["generated_at"]}</title>')
        html_parts.append(f'<style>{css}</style></head><body>')
        html_parts.append('<h1>🔐 Compliance Audit Report</h1>')
        html_parts.append('<div class="metadata">')
        html_parts.append(f'<strong>Generato:</strong> {report["metadata"]["generated_at"]}<br>')
        html_parts.append(f'<strong>Framework:</strong> {report["metadata"]["framework"]}<br>')
        html_parts.append(f'<strong>Finestra temporale:</strong> Ultime {report["metadata"]["time_window_hours"]} ore<br>')
        html_parts.append(f'<strong>Integrity Hash (SHA256):</strong> <code style="background:#f7fafc;padding:2px 6px;border-radius:4px;">{report["metadata"]["integrity_hash"]}</code>')
        html_parts.append('</div>')

        html_parts.append('<h2>📊 Summary Compliance</h2>')
        html_parts.append('<div class="stats">')
        for fw, data in report['summary']['frameworks'].items():
            html_parts.append(f'<div class="stat-card"><div class="stat-value">{data["score"]}%</div>')
            html_parts.append(f'<div style="color:#718096;">{fw}</div>')
            html_parts.append(f'<div style="font-size:0.85em;color:#a0aec0;">{data["pass"]}/{data["total"]} pass</div></div>')
        html_parts.append('</div>')

        html_parts.append('<h2>📋 Controlli Compliance</h2>')
        html_parts.append('<table><thead><tr><th>Framework</th><th>Controllo</th><th>Nome</th><th>Status</th><th>Evidence</th></tr></thead><tbody>')
        for c in report['controls']:
            status_class = f'status-{c["status"]}'
            evidence = c["evidence"] if c["evidence"] else "N/A"
            html_parts.append(f'<tr><td>{c["framework"]}</td><td style="font-family:monospace;">{c["control_id"]}</td>')
            html_parts.append(f'<td>{c["control_name"]}</td><td class="{status_class}">{c["status"]}</td>')
            html_parts.append(f'<td style="font-size:0.9em;">{evidence}</td></tr>')
        html_parts.append('</tbody></table>')

        html_parts.append('<h2>🚨 Violazioni Aperte</h2>')
        if report['violations']:
            html_parts.append('<table><thead><tr><th>Timestamp</th><th>Severity</th><th>Policy</th><th>Descrizione</th></tr></thead><tbody>')
            for v in report['violations'][:20]:
                html_parts.append(f'<tr><td>{v["timestamp"]}</td><td style="font-weight:bold;">{v["severity"]}</td>')
                html_parts.append(f'<td>{v["policy_name"]}</td><td style="font-size:0.9em;">{v["description"]}</td></tr>')
            html_parts.append('</tbody></table>')
        else:
            html_parts.append('<p style="color:#38a169;font-weight:bold;">✅ Nessuna violazione aperta</p>')

        html_parts.append(f'<div class="footer"><strong>Nanobot Compliance & Audit System</strong><br>')
        html_parts.append(f'Report generato automaticamente - Integrity Hash: {report["metadata"]["integrity_hash"]}</div>')
        html_parts.append('</body></html>')

        return ''.join(html_parts)

    def verify_report_integrity(self, report_json: str, expected_hash: str) -> bool:
        """Verifica integrità report con hash SHA256."""
        import hashlib
        actual_hash = hashlib.sha256(report_json.encode()).hexdigest()
        return actual_hash == expected_hash


# Singleton
_compliance_engine = None

def get_compliance_engine():
    """Ritorna istanza singleton del compliance engine"""
    global _compliance_engine
    if _compliance_engine is None:
        _compliance_engine = ComplianceEngine()
    return _compliance_engine


if __name__ == "__main__":
    # Test CLI
    engine = get_compliance_engine()

    print("🔐 Compliance Engine - Test")
    print("=" * 60)

    # Import log legacy
    print("\n📥 Import log legacy...")
    imported = engine.import_legacy_logs()
    print(f"   SOAR audit: {imported['soar_audit']} eventi")
    print(f"   XDR audit: {imported['xdr_audit']} eventi")
    print(f"   Errori: {imported['errors']}")

    # Statistiche
    print("\n📊 Statistiche audit (ultime 24h):")
    stats = engine.get_audit_stats(hours=24)
    print(f"   Totale eventi: {stats['total_events']}")
    print(f"   Per tipo: {stats['by_type']}")
    print(f"   Per status: {stats['by_status']}")
    print(f"   Top 5 azioni: {list(stats['by_action'].items())[:5]}")

    if stats['top_targets']:
        print(f"   Top 3 target:")
        for t in stats['top_targets'][:3]:
            print(f"     • {t['target']}: {t['count']} eventi")

    # Test aggiunta evento manuale
    print("\n➕ Test aggiunta evento manuale...")
    event_id = engine.add_audit_event(
        event_type='TEST',
        action='test_action',
        target='192.168.1.100',
        user='admin',
        status='SUCCESS',
        detail='Test compliance engine'
    )
    print(f"   Evento aggiunto con ID: {event_id}")

    # Recupera ultimi eventi
    print("\n📋 Ultimi 5 eventi:")
    events = engine.get_audit_events(hours=24, limit=5)
    for e in events[:5]:
        print(f"   • {e['timestamp']} | {e['event_type']} | {e['action']} | {e['target']} | {e['status']}")
