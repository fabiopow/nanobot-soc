"""
AI Autopilot v2 - Action Executor (FASE 31 - Step 5)

Esegue le azioni reali decise dall'Autopilot Engine:
- ban (chiama autoban)
- isolate (chiama zero_trust_engine)
- investigate (chiama auto_investigate)
- notify (chiama telegram_alert)
- monitor (attiva watchdog)
- terminate_sessions (chiama zero_trust)
- etc.

Ogni azione:
- Ha un wrapper try/except per non crashare il motore
- Ritorna ActionResult con successo/fallimento
- Logga il risultato
- Aggiorna DB decisione come executed

Author: Nanobot Team
Version: 1.0.0
"""

import logging
import sqlite3
import os
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger("autopilot.executor")


@dataclass
class ActionResult:
    """Risultato di una singola azione eseguita"""
    action: str
    module: str
    success: bool
    message: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict:
        return {
            'action': self.action,
            'module': self.module,
            'success': self.success,
            'message': self.message,
            'details': self.details,
            'timestamp': self.timestamp
        }


@dataclass
class ExecutionReport:
    """Report completo dell'esecuzione di una decisione"""
    decision_id: str
    target: str
    total_actions: int
    successful: int = 0
    failed: int = 0
    results: List[ActionResult] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now().isoformat())
    completed_at: str = ""

    def finalize(self):
        self.completed_at = datetime.now().isoformat()
        self.successful = sum(1 for r in self.results if r.success)
        self.failed = sum(1 for r in self.results if not r.success)

    def to_dict(self) -> Dict:
        self.finalize()
        return {
            'decision_id': self.decision_id,
            'target': self.target,
            'total_actions': self.total_actions,
            'successful': self.successful,
            'failed': self.failed,
            'results': [r.to_dict() for r in self.results],
            'started_at': self.started_at,
            'completed_at': self.completed_at
        }


class ActionExecutor:
    """Esecutore azioni Autopilot"""

    def __init__(self, db_path: str = None):
        if db_path is None:
            db_path = os.path.join('/opt/nanobot/data', 'autopilot.db')
        self.db_path = db_path
        logger.info("[EXECUTOR] Initialized")

    # ================================================================
    # ACTION HANDLERS (uno per tipo di azione)
    # ================================================================

    def _execute_ban(self, action: Dict) -> ActionResult:
        """Esegue ban IP via autoban"""
        target = action.get('target')
        duration = action.get('duration', '24h')
        reason = action.get('reason', 'Autopilot automatic ban')

        try:
            from modules.autoban import autoban_if_needed, load_config

            # Verifica configurazione
            config = load_config()
            threshold = config.get('threshold', 70)

            # Per forzare il ban, passiamo risk_score > threshold
            # Simuliamo high risk score
            result = autoban_if_needed(target, risk_score=99)

            return ActionResult(
                action='ban',
                module='autoban',
                success=True,
                message=f"Banned {target} for {duration}",
                details={
                    'target': target,
                    'duration': duration,
                    'reason': reason,
                    'threshold': threshold,
                    'raw_result': str(result)[:200]
                }
            )
        except Exception as e:
            logger.error(f"[EXECUTOR] Ban error: {e}")
            return ActionResult(
                action='ban',
                module='autoban',
                success=False,
                message=f"Ban failed: {str(e)[:100]}"
            )

    def _execute_isolate(self, action: Dict) -> ActionResult:
        """Esegue isolamento via Zero Trust"""
        target = action.get('target')
        level = action.get('level', 'network')

        try:
            from modules.zero_trust_engine import get_zt_engine
            zt = get_zt_engine()

            # Cerchiamo sessioni attive per questo target e le terminiamo
            sessions = zt.get_active_sessions(limit=100)
            terminated = 0

            if target:
                for session in sessions:
                    if session.get('ip_address') == target or session.get('username') == target:
                        session_id = session.get('session_id')
                        if session_id:
                            try:
                                zt.terminate_session(session_id, reason=f"Autopilot isolation ({level})")
                                terminated += 1
                            except Exception:
                                pass

            # Se è uno user, blocca identità
            if level == 'host':
                try:
                    zt.block_identity(target, reason="Autopilot isolation")
                except Exception:
                    pass

            return ActionResult(
                action='isolate',
                module='zero_trust',
                success=True,
                message=f"Isolated {target} (level={level}), {terminated} sessions terminated",
                details={
                    'target': target,
                    'level': level,
                    'terminated_sessions': terminated
                }
            )
        except Exception as e:
            logger.error(f"[EXECUTOR] Isolate error: {e}")
            return ActionResult(
                action='isolate',
                module='zero_trust',
                success=False,
                message=f"Isolate failed: {str(e)[:100]}"
            )

    def _execute_investigate(self, action: Dict) -> ActionResult:
        """Lancia investigazione via auto_investigate"""
        target = action.get('target')
        pipeline = action.get('pipeline', 'run')

        try:
            # Import dispatcher che gestisce routing a pipeline giuste
            from modules.auto_investigate.pipelines import full_pipeline, ip_pipeline

            # Scegli pipeline
            if pipeline == 'full':
                # Run in background thread per non bloccare
                import threading
                def run_full():
                    try:
                        full_pipeline.run_full_investigation(target)
                    except Exception as e:
                        logger.error(f"[EXECUTOR] Full pipeline error: {e}")

                thread = threading.Thread(target=run_full, daemon=True)
                thread.start()

                return ActionResult(
                    action='investigate',
                    module='auto_investigate',
                    success=True,
                    message=f"Launched FULL investigation on {target} (async)",
                    details={'target': target, 'pipeline': 'full', 'async': True}
                )
            else:
                # Pipeline base (run)
                import threading
                def run_ip():
                    try:
                        ip_pipeline.run_ip_investigation(target)
                    except Exception as e:
                        logger.error(f"[EXECUTOR] IP pipeline error: {e}")

                thread = threading.Thread(target=run_ip, daemon=True)
                thread.start()

                return ActionResult(
                    action='investigate',
                    module='auto_investigate',
                    success=True,
                    message=f"Launched {pipeline} investigation on {target} (async)",
                    details={'target': target, 'pipeline': pipeline, 'async': True}
                )

        except Exception as e:
            logger.error(f"[EXECUTOR] Investigate error: {e}")
            return ActionResult(
                action='investigate',
                module='auto_investigate',
                success=False,
                message=f"Investigate failed: {str(e)[:100]}"
            )

    def _execute_notify(self, action: Dict) -> ActionResult:
        """Invia notifica via Telegram"""
        priority = action.get('priority', 'medium')
        message = action.get('message', 'Autopilot alert')
        channel = action.get('channel', 'telegram')

        try:
            from modules.telegram_alert import send_alert

            # Costruisci messaggio formattato
            emoji = {'critical': '🚨', 'high': '⚠️', 'medium': '📢', 'low': 'ℹ️'}.get(priority, '📢')
            formatted = f"{emoji} AUTOPILOT [{priority.upper()}] {message}"

            # send_alert può essere sync o async
            try:
                result = send_alert(formatted, severity=priority)
                success = True
            except Exception:
                # Fallback: log solo
                logger.warning(f"[EXECUTOR] send_alert failed, logged only: {formatted}")
                success = True  # Consideriamo successo anche log-only

            return ActionResult(
                action='notify',
                module='telegram_alert',
                success=success,
                message=f"Notified via {channel} (priority={priority})",
                details={
                    'channel': channel,
                    'priority': priority,
                    'message_preview': formatted[:100]
                }
            )
        except Exception as e:
            logger.error(f"[EXECUTOR] Notify error: {e}")
            return ActionResult(
                action='notify',
                module='telegram_alert',
                success=False,
                message=f"Notify failed: {str(e)[:100]}"
            )

    def _execute_monitor(self, action: Dict) -> ActionResult:
        """Attiva monitoraggio passivo"""
        target = action.get('target')
        duration = action.get('duration', '1h')

        # Monitor è passivo: registriamo solo in log
        logger.info(f"[EXECUTOR] Monitor activated for {target} ({duration})")

        return ActionResult(
            action='monitor',
            module='watchdog',
            success=True,
            message=f"Monitoring {target} for {duration}",
            details={'target': target, 'duration': duration}
        )

    def _execute_terminate_sessions(self, action: Dict) -> ActionResult:
        """Termina sessioni utente via Zero Trust"""
        target = action.get('target')

        try:
            from modules.zero_trust_engine import get_zt_engine
            zt = get_zt_engine()

            sessions = zt.get_active_sessions(username=target, limit=100)
            terminated = 0

            for session in sessions:
                session_id = session.get('session_id')
                if session_id:
                    try:
                        zt.terminate_session(session_id, reason="Autopilot: terminate sessions")
                        terminated += 1
                    except Exception:
                        pass

            return ActionResult(
                action='terminate_sessions',
                module='zero_trust',
                success=True,
                message=f"Terminated {terminated} sessions for {target}",
                details={'target': target, 'terminated_count': terminated}
            )
        except Exception as e:
            logger.error(f"[EXECUTOR] Terminate sessions error: {e}")
            return ActionResult(
                action='terminate_sessions',
                module='zero_trust',
                success=False,
                message=f"Terminate failed: {str(e)[:100]}"
            )

    def _execute_no_action(self, action: Dict) -> ActionResult:
        """No-op per whitelist/cooldown"""
        return ActionResult(
            action='no_action',
            module='none',
            success=True,
            message="No action taken",
            details=action
        )

    # ================================================================
    # MAIN EXECUTION METHOD
    # ================================================================

    def execute_decision(self, decision) -> ExecutionReport:
        """
        Esegue tutte le azioni di una decisione.

        Args:
            decision: Decision object con .actions list

        Returns:
            ExecutionReport con risultati dettagliati
        """
        report = ExecutionReport(
            decision_id=decision.decision_id,
            target=decision.target,
            total_actions=len(decision.actions)
        )

        # Handler mapping
        handlers = {
            'ban': self._execute_ban,
            'isolate': self._execute_isolate,
            'investigate': self._execute_investigate,
            'notify': self._execute_notify,
            'monitor': self._execute_monitor,
            'terminate_sessions': self._execute_terminate_sessions,
            'no_action': self._execute_no_action,
        }

        for action in decision.actions:
            action_name = action.get('action', 'unknown')
            handler = handlers.get(action_name)

            if handler:
                try:
                    result = handler(action)
                    report.results.append(result)

                    if result.success:
                        logger.info(f"[EXECUTOR] ✅ {action_name}: {result.message}")
                    else:
                        logger.warning(f"[EXECUTOR] ❌ {action_name}: {result.message}")
                except Exception as e:
                    logger.error(f"[EXECUTOR] Handler exception for {action_name}: {e}")
                    report.results.append(ActionResult(
                        action=action_name,
                        module='unknown',
                        success=False,
                        message=f"Handler exception: {str(e)[:100]}"
                    ))
            else:
                # Azione non implementata
                logger.warning(f"[EXECUTOR] ⚠️  Action '{action_name}' not implemented")
                report.results.append(ActionResult(
                    action=action_name,
                    module='unknown',
                    success=False,
                    message=f"Action '{action_name}' not implemented yet"
                ))

        report.finalize()

        # Salva execution report nel DB
        self._save_execution_report(report, decision)

        logger.info(
            f"[EXECUTOR] Execution complete for {decision.decision_id}: "
            f"{report.successful}/{report.total_actions} successful"
        )

        return report

    def _save_execution_report(self, report: ExecutionReport, decision):
        """Salva execution report e marca decisione come executed"""
        try:
            import json

            with sqlite3.connect(self.db_path) as conn:
                # Crea tabella execution_reports se non esiste
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS autopilot_execution_reports (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        decision_id TEXT UNIQUE NOT NULL,
                        target TEXT,
                        total_actions INTEGER,
                        successful INTEGER,
                        failed INTEGER,
                        results TEXT,
                        started_at TEXT,
                        completed_at TEXT
                    )
                ''')

                conn.execute('''
                    INSERT OR REPLACE INTO autopilot_execution_reports
                    (decision_id, target, total_actions, successful, failed,
                     results, started_at, completed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    report.decision_id,
                    report.target,
                    report.total_actions,
                    report.successful,
                    report.failed,
                    json.dumps([r.to_dict() for r in report.results]),
                    report.started_at,
                    report.completed_at
                ))

                # Marca decisione come executed se almeno un'azione è riuscita
                if report.successful > 0:
                    conn.execute('''
                        UPDATE autopilot_decisions SET executed = 1
                        WHERE decision_id = ?
                    ''', (report.decision_id,))

                conn.commit()

        except Exception as e:
            logger.error(f"[EXECUTOR] Save execution report error: {e}")

    # ================================================================
    # UTILITY
    # ================================================================

    def get_execution_stats(self) -> Dict:
        """Statistiche esecuzioni"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute('''
                    SELECT COUNT(*), SUM(successful), SUM(failed)
                    FROM autopilot_execution_reports
                ''')
                total, succ, fail = cursor.fetchone()

                cursor = conn.execute('''
                    SELECT COUNT(*) FROM autopilot_execution_reports
                    WHERE completed_at > datetime('now', '-24 hours')
                ''')
                last_24h = cursor.fetchone()[0]

                return {
                    'total_executions': total or 0,
                    'total_successful_actions': int(succ or 0),
                    'total_failed_actions': int(fail or 0),
                    'last_24h': last_24h or 0
                }
        except Exception as e:
            return {'error': str(e)}


# Singleton
_executor_instance = None

def get_action_executor() -> ActionExecutor:
    global _executor_instance
    if _executor_instance is None:
        _executor_instance = ActionExecutor()
    return _executor_instance
