"""
AI Autopilot v2 - Core Engine (FASE 31)

Orchestratore decisionale centralizzato che:
1. Aggrega risk scores da tutti i moduli (DevSecOps, Zero Trust, TI, XDR)
2. Prende decisioni autonome basate sul rischio
3. Genera playbook dinamici in tempo reale
4. Orchestra azioni automatiche (ban, isolate, investigate, notify)

Integrazione:
- Hook in auto_investigate/trigger.py (decision pre-investigation)
- Hook in autoban.py (decision pre-ban)
- Hook in correlation_engine.py (alert on correlation)
- Dashboard: /autopilot
- Commands: /autopilot on|off|status|decide

Author: Nanobot Team
Version: 1.0.0 (FASE 31 - Step 1)
"""

import os
import json
import sqlite3
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field, asdict
from enum import Enum

# Import logger nanobot
try:
    from logger import logger as nanobot_logger
except ImportError:
    nanobot_logger = logging.getLogger("autopilot")
    nanobot_logger.setLevel(logging.INFO)

logger = logging.getLogger("autopilot")
logger.setLevel(logging.INFO)

# ============================================================
# DATA CLASSES
# ============================================================

class RiskLevel(Enum):
    """Livelli di rischio standardizzati"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionType(Enum):
    """Tipi di azioni che l'autopilot può eseguire"""
    BAN = "ban"
    ISOLATE = "isolate"
    INVESTIGATE = "investigate"
    NOTIFY = "notify"
    MONITOR = "monitor"
    RUN_PLAYBOOK = "run_playbook"
    OPEN_TICKET = "open_ticket"
    NO_ACTION = "no_action"


@dataclass
class RiskAssessment:
    """Aggregazione di tutti i risk scores per un target"""
    target: str
    target_type: str  # "ip", "host", "user", "domain"
    devsecops_score: float = 0.0
    zero_trust_score: float = 0.0
    correlation_score: float = 0.0
    ti_score: float = 0.0
    autoban_score: float = 0.0
    xdr_score: float = 0.0
    unified_risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    factors: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        """Serializza in dict per JSON/DB"""
        data = asdict(self)
        data['risk_level'] = self.risk_level.value
        return data


@dataclass
class Decision:
    """Decisione presa dall'autopilot"""
    decision_id: str
    target: str
    target_type: str
    risk_assessment: RiskAssessment
    action_type: ActionType
    actions: List[Dict]  # Lista di azioni ordinate da eseguire
    playbook_generated: bool = False
    confidence: float = 0.0
    reason: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    executed: bool = False

    def to_dict(self) -> dict:
        """Serializza in dict per JSON/DB"""
        return {
            'decision_id': self.decision_id,
            'target': self.target,
            'target_type': self.target_type,
            'risk_assessment': self.risk_assessment.to_dict(),
            'action_type': self.action_type.value,
            'actions': self.actions,
            'playbook_generated': self.playbook_generated,
            'confidence': self.confidence,
            'reason': self.reason,
            'timestamp': self.timestamp,
            'executed': self.executed
        }


# ============================================================
# AUTOPILOT ENGINE - CORE
# ============================================================

class AutopilotEngine:
    """
    Engine principale dell'AI Autopilot v2.
    
    Responsabilità:
    - Aggregare risk scores da tutti i moduli
    - Prendere decisioni basate sul rischio
    - Generare playbook dinamici (Step 4)
    - Orchestrare azioni (Step 5)
    """

    # Soglie di rischio per decision making
    RISK_THRESHOLDS = {
        'critical': 90.0,
        'high': 70.0,
        'medium': 40.0
    }

    def __init__(self, db_path: str = None):
        """
        Inizializza l'Autopilot Engine.
        
        Args:
            db_path: Percorso database SQLite (default: data/autopilot.db)
        """
        if db_path is None:
            db_path = os.path.join('/opt/nanobot/data', 'autopilot.db')
        
        self.db_path = db_path
        self._init_db()
        
        # Carica configurazione
        self.config = self._load_config()
        
        logger.info(f"[AUTOPILOT] Engine initialized | DB: {db_path}")

    def _init_db(self):
        """Crea database e tabelle se non esistono"""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS autopilot_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT UNIQUE NOT NULL,
                    target TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    actions TEXT,
                    risk_score REAL,
                    risk_level TEXT,
                    confidence REAL,
                    reason TEXT,
                    executed INTEGER DEFAULT 0,
                    timestamp TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.execute('''
                CREATE TABLE IF NOT EXISTS autopilot_config (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_decisions_target 
                ON autopilot_decisions(target)
            ''')
            
            conn.execute('''
                CREATE INDEX IF NOT EXISTS idx_decisions_timestamp 
                ON autopilot_decisions(timestamp)
            ''')
            
            conn.commit()
        
        logger.info(f"[AUTOPILOT] Database initialized: {self.db_path}")

    def _load_config(self) -> dict:
        """Carica configurazione dal DB o usa defaults"""
        defaults = {
            'enabled': 'true',
            'min_confidence': '0.7',
            'max_actions_per_decision': '5',
            'audit_log_enabled': 'true'
        }
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute("SELECT key, value FROM autopilot_config")
                config = dict(cursor.fetchall())
                
                # Merge con defaults
                for key, value in defaults.items():
                    if key not in config:
                        config[key] = value
                        conn.execute(
                            "INSERT OR REPLACE INTO autopilot_config (key, value) VALUES (?, ?)",
                            (key, value)
                        )
                
                conn.commit()
                return config
        except Exception as e:
            logger.warning(f"[AUTOPILOT] Config load error: {e}, using defaults")
            return defaults

    def _save_config(self, key: str, value: str):
        """Salva un parametro di configurazione"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO autopilot_config (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, value, datetime.now().isoformat())
                )
                conn.commit()
            self.config[key] = value
            logger.info(f"[AUTOPILOT] Config updated: {key}={value}")
        except Exception as e:
            logger.error(f"[AUTOPILOT] Config save error: {e}")

    # ============================================================
    # CONFIGURATION MANAGEMENT
    # ============================================================

    def enable(self) -> bool:
        """Abilita autopilot"""
        self._save_config('enabled', 'true')
        logger.info("[AUTOPILOT] ENABLED")
        return True

    def disable(self) -> bool:
        """Disabilita autopilot (safe mode)"""
        self._save_config('enabled', 'false')
        logger.warning("[AUTOPILOT] DISABLED")
        return True

    def is_enabled(self) -> bool:
        """Verifica se autopilot è abilitato"""
        return self.config.get('enabled', 'true') == 'true'

    def get_status(self) -> Dict:
        """Ritorna stato completo dell'autopilot"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                total_decisions = conn.execute(
                    "SELECT COUNT(*) FROM autopilot_decisions"
                ).fetchone()[0]
                
                recent_decisions = conn.execute(
                    """SELECT COUNT(*) FROM autopilot_decisions 
                       WHERE timestamp > datetime('now', '-24 hours')"""
                ).fetchone()[0]
                
                executed = conn.execute(
                    "SELECT COUNT(*) FROM autopilot_decisions WHERE executed = 1"
                ).fetchone()[0]
                
                return {
                    'enabled': self.is_enabled(),
                    'total_decisions': total_decisions,
                    'recent_decisions_24h': recent_decisions,
                    'executed_decisions': executed,
                    'config': self.config,
                    'db_path': self.db_path
                }
        except Exception as e:
            logger.error(f"[AUTOPILOT] Status error: {e}")
            return {'enabled': self.is_enabled(), 'error': str(e)}

    # ============================================================
    # RISK ASSESSMENT (Step 2 - placeholder)
    # ============================================================

    def aggregate_risk_scores(self, target: str, target_type: str = "ip") -> RiskAssessment:
        """
        Aggrega risk scores da tutti i moduli disponibili usando RiskAggregator.
        
        Integra:
        - devsecops_engine (code vulnerability)
        - zero_trust_engine (device trust)
        - correlation_engine (multi-vector correlation)
        - autoban (IP reputation)
        - threat_tracking/ti_lookup (Threat Intelligence)
        - profile (behavioral risk)
        
        Args:
            target: Target da analizzare (IP, hostname, user, domain)
            target_type: Tipo di target (ip, host, user, domain, ja3, asn)
            
        Returns:
            RiskAssessment con unified_risk_score 0-100 e risk_level
        """
        try:
            from modules.autopilot_risk_aggregator import get_risk_aggregator
            
            aggregator = get_risk_aggregator()
            agg_result = aggregator.aggregate(target, target_type)
            
            # Mappatura risk_level string → enum
            risk_level_map = {
                'low': RiskLevel.LOW,
                'medium': RiskLevel.MEDIUM,
                'high': RiskLevel.HIGH,
                'critical': RiskLevel.CRITICAL
            }
            
            assessment = RiskAssessment(
                target=agg_result.target,
                target_type=agg_result.target_type,
                devsecops_score=agg_result.individual_scores.get('devsecops', 0.0),
                zero_trust_score=agg_result.individual_scores.get('zero_trust', 0.0),
                correlation_score=agg_result.individual_scores.get('correlation', 0.0),
                ti_score=agg_result.individual_scores.get('ti_lookup', 0.0),
                autoban_score=agg_result.individual_scores.get('autoban', 0.0),
                xdr_score=agg_result.individual_scores.get('behavioral', 0.0),
                unified_risk_score=agg_result.unified_score,
                risk_level=risk_level_map.get(agg_result.risk_level, RiskLevel.LOW),
                factors=agg_result.factors
            )
            
            logger.info(
                f"[AUTOPILOT] Risk assessment for {target}: "
                f"{assessment.unified_risk_score:.1f}/100 ({assessment.risk_level.value})"
            )
            return assessment
        
        except Exception as e:
            logger.error(f"[AUTOPILOT] Aggregation error: {e}")
            # Fallback a assessment vuoto
            return RiskAssessment(
                target=target,
                target_type=target_type,
                unified_risk_score=0.0,
                risk_level=RiskLevel.LOW,
                factors=[f"aggregation error: {str(e)[:80]}"]
            )

    # ============================================================
    # DECISION MAKING (Step 3 - base implementation)
    # ============================================================

    def make_decision(self, assessment: RiskAssessment) -> Decision:
        """
        Prende decisione avanzata usando EnhancedDecisionEngine.
        
        Features:
        - Special rules (whitelist, cooldown, low confidence)
        - Context-aware decisions (combinazione fattori)
        - Dynamic confidence calculation
        - Multi-factor correlation
        
        Args:
            assessment: RiskAssessment con unified_risk_score e factors
            
        Returns:
            Decision con action_type, actions, confidence, reason
        """
        decision_id = f"dec_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{assessment.target.replace('.', '_').replace(':', '_')}"
        
        try:
            # Usa EnhancedDecisionEngine per logica avanzata
            from modules.autopilot_decision_engine import get_decision_engine
            decision_engine = get_decision_engine()
            
            result = decision_engine.make_decision(assessment)
            
            # Mappatura action_type string -> ActionType enum
            action_map = {
                'ban': ActionType.BAN,
                'isolate': ActionType.ISOLATE,
                'investigate': ActionType.INVESTIGATE,
                'notify': ActionType.NOTIFY,
                'monitor': ActionType.MONITOR,
                'run_playbook': ActionType.RUN_PLAYBOOK,
                'no_action': ActionType.NO_ACTION
            }
            
            action_type = action_map.get(result['action_type'], ActionType.MONITOR)
            confidence = result.get('confidence', 0.5)
            reason = result.get('reason', '')
            actions = result.get('actions', [])
            
        except Exception as e:
            logger.error(f"[AUTOPILOT] Decision engine error: {e}, using fallback")
            # Fallback a logica semplice
            action_type = ActionType.MONITOR
            confidence = 0.5
            reason = f"Fallback: decision engine error ({str(e)[:50]})"
            actions = [{"action": "monitor", "duration": "1h"}]
        
        decision = Decision(
            decision_id=decision_id,
            target=assessment.target,
            target_type=assessment.target_type,
            risk_assessment=assessment,
            action_type=action_type,
            actions=actions,
            confidence=confidence,
            reason=reason
        )
        
        # Salva decisione nel DB
        self._save_decision(decision)
        
        logger.info(
            f"[AUTOPILOT] Decision {decision_id}: {action_type.value} "
            f"for {assessment.target} (score: {assessment.unified_risk_score:.1f}/100, "
            f"confidence: {confidence})"
        )
        
        return decision

    def _save_decision(self, decision: Decision):
        """Salva decisione nel database per audit trail"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute('''
                    INSERT OR REPLACE INTO autopilot_decisions 
                    (decision_id, target, target_type, action_type, actions, 
                     risk_score, risk_level, confidence, reason, executed, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    decision.decision_id,
                    decision.target,
                    decision.target_type,
                    decision.action_type.value,
                    json.dumps(decision.actions),
                    decision.risk_assessment.unified_risk_score,
                    decision.risk_assessment.risk_level.value,
                    decision.confidence,
                    decision.reason,
                    1 if decision.executed else 0,
                    decision.timestamp
                ))
                conn.commit()
        except Exception as e:
            logger.error(f"[AUTOPILOT] Decision save error: {e}")

    # ============================================================
    # PLAYBOOK GENERATION (Step 4)
    # ============================================================

    def generate_playbook(self, assessment: RiskAssessment, decision: Decision) -> Dict:
        """
        Genera playbook dinamico basato su assessment e decisione.

        Args:
            assessment: RiskAssessment con factors e scores
            decision: Decision con action_type

        Returns:
            Dict con playbook completo (id, scenario, steps, metadata)
        """
        try:
            from modules.autopilot_playbook_generator import get_playbook_generator
            generator = get_playbook_generator()

            playbook = generator.generate_playbook(assessment, decision)

            # Salva playbook nel DB
            self._save_playbook(playbook)

            return playbook.to_dict()

        except Exception as e:
            logger.error(f"[AUTOPILOT] Playbook generation error: {e}")
            return {
                'error': str(e),
                'playbook_id': None,
                'steps': []
            }

    def _save_playbook(self, playbook):
        """Salva playbook generato nel DB per audit"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                # Crea tabella se non esiste
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS autopilot_playbooks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        playbook_id TEXT UNIQUE NOT NULL,
                        scenario TEXT NOT NULL,
                        target TEXT NOT NULL,
                        title TEXT,
                        description TEXT,
                        steps TEXT,
                        metadata TEXT,
                        created_at TEXT DEFAULT CURRENT_TIMESTAMP
                    )
                """)

                conn.execute("""
                    INSERT OR REPLACE INTO autopilot_playbooks
                    (playbook_id, scenario, target, title, description, steps, metadata, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    playbook.playbook_id,
                    playbook.scenario,
                    playbook.target,
                    playbook.title,
                    playbook.description,
                    json.dumps([s.to_dict() for s in playbook.steps]),
                    json.dumps(playbook.metadata),
                    playbook.created_at
                ))
                conn.commit()

                logger.info(f"[AUTOPILOT] Playbook {playbook.playbook_id} saved")
        except Exception as e:
            logger.error(f"[AUTOPILOT] Playbook save error: {e}")

    def list_available_scenarios(self) -> List[Dict]:
        """Lista scenari playbook disponibili"""
        try:
            from modules.autopilot_playbook_generator import get_playbook_generator
            generator = get_playbook_generator()
            return generator.list_scenarios()
        except Exception as e:
            logger.error(f"[AUTOPILOT] List scenarios error: {e}")
            return []

        # ============================================================
    # MAIN ENTRY POINT
    # ============================================================

    def execute_decision(self, decision: Decision):
        """
        Esegue tutte le azioni di una decisione usando ActionExecutor.

        Args:
            decision: Decision con lista di actions da eseguire

        Returns:
            ExecutionReport con risultati dettagliati
        """
        try:
            from modules.autopilot_action_executor import get_action_executor
            executor = get_action_executor()
            report = executor.execute_decision(decision)

            logger.info(
                f"[AUTOPILOT] Executed {decision.decision_id}: "
                f"{report.successful}/{report.total_actions} actions successful"
            )

            return report
        except Exception as e:
            logger.error(f"[AUTOPILOT] Execute decision error: {e}")
            return None

    def get_execution_stats(self) -> Dict:
        """Statistiche esecuzioni"""
        try:
            from modules.autopilot_action_executor import get_action_executor
            executor = get_action_executor()
            return executor.get_execution_stats()
        except Exception as e:
            return {'error': str(e)}

    def analyze_event(self, target: str, target_type: str = "ip",
                      context: Dict = None) -> Optional[Decision]:
        """
        Entry point principale dell'autopilot.

        Analizza un evento, aggrega risk scores, prende decisione,
        genera playbook dinamico ed esegue azioni automatiche.

        Args:
            target: Target da analizzare (IP, hostname, user)
            target_type: Tipo di target (ip, host, user, domain)
            context: Contesto aggiuntivo (opzionale)

        Returns:
            Decision presa, None se autopilot disabled
        """
        if not self.is_enabled():
            logger.debug(f"[AUTOPILOT] Disabled, skipping analysis for {target}")
            return None

        logger.info(f"[AUTOPILOT] Analyzing event: {target} ({target_type})")

        # Step 1: Aggrega risk scores
        assessment = self.aggregate_risk_scores(target, target_type)

        # Step 2: Prendi decisione
        decision = self.make_decision(assessment)

        # Step 3: Genera playbook dinamico (Step 4) - solo per azioni attive
        active_actions = {ActionType.BAN, ActionType.ISOLATE, ActionType.INVESTIGATE, ActionType.NOTIFY, ActionType.RUN_PLAYBOOK}
        if decision.action_type in active_actions:
            try:
                playbook = self.generate_playbook(assessment, decision)
                decision.playbook_generated = True
                logger.info(
                    f"[AUTOPILOT] Generated playbook {playbook.get('playbook_id', 'N/A')} "
                    f"for scenario {playbook.get('scenario', 'unknown')}"
                )
            except Exception as e:
                logger.warning(f"[AUTOPILOT] Playbook generation failed: {e}")

        # Step 4: Esegui azioni (Step 5 - Action Executor)
        try:
            self.execute_decision(decision)
        except Exception as e:
            logger.warning(f"[AUTOPILOT] Action execution failed: {e}")

        return decision

    # ============================================================
    # HISTORY & AUDIT
    # ============================================================

    def get_decision_history(self, limit: int = 20) -> List[Dict]:
        """Ritorna le ultime N decisioni"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute('''
                    SELECT decision_id, target, target_type, action_type, 
                           risk_score, risk_level, confidence, reason, executed, timestamp
                    FROM autopilot_decisions
                    ORDER BY timestamp DESC
                    LIMIT ?
                ''', (limit,))
                
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"[AUTOPILOT] History error: {e}")
            return []


# ============================================================
# SINGLETON INSTANCE
# ============================================================

_autopilot_instance = None


def get_autopilot_engine() -> AutopilotEngine:
    """Ritorna istanza singleton dell'Autopilot Engine"""
    global _autopilot_instance
    if _autopilot_instance is None:
        _autopilot_instance = AutopilotEngine()
    return _autopilot_instance
