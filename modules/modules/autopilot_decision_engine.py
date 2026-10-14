"""
AI Autopilot v2 - Enhanced Decision Engine (FASE 31 - Step 3)

Decision tree avanzato che:
1. Usa combinazioni di fattori (non solo score totale)
2. È context-aware (whitelist, history, cooldown)
3. Calcola confidence dinamicamente
4. Gestisce cooldown per evitare spam decisionale
5. Applica special rules per scenari specifici

Author: Nanobot Team
Version: 1.0.0
"""

import logging
import json
import sqlite3
import os
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass

logger = logging.getLogger("autopilot.decision")

# ============================================================
# CONFIGURATION
# ============================================================

# Soglie decisionali
RISK_THRESHOLDS = {
    'critical': 90.0,
    'high': 70.0,
    'medium': 40.0,
    'low': 0.0
}

# Cooldown tra decisioni sullo stesso target (minuti)
COOLDOWN_MINUTES = 30

# Minimum confidence per eseguire azioni automatiche
MIN_CONFIDENCE_FOR_ACTION = 0.7

# Whitelist di IP che non devono mai essere bannati
DEFAULT_WHITELIST = [
    '8.8.8.8',      # Google DNS
    '8.8.4.4',      # Google DNS
    '1.1.1.1',      # Cloudflare DNS
    '1.0.0.1',      # Cloudflare DNS
    '9.9.9.9',      # Quad9
    '208.67.222.222',  # OpenDNS
    '208.67.220.220',  # OpenDNS
]


@dataclass
class DecisionContext:
    """Contesto completo per decision making"""
    target: str
    target_type: str
    unified_score: float
    risk_level: str
    individual_scores: Dict[str, float]
    factors: List[str]
    is_whitelisted: bool = False
    recent_decisions_count: int = 0
    time_since_last_decision: Optional[int] = None  # minuti
    in_cooldown: bool = False


class EnhancedDecisionEngine:
    """Decision engine avanzato con logica multi-fattore"""
    
    def __init__(self, db_path: str = None):
        if db_path is None:
            db_path = os.path.join('/opt/nanobot/data', 'autopilot.db')
        self.db_path = db_path
        self.whitelist = DEFAULT_WHITELIST.copy()
        self._load_whitelist()
        logger.info(f"[DECISION] Engine initialized")
    
    def _load_whitelist(self):
        """Carica whitelist estesa da DB se presente"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute(
                    "SELECT value FROM autopilot_config WHERE key = 'whitelist'"
                )
                row = cursor.fetchone()
                if row:
                    try:
                        extended = json.loads(row[0])
                        self.whitelist.extend(extended)
                        self.whitelist = list(set(self.whitelist))  # dedup
                    except:
                        pass
        except Exception:
            pass
    
    def add_to_whitelist(self, target: str):
        """Aggiunge target alla whitelist"""
        if target not in self.whitelist:
            self.whitelist.append(target)
            # Salva solo quelli custom
            custom = [t for t in self.whitelist if t not in DEFAULT_WHITELIST]
            try:
                with sqlite3.connect(self.db_path) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO autopilot_config (key, value) VALUES (?, ?)",
                        ('whitelist', json.dumps(custom))
                    )
                    conn.commit()
            except Exception as e:
                logger.error(f"[DECISION] Whitelist save error: {e}")
            logger.info(f"[DECISION] Added to whitelist: {target}")
    
    def remove_from_whitelist(self, target: str):
        """Rimuove target dalla whitelist custom"""
        if target in self.whitelist and target not in DEFAULT_WHITELIST:
            self.whitelist.remove(target)
            custom = [t for t in self.whitelist if t not in DEFAULT_WHITELIST]
            try:
                with sqlite3.connect(self.db_path) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO autopilot_config (key, value) VALUES (?, ?)",
                        ('whitelist', json.dumps(custom))
                    )
                    conn.commit()
            except Exception as e:
                logger.error(f"[DECISION] Whitelist save error: {e}")
    
    # ============================================================
    # CONTEXT BUILDING
    # ============================================================
    
    def _build_context(self, assessment) -> DecisionContext:
        """Costruisce contesto decisionale completo"""
        # Check whitelist
        is_whitelisted = assessment.target in self.whitelist
        
        # Query history decisioni recenti per cooldown
        recent_count = 0
        time_since_last = None
        in_cooldown = False
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                # Decisioni ultime 24h
                cursor = conn.execute(
                    """SELECT timestamp FROM autopilot_decisions 
                       WHERE target = ? AND timestamp > datetime('now', '-24 hours')
                       ORDER BY timestamp DESC""",
                    (assessment.target,)
                )
                rows = cursor.fetchall()
                recent_count = len(rows)
                
                # Time since last
                if rows:
                    last_ts = rows[0][0]
                    try:
                        last_dt = datetime.fromisoformat(last_ts.replace('Z', '+00:00'))
                        delta = datetime.now() - last_dt.replace(tzinfo=None)
                        time_since_last = int(delta.total_seconds() / 60)
                        in_cooldown = time_since_last < COOLDOWN_MINUTES
                    except Exception:
                        pass
        except Exception as e:
            logger.warning(f"[DECISION] History query error: {e}")
        
        return DecisionContext(
            target=assessment.target,
            target_type=assessment.target_type,
            unified_score=assessment.unified_risk_score,
            risk_level=assessment.risk_level.value if hasattr(assessment.risk_level, 'value') else str(assessment.risk_level),
            individual_scores={
                'devsecops': assessment.devsecops_score,
                'zero_trust': assessment.zero_trust_score,
                'correlation': assessment.correlation_score,
                'ti': assessment.ti_score,
                'autoban': assessment.autoban_score,
                'behavioral': assessment.xdr_score
            },
            factors=assessment.factors,
            is_whitelisted=is_whitelisted,
            recent_decisions_count=recent_count,
            time_since_last_decision=time_since_last,
            in_cooldown=in_cooldown
        )
    
    # ============================================================
    # CONFIDENCE CALCULATION
    # ============================================================
    
    def _calculate_confidence(self, ctx: DecisionContext) -> float:
        """
        Calcola confidence della decisione basata su:
        - Numero di moduli che hanno contribuito (non 0)
        - Qualità dei dati (score alti da più fonti = più confidence)
        - History (pattern ricorrente = più confidence)
        """
        # Quanti moduli hanno dato un contributo significativo (> 0)?
        active_modules = sum(1 for s in ctx.individual_scores.values() if s > 0)
        module_coverage = active_modules / 6.0  # 6 moduli totali
        
        # Base confidence da coverage
        base_confidence = 0.4 + (module_coverage * 0.3)  # 0.4 to 0.7
        
        # Bonus per score alti concordanti (più fonti d'accordo)
        high_scores = sum(1 for s in ctx.individual_scores.values() if s >= 70)
        agreement_bonus = min(0.2, high_scores * 0.05)
        
        # Bonus per history (pattern ricorrente)
        history_bonus = min(0.1, ctx.recent_decisions_count * 0.02)
        
        confidence = min(0.99, base_confidence + agreement_bonus + history_bonus)
        
        return round(confidence, 2)
    
    # ============================================================
    # SPECIAL RULES (pre-decision)
    # ============================================================
    
    def _apply_special_rules(self, ctx: DecisionContext) -> Optional[Tuple[str, List[Dict], str]]:
        """
        Regole speciali che possono bypassare il decision tree normale.
        Ritorna (action_type, actions, reason) o None se nessuna rule applicabile.
        """
        # RULE 1: Whitelist = NO ACTION
        if ctx.is_whitelisted:
            return (
                "no_action",
                [{"action": "monitor", "reason": "whitelisted", "duration": "permanent"}],
                f"Target {ctx.target} is whitelisted - bypassing risk decision"
            )
        
        # RULE 2: Cooldown attivo = MONITOR (non re-decidere)
        if ctx.in_cooldown and ctx.recent_decisions_count > 0:
            return (
                "monitor",
                [{"action": "monitor", "reason": "cooldown_active", 
                  "cooldown_remaining_minutes": COOLDOWN_MINUTES - (ctx.time_since_last_decision or 0)}],
                f"Target {ctx.target} in cooldown ({ctx.time_since_last_decision}min ago) - avoiding spam"
            )
        
        # RULE 3: Score zero con no TI signals = MONITOR (probabilmente benigno)
        if ctx.unified_score < 10 and not ctx.individual_scores.get('ti', 0):
            return (
                "monitor",
                [{"action": "monitor", "duration": "1h"}],
                f"Very low risk ({ctx.unified_score}/100) with no TI signals - passive monitoring"
            )
        
        # RULE 4: Solo DevSecOps alto (code issue, non network threat) = NOTIFY solo
        if (ctx.individual_scores.get('devsecops', 0) > 70 and 
            all(s == 0 for k, s in ctx.individual_scores.items() if k != 'devsecops')):
            return (
                "notify",
                [{"action": "notify", "channel": "telegram", "priority": "medium",
                  "message": f"Code vulnerability detected: DevSecOps score {ctx.individual_scores['devsecops']}/100"}],
                "Code issue only (not network threat) - notify without ban"
            )
        
        return None  # Nessuna special rule applicabile
    
    # ============================================================
    # MAIN DECISION LOGIC
    # ============================================================
    
    def make_decision(self, assessment) -> Dict:
        """
        Prende decisione avanzata basata su assessment e contesto.
        
        Returns:
            Dict con:
            - action_type: str (ban, isolate, investigate, notify, monitor, no_action)
            - actions: List[Dict]
            - confidence: float (0-1)
            - reason: str
            - context: dict
        """
        # 1. Build context
        ctx = self._build_context(assessment)
        
        # 2. Check special rules (possono bypassare tree)
        special = self._apply_special_rules(ctx)
        if special:
            action_type, actions, reason = special
            confidence = self._calculate_confidence(ctx)
            
            logger.info(
                f"[DECISION] Special rule applied for {ctx.target}: {action_type}"
            )
            
            return {
                'action_type': action_type,
                'actions': actions,
                'confidence': confidence,
                'reason': reason,
                'context': {
                    'unified_score': ctx.unified_score,
                    'risk_level': ctx.risk_level,
                    'individual_scores': ctx.individual_scores,
                    'is_whitelisted': ctx.is_whitelisted,
                    'in_cooldown': ctx.in_cooldown,
                    'recent_decisions': ctx.recent_decisions_count
                },
                'special_rule': True
            }
        
        # 3. Calcola confidence
        confidence = self._calculate_confidence(ctx)
        
        # 4. Se confidence troppo bassa, fallback a MONITOR
        if confidence < MIN_CONFIDENCE_FOR_ACTION:
            return {
                'action_type': 'monitor',
                'actions': [{"action": "monitor", "duration": "2h", "reason": "low_confidence"}],
                'confidence': confidence,
                'reason': f"Low confidence ({confidence}) - passive monitoring only",
                'context': self._context_to_dict(ctx),
                'special_rule': False
            }
        
        # 5. Decision tree avanzato basato su score + combinazione fattori
        score = ctx.unified_score
        scores = ctx.individual_scores
        
        # CRITICAL (90-100): ban + isolate + investigate + notify
        if score >= RISK_THRESHOLDS['critical']:
            # Se TI score molto alto, ban permanente + investigation profonda
            if scores.get('ti', 0) >= 80:
                actions = [
                    {"action": "ban", "target": ctx.target, "duration": "permanent", "reason": "high_TI_confidence"},
                    {"action": "isolate", "target": ctx.target},
                    {"action": "investigate", "pipeline": "full", "target": ctx.target},
                    {"action": "notify", "channel": "telegram", "priority": "critical",
                     "message": f"🚨 CRITICAL: {ctx.target} confirmed malicious (TI score {scores['ti']}/100)"}
                ]
                reason = f"CRITICAL risk ({score}/100) with high TI confidence - immediate containment"
            else:
                actions = [
                    {"action": "ban", "target": ctx.target, "duration": "72h"},
                    {"action": "isolate", "target": ctx.target},
                    {"action": "investigate", "pipeline": "full", "target": ctx.target},
                    {"action": "notify", "channel": "telegram", "priority": "critical"}
                ]
                reason = f"CRITICAL risk ({score}/100) - immediate containment and investigation"
            
            action_type = "ban"
        
        # HIGH (70-89): ban temporaneo + investigate
        elif score >= RISK_THRESHOLDS['high']:
            # Se Zero Trust score alto, aggiungi terminate sessions
            actions = [
                {"action": "ban", "target": ctx.target, "duration": "24h"},
                {"action": "investigate", "pipeline": "full", "target": ctx.target},
                {"action": "notify", "channel": "telegram", "priority": "high"}
            ]
            
            if scores.get('zero_trust', 0) >= 60:
                actions.append({"action": "terminate_sessions", "target": ctx.target, "reason": "high_zt_risk"})
            
            reason = f"HIGH risk ({score}/100) - temporary ban and investigation"
            action_type = "investigate"
        
        # MEDIUM (40-69): investigate + monitor
        elif score >= RISK_THRESHOLDS['medium']:
            actions = [
                {"action": "investigate", "pipeline": "run", "target": ctx.target},
                {"action": "monitor", "target": ctx.target, "duration": "24h"}
            ]
            
            # Se behavioral score alto, usa baseline pipeline
            if scores.get('behavioral', 0) >= 50:
                actions[0] = {"action": "investigate", "pipeline": "baseline", "target": ctx.target}
            
            reason = f"MEDIUM risk ({score}/100) - investigation and monitoring"
            action_type = "investigate"
        
        # LOW (0-39): monitor only
        else:
            actions = [{"action": "monitor", "target": ctx.target, "duration": "1h"}]
            reason = f"LOW risk ({score}/100) - passive monitoring only"
            action_type = "monitor"
        
        logger.info(
            f"[DECISION] {action_type} for {ctx.target} "
            f"(score={score}/100, confidence={confidence})"
        )
        
        return {
            'action_type': action_type,
            'actions': actions,
            'confidence': confidence,
            'reason': reason,
            'context': self._context_to_dict(ctx),
            'special_rule': False
        }
    
    def _context_to_dict(self, ctx: DecisionContext) -> Dict:
        """Converte contesto in dict per salvataggio"""
        return {
            'unified_score': ctx.unified_score,
            'risk_level': ctx.risk_level,
            'individual_scores': ctx.individual_scores,
            'factors': ctx.factors,
            'is_whitelisted': ctx.is_whitelisted,
            'in_cooldown': ctx.in_cooldown,
            'recent_decisions': ctx.recent_decisions_count,
            'time_since_last': ctx.time_since_last_decision
        }
    
    # ============================================================
    # UTILITY
    # ============================================================
    
    def get_decision_stats(self) -> Dict:
        """Statistiche decisionali"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute("""
                    SELECT action_type, COUNT(*) 
                    FROM autopilot_decisions
                    GROUP BY action_type
                """)
                by_type = dict(cursor.fetchall())
                
                cursor = conn.execute("""
                    SELECT COUNT(*) FROM autopilot_decisions
                    WHERE timestamp > datetime('now', '-24 hours')
                """)
                last_24h = cursor.fetchone()[0]
                
                return {
                    'by_action_type': by_type,
                    'last_24h': last_24h,
                    'whitelist_size': len(self.whitelist)
                }
        except Exception as e:
            return {'error': str(e)}


# Singleton
_decision_engine_instance = None

def get_decision_engine() -> EnhancedDecisionEngine:
    global _decision_engine_instance
    if _decision_engine_instance is None:
        _decision_engine_instance = EnhancedDecisionEngine()
    return _decision_engine_instance
