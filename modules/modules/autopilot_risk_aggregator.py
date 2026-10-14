"""
AI Autopilot v2 - Risk Aggregator (FASE 31 - Step 2)

Aggrega risk scores reali da 6 moduli esistenti:
1. devsecops_engine → code vulnerability score
2. zero_trust_engine → device trust score  
3. correlation_engine → threat correlation score
4. autoban → IP reputation
5. threat_tracking/ti_lookup → TI score
6. profile → behavioral risk

Ogni score è normalizzato in range 0-100.
Ogni score ha un "factor" che spiega perché ha quel valore.

Author: Nanobot Team
Version: 1.0.0
"""

import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger("autopilot.aggregator")

# Pesi configurabili per l'aggregazione
# Somma non deve essere 100, viene normalizzata
RISK_WEIGHTS = {
    'devsecops': 0.15,      # Code security
    'zero_trust': 0.20,     # Device/session trust
    'correlation': 0.20,    # Multi-source correlation
    'autoban': 0.15,        # IP reputation
    'ti_lookup': 0.20,      # Threat Intelligence
    'behavioral': 0.10      # Behavioral analysis
}


@dataclass
class AggregatedRisk:
    """Risultato aggregazione risk scores"""
    target: str
    target_type: str
    unified_score: float = 0.0
    risk_level: str = "low"
    individual_scores: Dict[str, float] = field(default_factory=dict)
    factors: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


class RiskAggregator:
    """Aggregatore risk scores multi-modulo"""
    
    def __init__(self):
        self._devsecops_engine = None
        self._zt_engine = None
        self._ti_lookup = None
        self._autoban = None
        self._correlation_engine = None
        self._profile = None
        logger.info("[AGGREGATOR] Initialized")
    
    # ================================================================
    # LAZY IMPORTS (per evitare circular imports e startup lento)
    # ================================================================
    
    def _get_devsecops(self):
        if self._devsecops_engine is None:
            try:
                from modules.devsecops_engine import DevSecOpsEngine
                self._devsecops_engine = DevSecOpsEngine()
            except Exception as e:
                logger.warning(f"[AGGREGATOR] DevSecOps import failed: {e}")
        return self._devsecops_engine
    
    def _get_zt(self):
        if self._zt_engine is None:
            try:
                from modules.zero_trust_engine import get_zt_engine
                self._zt_engine = get_zt_engine()
            except Exception as e:
                logger.warning(f"[AGGREGATOR] Zero Trust import failed: {e}")
        return self._zt_engine
    
    def _get_ti(self):
        if self._ti_lookup is None:
            try:
                from modules.threat_tracking import ti_lookup
                self._ti_lookup = ti_lookup
            except Exception as e:
                logger.warning(f"[AGGREGATOR] TI Lookup import failed: {e}")
        return self._ti_lookup
    
    def _get_autoban(self):
        if self._autoban is None:
            try:
                import modules.autoban as autoban
                self._autoban = autoban
            except Exception as e:
                logger.warning(f"[AGGREGATOR] Autoban import failed: {e}")
        return self._autoban
    
    def _get_correlation(self):
        if self._correlation_engine is None:
            try:
                import modules.correlation_engine as corr
                self._correlation_engine = corr
            except Exception as e:
                logger.warning(f"[AGGREGATOR] Correlation import failed: {e}")
        return self._correlation_engine
    
    def _get_profile(self):
        if self._profile is None:
            try:
                import modules.profile as profile
                self._profile = profile
            except Exception as e:
                logger.warning(f"[AGGREGATOR] Profile import failed: {e}")
        return self._profile
    
    # ================================================================
    # SINGOLI SCORE COLLECTORS
    # ================================================================
    
    def _collect_devsecops_score(self) -> Tuple[float, str]:
        """
        Ottiene DevSecOps score dall'ultimo scan.
        Score: 100 = perfetto, 0 = pieno di issues.
        Rischio: 100 - score (inversione)
        """
        try:
            engine = self._get_devsecops()
            if not engine:
                return 0.0, "devsecops: unavailable"
            
            latest = engine.get_latest_scan()
            if not latest:
                return 0.0, "devsecops: no scan yet"
            
            score = latest.get('score', 100)
            # Inversione: score 100 = rischio 0, score 0 = rischio 100
            risk = max(0, min(100, 100 - score))
            issues_count = latest.get('total_issues', 0)
            
            return risk, f"devsecops: score={score}/100 ({issues_count} issues)"
        
        except Exception as e:
            logger.error(f"[AGGREGATOR] DevSecOps error: {e}")
            return 0.0, f"devsecops: error ({str(e)[:50]})"
    
    def _collect_zt_score(self, target: str, target_type: str) -> Tuple[float, str]:
        """
        Ottiene Zero Trust risk score.
        Per IP: cerca sessioni attive con quell'IP e valuta risk.
        Per user: valuta identità e sessioni.
        """
        try:
            zt = self._get_zt()
            if not zt:
                return 0.0, "zero_trust: unavailable"
            
            if target_type == "ip":
                # Cerca sessioni con questo IP
                sessions = zt.get_active_sessions(limit=100)
                ip_sessions = [s for s in sessions if s.get('ip_address') == target]
                
                if not ip_sessions:
                    return 0.0, f"zero_trust: no active sessions for IP {target}"
                
                # Valuta rischio sessioni
                max_risk = 0
                for session in ip_sessions:
                    session_id = session.get('session_id')
                    if session_id:
                        try:
                            eval_result = zt.evaluate_risk(session_id)
                            risk_score = eval_result.get('risk_score', 0)
                            max_risk = max(max_risk, risk_score)
                        except Exception:
                            pass
                
                return float(max_risk), f"zero_trust: {len(ip_sessions)} sessions, max_risk={max_risk}"
            
            elif target_type == "user":
                identity = zt.get_identity(target)
                if not identity:
                    return 0.0, f"zero_trust: no identity for user {target}"
                
                # Conta alert per questo user
                alerts = zt.get_recent_alerts(hours=24, limit=50)
                user_alerts = [a for a in alerts if a.get('username') == target]
                alert_count = len(user_alerts)
                
                # Bloccato?
                if identity.get('blocked', False):
                    return 100.0, f"zero_trust: user BLOCKED ({identity.get('block_reason')})"
                
                # Trust level → risk
                trust_level = identity.get('trust_level', 'unknown')
                trust_risk = {
                    'verified': 5,
                    'high': 20,
                    'medium': 50,
                    'low': 75,
                    'untrusted': 95,
                    'unknown': 60
                }.get(trust_level, 50)
                
                # Aggiungi peso alerts
                alert_penalty = min(30, alert_count * 5)
                total_risk = min(100, trust_risk + alert_penalty)
                
                return float(total_risk), f"zero_trust: trust={trust_level}, alerts={alert_count}"
            
            return 0.0, f"zero_trust: unknown target_type {target_type}"
        
        except Exception as e:
            logger.error(f"[AGGREGATOR] Zero Trust error: {e}")
            return 0.0, f"zero_trust: error ({str(e)[:50]})"
    
    def _collect_correlation_score(self, target: str) -> Tuple[float, str]:
        """
        Ottiene correlation score: quanto il target è correlato con altri eventi.
        Usa correlate_by_ip per vedere se IP appare in multi-vector attacks.
        """
        try:
            corr = self._get_correlation()
            if not corr:
                return 0.0, "correlation: unavailable"
            
            # detect_multi_vector ritorna lista di attacchi multi-vector
            multi_vectors = corr.detect_multi_vector(hours=24)
            
            if not multi_vectors:
                return 0.0, "correlation: no multi-vector attacks in 24h"
            
            # Conta quante volte il target appare in multi-vector
            target_occurrences = 0
            total_vectors = len(multi_vectors)
            
            for vector in multi_vectors:
                # Struttura tipica: dict con 'ips' o 'source_ip'
                ips = vector.get('ips', []) or vector.get('source_ips', [])
                source_ip = vector.get('source_ip')
                
                if source_ip == target or target in ips:
                    target_occurrences += 1
            
            if target_occurrences == 0:
                return 0.0, f"correlation: IP not in {total_vectors} multi-vector attacks"
            
            # Risk proporzionale a occorrenze (max 100 con 10+ occorrenze)
            risk = min(100, (target_occurrences / max(1, total_vectors)) * 100 * 5)
            
            return float(risk), f"correlation: in {target_occurrences}/{total_vectors} multi-vector attacks"
        
        except Exception as e:
            logger.error(f"[AGGREGATOR] Correlation error: {e}")
            return 0.0, f"correlation: error ({str(e)[:50]})"
    
    def _collect_autoban_score(self, target: str) -> Tuple[float, str]:
        """
        Ottiene IP reputation da autoban/config.
        autoban_if_needed(ip) ritorna dict con 'should_ban' e 'risk_score'.
        """
        try:
            autoban = self._get_autoban()
            if not autoban:
                return 0.0, "autoban: unavailable"
            
            # autoban_if_needed può effettivamente bannare, quindi facciamo solo check
            # Cerca se IP è già in blacklist/banned
            # Load config per vedere thresholds
            try:
                config = autoban.load_config()
                threshold = config.get('threshold', 70)
            except:
                threshold = 70
            
            # Non possiamo chiamare autoban_if_needed perché potrebbe bannare davvero
            # Torniamo 0 con nota "need live check"
            return 0.0, f"autoban: threshold={threshold} (live check skipped to avoid side effects)"
        
        except Exception as e:
            logger.error(f"[AGGREGATOR] Autoban error: {e}")
            return 0.0, f"autoban: error ({str(e)[:50]})"
    
    def _collect_ti_score(self, target: str, target_type: str) -> Tuple[float, str]:
        """
        Ottiene Threat Intelligence score da ti_lookup.
        lookup_ip(ip) → dict con abuse_reports, threat_score, malicious_count.
        """
        try:
            ti = self._get_ti()
            if not ti:
                return 0.0, "ti_lookup: unavailable"
            
            if target_type == "ip":
                result = ti.lookup_ip(target)
            elif target_type == "domain":
                result = ti.lookup_domain(target)
            elif target_type == "ja3":
                result = ti.lookup_ja3(target)
            elif target_type == "asn":
                result = ti.lookup_asn(target)
            else:
                return 0.0, f"ti_lookup: unsupported type {target_type}"
            
            if not result or not isinstance(result, dict):
                return 0.0, f"ti_lookup: no data for {target}"
            
            # Estrai score da vari campi possibili
            # Diversi feed hanno strutture diverse
            ti_score = 0
            factors_ti = []
            
            # AbuseIPDB confidence
            if 'confidence' in result:
                confidence = result.get('confidence', 0)
                ti_score = max(ti_score, confidence)
                factors_ti.append(f"abuse_conf={confidence}")
            
            # Malicious count
            if 'malicious' in result or 'malicious_count' in result:
                mal_count = result.get('malicious', result.get('malicious_count', 0))
                # Scale: 1 malicious = 30, 5+ malicious = 90
                mal_risk = min(90, mal_count * 20)
                ti_score = max(ti_score, mal_risk)
                factors_ti.append(f"malicious={mal_count}")
            
            # Threat categories
            categories = result.get('categories', []) or result.get('tags', [])
            if categories:
                # Ogni categoria aggiunge rischio
                cat_risk = min(40, len(categories) * 10)
                ti_score = max(ti_score, cat_risk)
                factors_ti.append(f"categories={len(categories)}")
            
            # VirusTotal positives
            if 'positives' in result or 'vt_positives' in result:
                positives = result.get('positives', result.get('vt_positives', 0))
                vt_risk = min(90, positives * 15)
                ti_score = max(ti_score, vt_risk)
                factors_ti.append(f"vt_pos={positives}")
            
            factor_str = ", ".join(factors_ti) if factors_ti else "no TI signals"
            return float(min(100, ti_score)), f"ti_lookup: {factor_str} (score={ti_score})"
        
        except Exception as e:
            logger.error(f"[AGGREGATOR] TI Lookup error: {e}")
            return 0.0, f"ti_lookup: error ({str(e)[:50]})"
    
    def _collect_behavioral_score(self, target: str, target_type: str) -> Tuple[float, str]:
        """
        Ottiene behavioral risk da profile/persona.
        Usa pattern stability e confidence.
        """
        try:
            profile = self._get_profile()
            if not profile:
                return 0.0, "behavioral: unavailable"
            
            if target_type != "ip":
                return 0.0, f"behavioral: only IP supported, got {target_type}"
            
            # is_whitelisted? Se sì, rischio 0
            try:
                if profile.is_whitelisted(target):
                    return 0.0, f"behavioral: {target} is whitelisted"
            except:
                pass
            
            # get_ip_info: ritorna dict con reputazione
            try:
                ip_info = profile.get_ip_info(target)
                if ip_info and isinstance(ip_info, dict):
                    # Cerca score
                    for key in ['risk_score', 'score', 'reputation']:
                        if key in ip_info:
                            score = float(ip_info[key])
                            return score, f"behavioral: ip_info.{key}={score}"
            except:
                pass
            
            return 0.0, "behavioral: no behavioral data"
        
        except Exception as e:
            logger.error(f"[AGGREGATOR] Behavioral error: {e}")
            return 0.0, f"behavioral: error ({str(e)[:50]})"
    
    # ================================================================
    # AGGREGAZIONE PRINCIPALE
    # ================================================================
    
    def aggregate(self, target: str, target_type: str = "ip") -> AggregatedRisk:
        """
        Aggrega tutti i risk scores in un unico score unificato.
        
        Args:
            target: Target da analizzare (IP, host, user, domain, ja3, asn)
            target_type: Tipo di target
            
        Returns:
            AggregatedRisk con unified_score 0-100 e factors
        """
        result = AggregatedRisk(
            target=target,
            target_type=target_type,
            individual_scores={},
            factors=[],
            errors=[]
        )
        
        # Raccogli tutti i singoli scores
        collectors = {
            'devsecops': lambda: self._collect_devsecops_score(),
            'zero_trust': lambda: self._collect_zt_score(target, target_type),
            'correlation': lambda: self._collect_correlation_score(target),
            'autoban': lambda: self._collect_autoban_score(target),
            'ti_lookup': lambda: self._collect_ti_score(target, target_type),
            'behavioral': lambda: self._collect_behavioral_score(target, target_type),
        }
        
        for name, collector in collectors.items():
            try:
                score, factor = collector()
                result.individual_scores[name] = score
                result.factors.append(factor)
            except Exception as e:
                error_msg = f"{name}: unexpected error ({str(e)[:50]})"
                result.errors.append(error_msg)
                result.individual_scores[name] = 0.0
                logger.error(f"[AGGREGATOR] Collector {name} failed: {e}")
        
        # Calcola weighted average
        weighted_sum = 0.0
        weight_total = 0.0
        
        for name, score in result.individual_scores.items():
            weight = RISK_WEIGHTS.get(name, 0.1)
            weighted_sum += score * weight
            weight_total += weight
        
        if weight_total > 0:
            result.unified_score = weighted_sum / weight_total
        else:
            result.unified_score = 0.0
        
        # Determina risk level basato su unified score
        if result.unified_score >= 90:
            result.risk_level = "critical"
        elif result.unified_score >= 70:
            result.risk_level = "high"
        elif result.unified_score >= 40:
            result.risk_level = "medium"
        else:
            result.risk_level = "low"
        
        logger.info(
            f"[AGGREGATOR] {target} ({target_type}): "
            f"unified={result.unified_score:.1f}/100, "
            f"level={result.risk_level}, "
            f"individual={result.individual_scores}"
        )
        
        return result


# Singleton
_aggregator_instance = None


def get_risk_aggregator() -> RiskAggregator:
    """Ritorna istanza singleton del RiskAggregator"""
    global _aggregator_instance
    if _aggregator_instance is None:
        _aggregator_instance = RiskAggregator()
    return _aggregator_instance
