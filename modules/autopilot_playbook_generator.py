"""
AI Autopilot v2 - Dynamic Playbook Generator (FASE 31 - Step 4)

Genera playbook dinamici in tempo reale basati su:
- Tipo evento e pattern rilevato
- Target e contesto
- Risk score e factors
- History decisioni precedenti
- Moduli disponibili

NO YAML statici: ogni playbook è costruito su misura.

Author: Nanobot Team
Version: 1.0.0
"""

import logging
import json
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

logger = logging.getLogger("autopilot.playbook")


class PlaybookScenario(Enum):
    """Scenari di attacco predefiniti per template"""
    BRUTE_FORCE = "brute_force"
    C2_COMMUNICATION = "c2_communication"
    DATA_EXFILTRATION = "data_exfiltration"
    MALWARE_DETECTED = "malware_detected"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    PHISHING_ATTACK = "phishing_attack"
    VULNERABILITY_EXPLOIT = "vulnerability_exploit"
    SUSPICIOUS_BEHAVIOR = "suspicious_behavior"
    UNKNOWN_THREAT = "unknown_threat"
    GENERIC_RESPONSE = "generic_response"


@dataclass
class PlaybookStep:
    """Singolo step di un playbook"""
    order: int
    action: str
    module: str  # modulo che esegue l'azione
    parameters: Dict[str, Any] = field(default_factory=dict)
    condition: Optional[str] = None  # condizione opzionale per esecuzione
    on_failure: Optional[str] = None  # azione da eseguire se fallisce
    description: str = ""
    
    def to_dict(self) -> Dict:
        return {
            'order': self.order,
            'action': self.action,
            'module': self.module,
            'parameters': self.parameters,
            'condition': self.condition,
            'on_failure': self.on_failure,
            'description': self.description
        }


@dataclass
class Playbook:
    """Playbook completo generato dinamicamente"""
    playbook_id: str
    scenario: str
    target: str
    target_type: str
    title: str
    description: str
    steps: List[PlaybookStep] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    estimated_duration_minutes: int = 0
    
    def to_dict(self) -> Dict:
        return {
            'playbook_id': self.playbook_id,
            'scenario': self.scenario,
            'target': self.target,
            'target_type': self.target_type,
            'title': self.title,
            'description': self.description,
            'steps': [s.to_dict() for s in self.steps],
            'metadata': self.metadata,
            'created_at': self.created_at,
            'estimated_duration_minutes': self.estimated_duration_minutes,
            'total_steps': len(self.steps)
        }


class PlaybookGenerator:
    """Generatore di playbook dinamici"""
    
    def __init__(self):
        self._scenario_templates = self._load_scenario_templates()
        logger.info("[PLAYBOOK] Generator initialized")
    
    # ================================================================
    # SCENARIO DETECTION
    # ================================================================
    
    def _detect_scenario(self, assessment, decision) -> PlaybookScenario:
        """
        Rileva scenario di attacco basandosi su:
        - Factors dall'assessment
        - Individual scores
        - Action type dalla decisione
        - Target type
        """
        factors = assessment.factors or []
        scores = {
            'devsecops': assessment.devsecops_score,
            'zero_trust': assessment.zero_trust_score,
            'correlation': assessment.correlation_score,
            'ti': assessment.ti_score,
            'autoban': assessment.autoban_score,
            'behavioral': assessment.xdr_score
        }
        
        # Unisci factors in stringa per pattern matching
        factors_text = " ".join(f.lower() for f in factors)
        
        # RULE 1: TI score molto alto + correlation → C2 Communication
        if scores['ti'] >= 80 and scores['correlation'] > 0:
            if 'malicious' in factors_text or 'c2' in factors_text:
                return PlaybookScenario.C2_COMMUNICATION
        
        # RULE 2: DevSecOps score alto → Vulnerability Exploit
        if scores['devsecops'] >= 70 and scores['ti'] < 50:
            return PlaybookScenario.VULNERABILITY_EXPLOIT
        
        # RULE 3: Zero Trust score alto → Privilege Escalation
        if scores['zero_trust'] >= 70 and assessment.target_type == "user":
            return PlaybookScenario.PRIVILEGE_ESCALATION
        
        # RULE 4: Behavioral score alto → Suspicious Behavior
        if scores['behavioral'] >= 60:
            return PlaybookScenario.SUSPICIOUS_BEHAVIOR
        
        # RULE 5: High correlation + behavioral → Lateral Movement
        if scores['correlation'] >= 60 and scores['behavioral'] >= 40:
            return PlaybookScenario.LATERAL_MOVEMENT
        
        # RULE 6: TI con phishing keywords
        if 'phishing' in factors_text or 'malware' in factors_text:
            if 'phishing' in factors_text:
                return PlaybookScenario.PHISHING_ATTACK
            return PlaybookScenario.MALWARE_DETECTED
        
        # RULE 7: Data exfiltration (comportamentale + volume)
        if 'exfiltration' in factors_text or 'data_leak' in factors_text:
            return PlaybookScenario.DATA_EXFILTRATION
        
        # RULE 8: Brute force (molti alert ripetuti)
        if 'brute' in factors_text or 'login' in factors_text:
            return PlaybookScenario.BRUTE_FORCE
        
        # RULE 9: Generic threat con action ban
        action_type = decision.action_type.value if hasattr(decision.action_type, 'value') else str(decision.action_type)
        if action_type in ['ban', 'isolate'] and assessment.unified_risk_score >= 70:
            return PlaybookScenario.UNKNOWN_THREAT
        
        # Default: generic response
        return PlaybookScenario.GENERIC_RESPONSE
    
    # ================================================================
    # TEMPLATE DEFINITIONS
    # ================================================================
    
    def _load_scenario_templates(self) -> Dict[PlaybookScenario, List[Dict]]:
        """
        Template di playbook per ogni scenario.
        Ogni template è una lista di step che verranno personalizzati.
        """
        return {
            PlaybookScenario.BRUTE_FORCE: [
                {'action': 'ban', 'module': 'autoban', 'parameters': {'duration': '1h'},
                 'description': 'Ban temporaneo IP (1h)'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'host', 'depth': 'deep'},
                 'description': 'Investigazione host target'},
                {'action': 'check_logs', 'module': 'elasticsearch',
                 'parameters': {'query': 'authentication failures', 'window': '1h'},
                 'description': 'Query login falliti ultima ora'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'high', 'template': 'brute_force'},
                 'description': 'Notifica SOC con pattern brute force'},
                {'action': 'monitor', 'module': 'watchdog',
                 'parameters': {'duration': '24h', 'alert_threshold': 5},
                 'description': 'Monitoraggio attivo 24h'}
            ],
            
            PlaybookScenario.C2_COMMUNICATION: [
                {'action': 'isolate', 'module': 'zero_trust',
                 'parameters': {'level': 'network', 'reason': 'c2_detected'},
                 'description': 'Isolamento rete immediato'},
                {'action': 'ban', 'module': 'autoban',
                 'parameters': {'duration': 'permanent'},
                 'description': 'Ban permanente IP C2'},
                {'action': 'capture_traffic', 'module': 'pcap_engine',
                 'parameters': {'duration': '300s', 'filter': 'c2'},
                 'description': 'Cattura traffico per analisi forense'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'full', 'depth': 'max'},
                 'description': 'Investigazione completa con enrichment'},
                {'action': 'correlate', 'module': 'correlation_engine',
                 'parameters': {'lookback_hours': 72},
                 'description': 'Correlazione con eventi ultimi 3 giorni'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'critical', 'template': 'c2'},
                 'description': 'Alert critico SOC'},
                {'action': 'ti_enrich', 'module': 'ti_lookup',
                 'parameters': {'full_report': True},
                 'description': 'Report TI completo'}
            ],
            
            PlaybookScenario.DATA_EXFILTRATION: [
                {'action': 'isolate', 'module': 'zero_trust',
                 'parameters': {'level': 'network'},
                 'description': 'Isolamento immediato'},
                {'action': 'capture_traffic', 'module': 'pcap_engine',
                 'parameters': {'duration': '600s'},
                 'description': 'Cattura traffico esteso'},
                {'action': 'analyze_volume', 'module': 'network_analysis',
                 'parameters': {'baseline_compare': True},
                 'description': 'Analisi volume vs baseline'},
                {'action': 'forensic_snapshot', 'module': 'osquery',
                 'parameters': {'type': 'full'},
                 'description': 'Snapshot forense host'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'full'},
                 'description': 'Investigazione completa'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'critical', 'escalation': True},
                 'description': 'Escalation SOC + management'}
            ],
            
            PlaybookScenario.MALWARE_DETECTED: [
                {'action': 'isolate', 'module': 'zero_trust',
                 'parameters': {'level': 'host'},
                 'description': 'Quarantena host'},
                {'action': 'scan', 'module': 'antivirus',
                 'parameters': {'type': 'full'},
                 'description': 'Scan completo antivirus'},
                {'action': 'capture_artifacts', 'module': 'forensics',
                 'parameters': {'type': 'memory+disk'},
                 'description': 'Cattura artefatti forensi'},
                {'action': 'vt_submit', 'module': 'virustotal',
                 'parameters': {'auto_submit': True},
                 'description': 'Submit automatico a VirusTotal'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'host'},
                 'description': 'Investigazione host'},
                {'action': 'ti_correlate', 'module': 'threat_tracking',
                 'parameters': {'find_similar': True},
                 'description': 'Correlazione con threat actors conosciuti'}
            ],
            
            PlaybookScenario.PRIVILEGE_ESCALATION: [
                {'action': 'terminate_sessions', 'module': 'zero_trust',
                 'parameters': {'user_sessions': True},
                 'description': 'Termina tutte le sessioni utente'},
                {'action': 'revoke_credentials', 'module': 'zero_trust',
                 'parameters': {'temporary': True, 'duration': '24h'},
                 'description': 'Revoca temporanea credenziali'},
                {'action': 'audit_logs', 'module': 'elasticsearch',
                 'parameters': {'user_events': True, 'window': '24h'},
                 'description': 'Audit eventi utente ultime 24h'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'user', 'depth': 'deep'},
                 'description': 'Investigazione utente approfondita'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'critical', 'include_admin': True},
                 'description': 'Notifica admin + SOC'}
            ],
            
            PlaybookScenario.LATERAL_MOVEMENT: [
                {'action': 'network_map', 'module': 'network_analysis',
                 'parameters': {'scope': 'segment'},
                 'description': 'Mappa segmenti di rete coinvolti'},
                {'action': 'isolate_segment', 'module': 'firewall',
                 'parameters': {'action': 'quarantine'},
                 'description': 'Quarantena segmento'},
                {'action': 'correlate', 'module': 'correlation_engine',
                 'parameters': {'lookback_hours': 48, 'scope': 'network'},
                 'description': 'Correlazione eventi rete 48h'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'campaign', 'targets': 'multi'},
                 'description': 'Investigazione campagna multi-target'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'critical', 'template': 'lateral_movement'},
                 'description': 'Alert lateral movement'}
            ],
            
            PlaybookScenario.PHISHING_ATTACK: [
                {'action': 'block_url', 'module': 'anti_phishing',
                 'parameters': {'add_to_blacklist': True},
                 'description': 'Block URL phishing'},
                {'action': 'check_brand', 'module': 'brand_manager',
                 'parameters': {'auto_report': True},
                 'description': 'Verifica brand impersonation'},
                {'action': 'scan_email', 'module': 'phishing_monitor',
                 'parameters': {'deep_analysis': True},
                 'description': 'Analisi profonda email'},
                {'action': 'notify_users', 'module': 'telegram_alert',
                 'parameters': {'broadcast': True, 'template': 'phishing_warning'},
                 'description': 'Avviso utenti organizzazione'},
                {'action': 'ti_correlate', 'module': 'phishing_ti_correlator',
                 'parameters': {'find_campaigns': True},
                 'description': 'Correlazione con campagne phishing note'}
            ],
            
            PlaybookScenario.VULNERABILITY_EXPLOIT: [
                {'action': 'devsecops_scan', 'module': 'devsecops_engine',
                 'parameters': {'scope': 'target'},
                 'description': 'Scan DevSecOps mirato'},
                {'action': 'patch_check', 'module': 'dependency_scanner',
                 'parameters': {'cve_lookup': True},
                 'description': 'Verifica patch CVE'},
                {'action': 'waf_rule', 'module': 'firewall',
                 'parameters': {'action': 'block_exploit_pattern'},
                 'description': 'Regola WAF per exploit pattern'},
                {'action': 'monitor_attempts', 'module': 'suricata',
                 'parameters': {'alert_on_attempt': True},
                 'description': 'Monitor tentativi exploit'},
                {'action': 'notify_devs', 'module': 'telegram_alert',
                 'parameters': {'target': 'dev_team', 'priority': 'high'},
                 'description': 'Notifica team sviluppo'}
            ],
            
            PlaybookScenario.SUSPICIOUS_BEHAVIOR: [
                {'action': 'baseline_check', 'module': 'persona_engine',
                 'parameters': {'window': '24h'},
                 'description': 'Check baseline comportamentale'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'baseline'},
                 'description': 'Investigazione baseline'},
                {'action': 'monitor_extended', 'module': 'watchdog',
                 'parameters': {'duration': '48h', 'intensity': 'high'},
                 'description': 'Monitoraggio intensificato 48h'},
                {'action': 'ti_enrich', 'module': 'ti_lookup',
                 'parameters': {'async': True},
                 'description': 'Enrichment TI asincrono'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'medium', 'template': 'behavioral'},
                 'description': 'Notifica SOC'}
            ],
            
            PlaybookScenario.UNKNOWN_THREAT: [
                {'action': 'ban', 'module': 'autoban',
                 'parameters': {'duration': '24h'},
                 'description': 'Ban temporaneo (24h)'},
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'full'},
                 'description': 'Investigazione completa'},
                {'action': 'ti_lookup', 'module': 'ti_lookup',
                 'parameters': {'full_scan': True},
                 'description': 'Lookup TI completo'},
                {'action': 'notify', 'module': 'telegram_alert',
                 'parameters': {'priority': 'high'},
                 'description': 'Notifica SOC'}
            ],
            
            PlaybookScenario.GENERIC_RESPONSE: [
                {'action': 'investigate', 'module': 'auto_investigate',
                 'parameters': {'pipeline': 'run'},
                 'description': 'Investigazione base'},
                {'action': 'monitor', 'module': 'watchdog',
                 'parameters': {'duration': '24h'},
                 'description': 'Monitoraggio 24h'}
            ]
        }
    
    # ================================================================
    # MAIN GENERATION METHOD
    # ================================================================
    
    def generate_playbook(self, assessment, decision) -> Playbook:
        """
        Genera playbook dinamico basato su assessment e decisione.
        
        Args:
            assessment: RiskAssessment con factors e scores
            decision: Decision con action_type e context
            
        Returns:
            Playbook con steps ordinati
        """
        # Detect scenario
        scenario = self._detect_scenario(assessment, decision)
        
        # Genera ID univoco
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        target_safe = assessment.target.replace('.', '_').replace(':', '_')[:20]
        playbook_id = f"pb_{timestamp}_{target_safe}_{scenario.value}"
        
        # Ottieni template
        template_steps = self._scenario_templates.get(
            scenario, 
            self._scenario_templates[PlaybookScenario.GENERIC_RESPONSE]
        )
        
        # Costruisci steps personalizzati
        steps = []
        for i, step_data in enumerate(template_steps, 1):
            # Personalizza parametri con target e contesto
            params = step_data.get('parameters', {}).copy()
            
            # Aggiungi target ai parametri se non presente
            if 'target' not in params:
                params['target'] = assessment.target
            
            # Aggiungi context metadata
            params['_context'] = {
                'unified_score': assessment.unified_risk_score,
                'risk_level': assessment.risk_level.value if hasattr(assessment.risk_level, 'value') else str(assessment.risk_level),
                'decision_confidence': decision.confidence
            }
            
            step = PlaybookStep(
                order=i,
                action=step_data['action'],
                module=step_data['module'],
                parameters=params,
                description=step_data.get('description', '')
            )
            steps.append(step)
        
        # Calcola durata stimata (base: 5 min per step)
        estimated_duration = len(steps) * 5
        
        # Metadata playbook
        metadata = {
            'scenario': scenario.value,
            'decision_id': decision.decision_id,
            'decision_action': decision.action_type.value if hasattr(decision.action_type, 'value') else str(decision.action_type),
            'individual_scores': {
                'devsecops': assessment.devsecops_score,
                'zero_trust': assessment.zero_trust_score,
                'correlation': assessment.correlation_score,
                'ti': assessment.ti_score,
                'autoban': assessment.autoban_score,
                'behavioral': assessment.xdr_score
            },
            'factors_count': len(assessment.factors),
            'auto_generated': True
        }
        
        # Title e description dinamiche
        title = f"📋 {scenario.value.replace('_', ' ').title()} Response"
        description = (
            f"Dynamic playbook for {scenario.value.replace('_', ' ')} on target "
            f"{assessment.target} ({assessment.target_type}). "
            f"Risk: {assessment.unified_risk_score:.1f}/100, "
            f"Decision: {decision.action_type.value if hasattr(decision.action_type, 'value') else decision.action_type}."
        )
        
        playbook = Playbook(
            playbook_id=playbook_id,
            scenario=scenario.value,
            target=assessment.target,
            target_type=assessment.target_type,
            title=title,
            description=description,
            steps=steps,
            metadata=metadata,
            estimated_duration_minutes=estimated_duration
        )
        
        logger.info(
            f"[PLAYBOOK] Generated {playbook_id} for scenario {scenario.value}: "
            f"{len(steps)} steps, est. {estimated_duration} min"
        )
        
        return playbook
    
    # ================================================================
    # UTILITY METHODS
    # ================================================================
    
    def list_scenarios(self) -> List[Dict]:
        """Lista scenari disponibili con numero step"""
        result = []
        for scenario, steps in self._scenario_templates.items():
            result.append({
                'scenario': scenario.value,
                'steps_count': len(steps),
                'estimated_minutes': len(steps) * 5
            })
        return result
    
    def get_scenario_template(self, scenario_name: str) -> Optional[List[Dict]]:
        """Ritorna template di uno scenario specifico"""
        try:
            scenario = PlaybookScenario(scenario_name)
            return self._scenario_templates.get(scenario, [])
        except ValueError:
            return None


# Singleton
_playbook_gen_instance = None

def get_playbook_generator() -> PlaybookGenerator:
    global _playbook_gen_instance
    if _playbook_gen_instance is None:
        _playbook_gen_instance = PlaybookGenerator()
    return _playbook_gen_instance
