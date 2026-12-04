"""
Dynamic Playbook Engine - Fase 5.2 + 5.3
Motore di esecuzione playbook YAML-based per SOAR
Con supporto trigger Threat Intelligence (AbuseIPDB, GreyNoise)
"""
import os
import yaml
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any
from pathlib import Path

PLAYBOOKS_DIR = "/opt/nanobot/playbooks"
logger = logging.getLogger("nanobot.playbook_engine")


def log_execution(playbook_id, playbook_name, event_ip, actions_results, simulated=False):
    """Registra l'esecuzione di un playbook in un file di audit"""
    log_file = "/opt/nanobot/data/playbook_executions.jsonl"
    os.makedirs(os.path.dirname(log_file), exist_ok=True)
    
    record = {
        "timestamp": datetime.now().isoformat(),
        "playbook_id": playbook_id,
        "playbook_name": playbook_name,
        "target_ip": event_ip,
        "simulated": simulated,
        "actions": [{"action": a.get("action"), "status": a.get("status")} for a in actions_results]
    }
    
    with open(log_file, "a") as f:
        f.write(json.dumps(record) + "\n")

class PlaybookEngine:
    """
    Motore per caricare, validare ed eseguire playbook YAML
    """
    
    def __init__(self):
        self.playbooks = {}
        self.load_all_playbooks()
    
    def load_all_playbooks(self) -> int:
        """
        Carica tutti i playbook dalla directory playbooks/
        Ritorna il numero di playbook caricati
        """
        self.playbooks = {}
        playbooks_path = Path(PLAYBOOKS_DIR)
        
        if not playbooks_path.exists():
            logger.warning(f"Directory playbook non trovata: {PLAYBOOKS_DIR}")
            return 0
        
        loaded = 0
        for yaml_file in playbooks_path.glob("*.yml"):
            try:
                with open(yaml_file, 'r', encoding='utf-8') as f:
                    playbook = yaml.safe_load(f)
                
                # Validazione base
                if self.validate_playbook(playbook):
                    playbook_id = playbook.get('id', yaml_file.stem)
                    playbook['_source_file'] = str(yaml_file)
                    self.playbooks[playbook_id] = playbook
                    loaded += 1
                    logger.info(f"✅ Playbook caricato: {playbook_id} ({playbook.get('name', 'N/A')})")
                else:
                    logger.error(f"❌ Playbook non valido: {yaml_file}")
            except Exception as e:
                logger.error(f"❌ Errore caricamento {yaml_file}: {e}")
        
        return loaded
    
    def validate_playbook(self, playbook: Dict) -> bool:
        """
        Valida la struttura base del playbook
        Supporta sia 'actions' (legacy) che 'steps' (FASE 35)
        """
        # Campi obbligatori di base
        required_fields = ['id', 'name', 'trigger']
        for field in required_fields:
            if field not in playbook:
                logger.error(f"Campo mancante: {field}")
                return False

        # FASE 35: accetta sia 'actions' che 'steps'
        has_actions = 'actions' in playbook
        has_steps = 'steps' in playbook
        
        if not has_actions and not has_steps:
            logger.error("Playbook deve avere 'actions' o 'steps'")
            return False

        # Valida actions se presente
        if has_actions and not isinstance(playbook['actions'], list):
            logger.error("'actions' deve essere una lista")
            return False

        # Valida steps se presente
        if has_steps and not isinstance(playbook['steps'], list):
            logger.error("'steps' deve essere una lista")
            return False

        return True

    def evaluate_trigger(self, playbook: Dict, event: Dict) -> bool:
        """
        Valuta se l'evento soddisfa le condizioni del trigger
        Supporta: severity, mitre_techniques, vectors, reputation, actor_name, geo,
                  min_abuseipdb_score, greynoise_classification (Fase 5.3)
        """
        trigger = playbook.get('trigger', {})
        
        # 1. Severity match
        if 'severity' in trigger:
            event_severity = event.get('severity', '')
            trigger_severity = trigger['severity']
            
            if isinstance(trigger_severity, list):
                if event_severity not in trigger_severity:
                    return False
            else:
                if event_severity != trigger_severity:
                    return False
        
        # 2. MITRE techniques match
        if 'mitre_techniques' in trigger:
            event_techniques = event.get('mitre_techniques', [])
            required_techniques = trigger['mitre_techniques']
            
            if isinstance(required_techniques, list):
                if not any(t in event_techniques for t in required_techniques):
                    return False
            else:
                if required_techniques not in event_techniques:
                    return False
        
        # 3. Vectors match
        if 'vectors' in trigger:
            event_vectors = event.get('vectors', [])
            required_vectors = trigger['vectors']
            
            if isinstance(required_vectors, list):
                if not any(v in event_vectors for v in required_vectors):
                    return False
            else:
                if required_vectors not in event_vectors:
                    return False
        
        # 4. Reputation score
        if 'min_reputation' in trigger:
            event_reputation = event.get('reputation', 0)
            if event_reputation < trigger['min_reputation']:
                return False
        
        # 5. Actor name pattern
        if 'actor_pattern' in trigger:
            event_actor = event.get('actor_name', '')
            pattern = trigger['actor_pattern']
            if pattern not in event_actor:
                return False
        
        # 6. Geographic match
        if 'geo' in trigger:
            event_geo = event.get('geo', '')
            trigger_geo = trigger['geo']
            
            if isinstance(trigger_geo, list):
                if event_geo not in trigger_geo:
                    return False
            else:
                if event_geo != trigger_geo:
                    return False
        
        # 7. AbuseIPDB Score (Fase 5.3)
        if 'min_abuseipdb_score' in trigger:
            try:
                from modules.intel_extended import ti_abuseipdb
                abuse_data = ti_abuseipdb(event.get('ip', ''))
                if abuse_data.get("ok"):
                    actual_score = abuse_data.get("score", 0)
                    required_score = trigger['min_abuseipdb_score']
                    if actual_score < required_score:
                        return False
                else:
                    return False  # Se il lookup fallisce, non matchare
            except Exception:
                return False
        
        # 8. GreyNoise Classification (Fase 5.3)
        if 'greynoise_classification' in trigger:
            try:
                from modules.intel_extended import ti_greynoise
                gn_data = ti_greynoise(event.get('ip', ''))
                if gn_data.get("ok"):
                    actual_classification = gn_data.get("classification", "unknown")
                    required_classification = trigger['greynoise_classification']
                    
                    if isinstance(required_classification, list):
                        if actual_classification not in required_classification:
                            return False
                    else:
                        if actual_classification != required_classification:
                            return False
                else:
                    return False
            except Exception:
                return False
        
        return True
    
    def execute_actions(self, playbook: Dict, event: Dict, simulate: bool = False) -> List[Dict]:
        """
        Esegue le azioni del playbook in sequenza
        Se simulate=True, ritorna solo cosa verrebbe eseguito
        """
        results = []
        actions = playbook.get('actions', [])
        
        for action in actions:
            action_type = action.get('type', 'unknown')
            action_config = action.get('config', {})
            
            try:
                if simulate:
                    result = {
                        'action': action_type,
                        'status': 'SIMULATED',
                        'config': action_config,
                        'timestamp': datetime.now().isoformat()
                    }
                else:
                    result = self._execute_single_action(action_type, action_config, event)
                
                results.append(result)
                
                # Se l'azione fallisce e c'è 'stop_on_failure', interrompi
                if result.get('status') == 'FAILED' and action.get('stop_on_failure', False):
                    logger.warning(f"Playbook {playbook['id']} interrotto per fallimento azione")
                    break
                    
            except Exception as e:
                logger.error(f"Errore esecuzione azione {action_type}: {e}")
                results.append({
                    'action': action_type,
                    'status': 'ERROR',
                    'error': str(e)
                })
        
        return results
    
    def _execute_single_action(self, action_type: str, config: Dict, event: Dict) -> Dict:
        """
        Esegue una singola azione
        """
        timestamp = datetime.now().isoformat()
        
        if action_type == 'telegram_alert':
            return self._action_telegram_alert(config, event, timestamp)
        
        elif action_type == 'auto_ban':
            return self._action_auto_ban(config, event, timestamp)
        
        elif action_type == 'auto_quarantine':
            return self._action_auto_quarantine(config, event, timestamp)
        
        elif action_type == 'log_event':
            return self._action_log_event(config, event, timestamp)
        
        elif action_type == 'notify_email':
            return self._action_notify_email(config, event, timestamp)
        
        else:
            return {
                'action': action_type,
                'status': 'UNSUPPORTED',
                'timestamp': timestamp
            }
    
    def _action_telegram_alert(self, config: Dict, event: Dict, timestamp: str) -> Dict:
        """Invia alert Telegram"""
        try:
            from modules.telegram_alert import send_alert
            message = config.get('message', 'Alert da playbook')
            
            # Sostituisci variabili
            message = message.replace('{ip}', event.get('ip', 'N/A'))
            message = message.replace('{severity}', event.get('severity', 'N/A'))
            message = message.replace('{actor}', event.get('actor_name', 'N/A'))
            message = message.replace('{reason}', event.get('reason', 'N/A'))
            
            send_alert(message)
            
            return {
                'action': 'telegram_alert',
                'status': 'SUCCESS',
                'timestamp': timestamp
            }
        except Exception as e:
            return {
                'action': 'telegram_alert',
                'status': 'FAILED',
                'error': str(e),
                'timestamp': timestamp
            }
    
    def _action_auto_ban(self, config: Dict, event: Dict, timestamp: str) -> Dict:
        """Esegue auto-ban"""
        try:
            from modules.ban_manager import queue_autoban
            
            ip = event.get('ip')
            if not ip:
                return {'action': 'auto_ban', 'status': 'FAILED', 'error': 'No IP in event'}
            
            duration = config.get('duration', '24h')
            reason = config.get('reason', f"Playbook: {event.get('playbook_id', 'unknown')}")
            severity = event.get('severity', 'MEDIUM')
            
            execute_at = queue_autoban(
                ip=ip,
                reason=reason,
                severity=severity,
                source="PlaybookEngine",
                duration=duration
            )
            
            return {
                'action': 'auto_ban',
                'status': 'SUCCESS',
                'execute_at': execute_at,
                'timestamp': timestamp
            }
        except Exception as e:
            return {
                'action': 'auto_ban',
                'status': 'FAILED',
                'error': str(e),
                'timestamp': timestamp
            }
    
    def _action_auto_quarantine(self, config: Dict, event: Dict, timestamp: str) -> Dict:
        """Esegue quarantena (placeholder per integrazione futura)"""
        return {
            'action': 'auto_quarantine',
            'status': 'SUCCESS',
            'message': 'Quarantine action executed (placeholder)',
            'timestamp': timestamp
        }
    
    def _action_log_event(self, config: Dict, event: Dict, timestamp: str) -> Dict:
        """Logga evento in file dedicato"""
        try:
            log_file = config.get('file', '/opt/nanobot/logs/playbook_actions.log')
            with open(log_file, 'a') as f:
                f.write(f"[{timestamp}] Playbook action: {json.dumps(event, default=str)}\n")
            
            return {
                'action': 'log_event',
                'status': 'SUCCESS',
                'file': log_file,
                'timestamp': timestamp
            }
        except Exception as e:
            return {
                'action': 'log_event',
                'status': 'FAILED',
                'error': str(e),
                'timestamp': timestamp
            }
    
    def _action_notify_email(self, config: Dict, event: Dict, timestamp: str) -> Dict:
        """Invia notifica email (placeholder)"""
        return {
            'action': 'notify_email',
            'status': 'SUCCESS',
            'message': 'Email notification sent (placeholder)',
            'timestamp': timestamp
        }
    
    def process_event(self, event: Dict, simulate: bool = False) -> List[Dict]:
        """
        Processa un evento contro tutti i playbook caricati
        Ritorna lista di risultati per i playbook che matchano
        """
        results = []
        
        for playbook_id, playbook in self.playbooks.items():
            # Skip se disabilitato
            if not playbook.get('enabled', True):
                continue
            
            # Valuta trigger
            if self.evaluate_trigger(playbook, event):
                logger.info(f"🎯 Playbook {playbook_id} matchato per evento {event.get('ip', 'N/A')}")
                
                # Aggiungi playbook_id all'evento per tracciamento
                event['playbook_id'] = playbook_id
                
                # Esegui azioni
                action_results = self.execute_actions(playbook, event, simulate)
                
                results.append({
                    'playbook_id': playbook_id,
                    'playbook_name': playbook.get('name', 'N/A'),
                    'event_ip': event.get('ip', 'N/A'),
                    'actions_executed': action_results,
                    'simulated': simulate
                })
                
                # Registra l'esecuzione nell'audit log
                log_execution(playbook_id, playbook.get('name', 'N/A'), event.get('ip', 'N/A'), action_results, simulate)
        
        return results
    
    def list_playbooks(self) -> List[Dict]:
        """
        Ritorna lista di tutti i playbook caricati (metadata)
        Include flag FASE 35 (phase35) e steps_count
        """
        result = []
        for pb_id, pb in self.playbooks.items():
            actions_count = len(pb.get('actions', []))
            steps_count = len(pb.get('steps', []))
            
            result.append({
                'id': pb_id,
                'name': pb.get('name', 'N/A'),
                'description': pb.get('description', ''),
                'enabled': pb.get('enabled', True),
                'trigger': pb.get('trigger', {}),
                'actions_count': actions_count,
                'steps_count': steps_count,
                'phase35': pb.get('phase35', False),
                'source_file': pb.get('_source_file', 'N/A')
            })
        return result

# Istanza globale
_engine_instance = None

def get_playbook_engine() -> PlaybookEngine:
    """Ritorna l'istanza singleton del motore"""
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = PlaybookEngine()
    return _engine_instance

def process_event_with_playbooks(event: Dict, simulate: bool = False) -> List[Dict]:
    """
    Funzione helper per processare un evento con tutti i playbook
    """
    engine = get_playbook_engine()
    return engine.process_event(event, simulate)

if __name__ == "__main__":
    print("🧪 Testing Playbook Engine...")
    engine = get_playbook_engine()
    
    playbooks = engine.list_playbooks()
    print(f"\n📚 Playbook caricati: {len(playbooks)}")
    for pb in playbooks:
        print(f"   - {pb['id']}: {pb['name']} ({pb['actions_count']} azioni)")
