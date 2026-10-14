"""
Beaconing Trigger Engine - FASE 38 STEP 4
Rileva C2 beaconing da beaconing_score + jitter e triggera playbook automatici.

Integrazione:
- Consuma beaconing_score da fusion_models.py
- Usa soglie: score > 70 + jitter < 0.25 = C2 probabile
- Trigger playbook automatici via SOAR
- Alert Telegram con dettagli

MITRE ATT&CK:
- T1071.004: DNS Beaconing
- T1071.001: Web Protocols C2
- T1573: Encrypted Channel
"""
import logging
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# Soglie beaconing detection
BEACONING_SCORE_THRESHOLD = 70.0  # Score > 70 = sospetto
JITTER_THRESHOLD = 0.25  # Jitter < 25% = molto regolare = C2
MIN_EVENTS = 5  # Minimo eventi per considerare beaconing


def detect_c2_beaconing(beaconing_score: float, jitter: Optional[float], 
                       event_count: int = 0, destination: str = "") -> Dict:
    """
    Valuta se il comportamento indica C2 beaconing.
    
    Args:
        beaconing_score: Score 0-100 da fusion_models
        jitter: Jitter ratio (0-1), None se non disponibile
        event_count: Numero eventi nel periodo
        destination: IP/host destinazione
        
    Returns:
        dict con 'is_beaconing', 'confidence', 'reason', 'mitre_techniques'
    """
    result = {
        'is_beaconing': False,
        'confidence': 0.0,
        'reason': '',
        'mitre_techniques': [],
        'destination': destination
    }
    
    # Check 1: Score sufficiente
    if beaconing_score < BEACONING_SCORE_THRESHOLD:
        result['reason'] = f"Score {beaconing_score} sotto soglia {BEACONING_SCORE_THRESHOLD}"
        return result
    
    # Check 2: Jitter basso (molto regolare)
    if jitter is not None and jitter < JITTER_THRESHOLD:
        confidence = min(100.0, (beaconing_score / 100.0) * (1.0 - jitter) * 100)
        result['is_beaconing'] = True
        result['confidence'] = round(confidence, 1)
        result['reason'] = f"Beaconing regolare: score={beaconing_score}, jitter={jitter:.2%}"
        result['mitre_techniques'] = ['T1071.004', 'T1071.001', 'T1573']
        return result
    
    # Check 3: Solo score alto (beaconing probabile ma jitter non disponibile)
    if beaconing_score >= 85:
        confidence = beaconing_score * 0.8  # Ridotto perché manca conferma jitter
        result['is_beaconing'] = True
        result['confidence'] = round(confidence, 1)
        result['reason'] = f"Beaconing probabile: score={beaconing_score} (jitter non disponibile)"
        result['mitre_techniques'] = ['T1071.001', 'T1573']
        return result
    
    result['reason'] = f"Score {beaconing_score} ma jitter {jitter} troppo alto"
    return result


def trigger_beaconing_response(detection: Dict, source_ip: str, 
                               additional_context: Dict = None) -> Dict:
    """
    Trigger risposta automatica per beaconing rilevato.
    
    Args:
        detection: Risultato detect_c2_beaconing()
        source_ip: IP sorgente del beaconing
        additional_context: Contesto aggiuntivo (host, protocollo, etc.)
        
    Returns:
        dict con azioni eseguite
    """
    if not detection['is_beaconing']:
        return {'triggered': False, 'reason': detection['reason']}
    
    actions = []
    
    try:
        # Azione 1: Alert Telegram immediato
        alert_result = _send_beaconing_alert(detection, source_ip, additional_context)
        if alert_result:
            actions.append({'action': 'telegram_alert', 'status': 'success'})
        else:
            actions.append({'action': 'telegram_alert', 'status': 'failed'})
        
        # Azione 2: Log per analisi futura
        _log_beaconing_event(detection, source_ip)
        actions.append({'action': 'event_logged', 'status': 'success'})
        
        # Azione 3: Trigger SOAR playbook se disponibile
        soar_result = _trigger_soar_playbook(detection, source_ip)
        if soar_result:
            actions.append({'action': 'soar_playbook', 'status': 'success', 'details': soar_result})
        
        # Azione 4: Aggiorna threat tracking
        _update_threat_tracking(detection, source_ip)
        actions.append({'action': 'threat_tracking', 'status': 'success'})
        
        return {
            'triggered': True,
            'actions': actions,
            'confidence': detection['confidence'],
            'mitre_techniques': detection['mitre_techniques']
        }
        
    except Exception as e:
        logger.error(f"[BeaconingTrigger] Errore trigger risposta: {e}")
        return {'triggered': False, 'error': str(e)}


def _send_beaconing_alert(detection: Dict, source_ip: str, context: Dict = None) -> bool:
    """Invia alert Telegram per beaconing rilevato."""
    try:
        from modules.telegram_alert import send_alert
        
        msg = (
            f"📡 <b>[C2 BEACONING RILEVATO]</b>\n\n"
            f"🎯 <b>Source IP:</b> <code>{source_ip}</code>\n"
            f"🎯 <b>Destination:</b> <code>{detection['destination']}</code>\n"
            f"📊 <b>Confidence:</b> <code>{detection['confidence']}%</code>\n"
            f"📊 <b>Reason:</b> {detection['reason']}\n\n"
            f"🎯 <b>MITRE ATT&CK:</b>\n"
        )
        
        for technique in detection['mitre_techniques']:
            msg += f"└ {technique}\n"
        
        msg += (
            f"\n⚠️ <b>Azione consigliata:</b>\n"
            f"• Isolare host se interno\n"
            f"• Bloccare traffico verso {detection['destination']}\n"
            f"• Analizzare processo sorgente\n\n"
            f"🔗 Dashboard: https://nanobot/threat-map"
        )
        
        # Costruisci keyboard con azioni rapide
        import time
        keyboard = {
            "inline_keyboard": [[
                {"text": "🚫 Ban IP", "callback_data": f"ban_ip|{source_ip}"},
                {"text": "👎 False Positive", "callback_data": f"fp_beaconing|{int(time.time())}|{source_ip}"},
                {"text": "🔍 Investigate", "callback_data": f"investigate_beaconing|{source_ip}"}
            ]]
        }
        
        return send_alert(msg, silent=False, reply_markup=keyboard)
        
    except Exception as e:
        logger.error(f"[BeaconingTrigger] Errore invio alert: {e}")
        return False


def _log_beaconing_event(detection: Dict, source_ip: str):
    """Log beaconing event per analisi storica."""
    try:
        import json
        import os
        from datetime import datetime
        
        log_dir = "/opt/nanobot/logs/beaconing_events"
        os.makedirs(log_dir, exist_ok=True)
        
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'source_ip': source_ip,
            'destination': detection['destination'],
            'confidence': detection['confidence'],
            'reason': detection['reason'],
            'mitre_techniques': detection['mitre_techniques']
        }
        
        log_file = f"{log_dir}/beaconing_{datetime.now().strftime('%Y_%m_%d')}.json"
        with open(log_file, 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
            
    except Exception as e:
        logger.error(f"[BeaconingTrigger] Errore logging evento: {e}")


def _trigger_soar_playbook(detection: Dict, source_ip: str) -> Optional[str]:
    """
    Trigger SOAR playbook per beaconing.
    Usa playbook_engine esistente tramite trigger_soar_from_rasp pattern.
    """
    try:
        # Costruisci evento SOAR compatibili con playbook esistenti
        soar_event = {
            'event_type': 'c2_beaconing',
            'source_ip': source_ip,
            'destination': detection['destination'],
            'confidence': detection['confidence'],
            'mitre_techniques': detection['mitre_techniques'],
            'severity': 'high' if detection['confidence'] > 80 else 'medium',
            'timestamp': datetime.now().isoformat()
        }
        
        # Prova a usare playbook engine se esiste
        try:
            from modules.playbook_engine import PlaybookEngine
            engine = PlaybookEngine()
            
            # Cerca playbook che match c2_beaconing
            executed = []
            for pb in engine.get_playbooks():
                trigger = pb.get('trigger', {})
                if trigger.get('event_type') == 'c2_beaconing':
                    if engine.evaluate_trigger(pb, soar_event):
                        try:
                            engine.execute_playbook(pb, soar_event)
                            executed.append(pb.get('id', 'unknown'))
                        except Exception as e:
                            logger.error(f"[BeaconingTrigger] Playbook {pb.get('id')} fallito: {e}")
            
            if executed:
                return f"Eseguiti: {', '.join(executed)}"
            
        except ImportError:
            pass
        
        # Fallback: logga evento per analisi manuale
        logger.info(
            f"[BeaconingTrigger] Beaconing rilevato ma nessun playbook specifico: "
            f"{source_ip} → {detection['destination']} (confidence: {detection['confidence']}%)"
        )
        return f"logged:{source_ip}"
        
    except Exception as e:
        logger.error(f"[BeaconingTrigger] Errore SOAR trigger: {e}")
        return None


def _update_threat_tracking(detection: Dict, source_ip: str):
    """Aggiorna threat tracking con beaconing rilevato usando helper."""
    try:
        from modules.threat_tracking_helper import add_threat_indicator
        
        indicator = {
            'ip': source_ip,
            'type': 'c2_beaconing',
            'confidence': detection['confidence'],
            'mitre_techniques': detection['mitre_techniques'],
            'detected_at': datetime.now().isoformat(),
            'metadata': {
                'destination': detection['destination'],
                'reason': detection['reason']
            }
        }
        
        add_threat_indicator(indicator)
        
    except Exception as e:
        logger.error(f"[BeaconingTrigger] Errore threat tracking: {e}")


def process_fused_event(fused_event: Dict) -> Optional[Dict]:
    """
    Processa un fused event e triggera beaconing detection se necessario.
    
    Args:
        fused_event: Evento da fusion_models.py con behavior data
        
    Returns:
        dict con risultato detection se beaconing rilevato, None altrimenti
    """
    try:
        behavior = fused_event.get('behavior', {})
        beaconing_score = behavior.get('beaconing_score', 0.0)
        jitter = behavior.get('jitter')
        
        # Estrai destination dal fused event
        destination = fused_event.get('destination', 'unknown')
        source_ip = fused_event.get('source_ip', 'unknown')
        event_count = fused_event.get('event_count', 0)
        
        # Quick check: se score basso, skip tutto
        if beaconing_score < BEACONING_SCORE_THRESHOLD:
            return None
        
        # Detection completa
        detection = detect_c2_beaconing(
            beaconing_score=beaconing_score,
            jitter=jitter,
            event_count=event_count,
            destination=destination
        )
        
        if detection['is_beaconing']:
            logger.info(
                f"[BeaconingTrigger] C2 beaconing rilevato: {source_ip} → {destination} "
                f"(confidence: {detection['confidence']}%)"
            )
            
            # Trigger risposta automatica
            response = trigger_beaconing_response(detection, source_ip, fused_event)
            return {
                'detection': detection,
                'response': response,
                'fused_event': fused_event
            }
        
        return None
        
    except Exception as e:
        logger.error(f"[BeaconingTrigger] Errore process_fused_event: {e}")
        return None


# ============================================================
# INTEGRAZIONE CON SISTEMA ESISTENTE
# ============================================================

def check_beaconing_from_eve(events: List[Dict]) -> List[Dict]:
    """
    Analizza eventi da eve.json per beaconing patterns.
    Compatibile con pipeline esistente.
    
    Args:
        events: Lista eventi da Suricata eve.json
        
    Returns:
        Lista di detection beaconing trovate
    """
    detections = []
    
    # Raggruppa per src_ip → dest_ip
    connections = {}
    for ev in events:
        src = ev.get('src_ip')
        dst = ev.get('dest_ip')
        
        if not src or not dst:
            continue
        
        key = f"{src}|{dst}"
        if key not in connections:
            connections[key] = {
                'src_ip': src,
                'dst_ip': dst,
                'timestamps': [],
                'bytes': 0,
                'count': 0
            }
        
        connections[key]['timestamps'].append(ev.get('timestamp'))
        connections[key]['bytes'] += ev.get('bytes', 0)
        connections[key]['count'] += 1
    
    # Analizza ogni connessione per beaconing
    for key, conn in connections.items():
        if conn['count'] < MIN_EVENTS:
            continue
        
        # Calcola jitter manualmente (pattern da profile.py)
        timestamps = sorted([t for t in conn['timestamps'] if t])
        if len(timestamps) < MIN_EVENTS:
            continue
        
        try:
            from datetime import datetime as dt
            deltas = []
            for i in range(len(timestamps) - 1):
                t1 = dt.fromisoformat(timestamps[i].replace('Z', '+00:00'))
                t2 = dt.fromisoformat(timestamps[i + 1].replace('Z', '+00:00'))
                deltas.append((t2 - t1).total_seconds())
            
            if not deltas:
                continue
            
            avg = sum(deltas) / len(deltas)
            if avg < 1:  # Ignora raffiche
                continue
            
            import math
            variance = sum((x - avg) ** 2 for x in deltas) / len(deltas)
            std_dev = math.sqrt(variance)
            jitter_ratio = std_dev / avg if avg > 0 else 1
            
            # Calcola beaconing score basato su regolarità
            # Più basso jitter = più alto score
            beaconing_score = max(0, min(100, (1 - jitter_ratio) * 100))
            
            if beaconing_score >= BEACONING_SCORE_THRESHOLD and jitter_ratio < JITTER_THRESHOLD:
                detection = detect_c2_beaconing(
                    beaconing_score=beaconing_score,
                    jitter=jitter_ratio,
                    event_count=conn['count'],
                    destination=conn['dst_ip']
                )
                
                if detection['is_beaconing']:
                    detections.append({
                        'source_ip': conn['src_ip'],
                        'destination': conn['dst_ip'],
                        'detection': detection,
                        'event_count': conn['count'],
                        'avg_interval': round(avg, 1)
                    })
                    
        except Exception as e:
            logger.debug(f"[BeaconingTrigger] Errore analisi connessione {key}: {e}")
    
    return detections


if __name__ == "__main__":
    print("🧪 Testing Beaconing Trigger Engine...")
    
    # Test 1: Beaconing rilevato
    result = detect_c2_beaconing(
        beaconing_score=85.0,
        jitter=0.15,
        event_count=20,
        destination="203.0.113.100"
    )
    print(f"\nTest 1 - Beaconing alto score + basso jitter:")
    print(f"  is_beaconing: {result['is_beaconing']}")
    print(f"  confidence: {result['confidence']}%")
    print(f"  mitre: {result['mitre_techniques']}")
    
    # Test 2: Non beaconing (jitter alto)
    result2 = detect_c2_beaconing(
        beaconing_score=75.0,
        jitter=0.50,
        event_count=10,
        destination="198.51.100.50"
    )
    print(f"\nTest 2 - Score alto ma jitter alto:")
    print(f"  is_beaconing: {result2['is_beaconing']}")
    print(f"  reason: {result2['reason']}")
    
    print("\n✅ Beaconing Trigger Engine ready")
