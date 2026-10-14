"""
SOAR Event Engine - Orchestratore decisionale multi-fattore
Valuta ogni nuovo hit e decide se triggerare auto-ban
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from modules.soar_engine import (
    load_config, ban_ip, is_whitelisted, log_action, send_notification
)
from modules.ti_enrichment import enrich_event
from modules.ti_alert_engine import maybe_send_ti_alert

logger = logging.getLogger(__name__)

# MITRE techniques ad alto rischio
HIGH_RISK_MITRE = {
    'T1110': {'name': 'Brute Force', 'severity': 90, 'reason': 'Brute force attack'},
    'T1190': {'name': 'Exploit Public-Facing App', 'severity': 85, 'reason': 'Web application exploit'},
    'T1046': {'name': 'Network Service Scanning', 'severity': 70, 'reason': 'Network reconnaissance'},
    'T1021': {'name': 'Remote Services', 'severity': 75, 'reason': 'Remote service access'},
    'T1505.003': {'name': 'Web Shell', 'severity': 95, 'reason': 'Web shell deployment'},
    'T1059': {'name': 'Command and Scripting', 'severity': 80, 'reason': 'Command execution'},
}

# Soglie per trigger multi-fattore
TRIGGER_THRESHOLDS = {
    'threat_score': 75,        # Da config
    'mitre_severity': 80,      # Severity MITRE
    'cluster_critical': 80,    # Threat medio cluster
    'pivot_chain': 3,          # Numero di pivot consecutivi
    'geo_anomaly': 0.7,        # Probabilità anomalia geografica
}


def evaluate_hit(hit: Dict) -> Dict:
    """
    Valuta un nuovo hit e calcola tutti i trigger
    
    Args:
        hit: dict con source_ip, mitre_technique, dest_port, etc.
    
    Returns:
        dict con tutti i fattori e decisione finale
    """
    ip = hit.get('source_ip') or hit.get('ip')
    mitre = hit.get('mitre_technique')
    
    # Inizializza risultato
    result = {
        'ip': ip,
        'timestamp': datetime.now().isoformat(),
        'triggers': [],
        'score_total': 0,
        'decision': 'allow',
        'reason': '',
    }
    
    # Skip se IP mancante o whitelisted
    if not ip:
        result['reason'] = 'IP mancante'
        return result
    
    if is_whitelisted(ip):
        result['reason'] = 'IP in whitelist'
        return result
    
    config = load_config()
    if not config.get('enabled', False):
        result['reason'] = 'SOAR disabilitato'
        return result
    
    score_total = 0
    
    # ═══════════════════════════════════════════════
    # TRIGGER 1: Threat Score (da reputation cache)
    # ═══════════════════════════════════════════════
    threat_score = _get_threat_score(ip)
    if threat_score >= config.get('auto_ban_threshold', 75):
        result['triggers'].append({
            'type': 'threat_score',
            'value': threat_score,
            'threshold': config.get('auto_ban_threshold', 75),
            'severity': 'critical'
        })
        score_total += 40
    
    # ═══════════════════════════════════════════════
    # TRIGGER 2: MITRE High-Risk Technique
    # ═══════════════════════════════════════════════
    mitre_severity = _get_mitre_severity(mitre)
    if mitre_severity >= TRIGGER_THRESHOLDS['mitre_severity']:
        mitre_info = HIGH_RISK_MITRE.get(mitre, {})
        result['triggers'].append({
            'type': 'mitre_high_risk',
            'technique': mitre,
            'name': mitre_info.get('name', 'Unknown'),
            'severity': mitre_severity,
            'reason': mitre_info.get('reason', 'High-risk technique')
        })
        score_total += 30
    
    # ═══════════════════════════════════════════════
    # TRIGGER 3: Cluster Critical
    # ═══════════════════════════════════════════════
    cluster_info = _get_cluster_info(ip)
    if cluster_info and cluster_info.get('avg_threat', 0) >= TRIGGER_THRESHOLDS['cluster_critical']:
        result['triggers'].append({
            'type': 'cluster_critical',
            'cluster_id': cluster_info.get('id'),
            'cluster_name': cluster_info.get('name'),
            'avg_threat': cluster_info.get('avg_threat'),
            'cluster_size': cluster_info.get('size')
        })
        score_total += 20
    
    # ═══════════════════════════════════════════════
    # TRIGGER 4: Geo-Anomaly
    # ═══════════════════════════════════════════════
    geo_anomaly = _detect_geo_anomaly(ip)
    if geo_anomaly.get('is_anomaly', False):
        result['triggers'].append({
            'type': 'geo_anomaly',
            'country': geo_anomaly.get('country'),
            'anomaly_score': geo_anomaly.get('score'),
            'reason': geo_anomaly.get('reason')
        })
        score_total += 15
    
    # ═══════════════════════════════════════════════
    # TRIGGER 5: Pivot Chain (TODO: richiede stato storico)
    # ═══════════════════════════════════════════════
    # pivot_count = _get_pivot_chain_count(ip)
    # if pivot_count >= TRIGGER_THRESHOLDS['pivot_chain']:
    #     result['triggers'].append({...})
    #     score_total += 25
    
    # ═══════════════════════════════════════════════
    # DECISIONE FINALE
    # ═══════════════════════════════════════════════
    result['score_total'] = score_total
    
    # Decisione basata su numero di trigger e score totale
    if len(result['triggers']) >= 2 or score_total >= 60:
        result['decision'] = 'ban'
        result['reason'] = ' + '.join([t['type'] for t in result['triggers']])
    elif len(result['triggers']) == 1 and score_total >= 40:
        result['decision'] = 'ban'
        result['reason'] = result['triggers'][0]['type']
    else:
        result['decision'] = 'monitor'
        result['reason'] = 'Score sotto soglia'
    
    return result


def _get_threat_score(ip: str) -> int:
    """Ritorna threat score da reputation cache"""
    try:
        cache_file = Path('/opt/nanobot/data/ip_reputation_cache.json')
        if cache_file.exists():
            cache = json.loads(cache_file.read_text())
            return cache.get(ip, {}).get('score', 0)
    except Exception as e:
        logger.error(f"[SOAR-EVENT] Errore threat score: {e}")
    return 0


def _get_mitre_severity(mitre: str) -> int:
    """Ritorna severity di una tecnica MITRE"""
    if not mitre:
        return 0
    return HIGH_RISK_MITRE.get(mitre, {}).get('severity', 0)


def _get_cluster_info(ip: str) -> Optional[Dict]:
    """Ritorna info cluster a cui appartiene l'IP"""
    try:
        # Chiama la logica di cluster detection
        import urllib.request
        
        req = urllib.request.Request(
            'http://localhost:8000/api/deception/correlation-clusters'
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode())
        
        for cluster in data.get('clusters', []):
            if ip in cluster.get('ips', []):
                return cluster
    except Exception as e:
        logger.debug(f"[SOAR-EVENT] Errore cluster info: {e}")
    return None


def _detect_geo_anomaly(ip: str) -> Dict:
    """
    Rileva anomalie geografiche
    Esempio: IP da paese inusuale per il pattern di attacco
    """
    try:
        geo_file = Path('/opt/nanobot/data/geo_cache.json')
        if not geo_file.exists():
            return {'is_anomaly': False}
        
        geo_cache = json.loads(geo_file.read_text())
        geo_info = geo_cache.get(ip, {})
        
        country = geo_info.get('country', 'Unknown')
        
        # Paesi ad alto rischio (esempio: TOR exit nodes, known attacker countries)
        high_risk_countries = ['Russia', 'China', 'North Korea', 'Iran']
        
        if country in high_risk_countries:
            return {
                'is_anomaly': True,
                'country': country,
                'score': 0.8,
                'reason': f'IP da paese ad alto rischio: {country}'
            }
        
        # Check se IP è TOR exit node
        if geo_info.get('isp', '').lower() in ['tor', 'tor exit node']:
            return {
                'is_anomaly': True,
                'country': country,
                'score': 0.9,
                'reason': 'TOR exit node'
            }
        
        return {'is_anomaly': False, 'country': country, 'score': 0.0}
    
    except Exception as e:
        logger.debug(f"[SOAR-EVENT] Errore geo anomaly: {e}")
        return {'is_anomaly': False}


def process_new_hit(hit: Dict) -> Dict:
    """
    Processa un nuovo hit e applica decisione SOAR
    
    Args:
        hit: dati del nuovo hit
    
    Returns:
        dict con decisione e azioni intraprese
    """
    # Valuta tutti i trigger
    evaluation = evaluate_hit(hit)
    
    ip = evaluation['ip']
    decision = evaluation['decision']
    
    if decision == 'ban':
        # Costruisci motivo dettagliato
        reasons = []
        for trigger in evaluation['triggers']:
            if trigger['type'] == 'threat_score':
                reasons.append(f"Threat score {trigger['value']}")
            elif trigger['type'] == 'mitre_high_risk':
                reasons.append(f"MITRE {trigger['technique']} ({trigger['name']})")
            elif trigger['type'] == 'cluster_critical':
                reasons.append(f"Cluster {trigger['cluster_name']} (threat {trigger['avg_threat']})")
            elif trigger['type'] == 'geo_anomaly':
                reasons.append(f"Geo-anomaly: {trigger['reason']}")
        
        reason = 'Auto-ban: ' + ' + '.join(reasons)
        
        # Applica ban
        ban_result = ban_ip(ip, reason, details={
            'evaluation': evaluation,
            'hit': hit
        })
        
        evaluation['action_taken'] = 'banned'
        evaluation['ban_result'] = ban_result
        
        log_action('AUTO_BAN', ip, reason, {'evaluation': evaluation})
        
        # Notifica
        send_notification(
            f"🚨 Auto-Ban: {ip}",
            f"Motivo: {reason}\nScore totale: {evaluation['score_total']}",
            {'evaluation': evaluation}
        )
        
    elif decision == 'monitor':
        evaluation['action_taken'] = 'monitored'
        log_action('MONITOR', ip, evaluation['reason'], {'evaluation': evaluation})
    
    return evaluation
