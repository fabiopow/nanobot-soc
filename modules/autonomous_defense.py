"""
Autonomous Defense Intelligence Engine
Fase 4: Risk Projection, Evolution, MITRE Advanced, Playbooks
"""
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Dict, List
import math

THREAT_EVENTS_FILE = "/opt/nanobot/data/threat_actor_events.jsonl"

def load_threat_events(hours=72) -> List[Dict]:
    """Carica eventi threat dalle ultime N ore"""
    if not os.path.exists(THREAT_EVENTS_FILE):
        return []
    
    cutoff = datetime.now() - timedelta(hours=hours)
    events = []
    
    with open(THREAT_EVENTS_FILE, 'r') as f:
        for line in f:
            try:
                event = json.loads(line.strip())
                ts_str = event.get('timestamp', '')
                if ts_str == 'now':
                    event['_parsed_ts'] = datetime.now()
                else:
                    try:
                        event['_parsed_ts'] = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                    except:
                        continue
                
                if event['_parsed_ts'] >= cutoff:
                    events.append(event)
            except:
                continue
    
    return events


# ============================================
# 4.1 - RISK PROJECTION
# ============================================

def calculate_risk_projection(actor_fingerprint: str, hours=72) -> Dict:
    """
    Calcola la proiezione del rischio per un attore.
    """
    events = load_threat_events(hours)
    actor_events = [e for e in events if e.get('actor_name') == actor_fingerprint]
    
    if not actor_events:
        return {
            'current_risk': 0,
            'projected_risk': 0,
            'trend': 'STABLE',
            'risk_delta': 0,
            'factors': {}
        }
    
    risks = [e.get('risk', 0) for e in actor_events]
    current_risk = sum(risks) / len(risks)
    
    # Trend temporale
    midpoint = len(actor_events) // 2
    if midpoint > 0:
        first_half_risk = sum(risks[:midpoint]) / midpoint
        second_half_risk = sum(risks[midpoint:]) / (len(risks) - midpoint)
        risk_delta = second_half_risk - first_half_risk
    else:
        risk_delta = 0
    
    if risk_delta > 10:
        trend = 'ESCALATING'
    elif risk_delta < -10:
        trend = 'DECLINING'
    else:
        trend = 'STABLE'
    
    vectors = set(e.get('type') for e in actor_events)
    countries = set(e.get('geo') for e in actor_events)
    
    expansion_factor = len(vectors) * 2 + len(countries) * 3
    projected_risk = min(100, current_risk + expansion_factor)
    
    return {
        'current_risk': round(current_risk, 1),
        'projected_risk': round(projected_risk, 1),
        'trend': trend,
        'risk_delta': round(risk_delta, 1),
        'factors': {
            'vector_count': len(vectors),
            'country_count': len(countries),
            'event_count': len(actor_events),
            'critical_events': sum(1 for e in actor_events if e.get('severity') == 'CRITICAL')
        }
    }


# ============================================
# 4.3 - ACTOR EVOLUTION
# ============================================

def detect_actor_evolution(actor_fingerprint: str, hours=72) -> Dict:
    """
    Rileva mutazioni nell'attore: nuovi vettori, tecniche, geolocalizzazioni.
    """
    events = load_threat_events(hours)
    actor_events = [e for e in events if e.get('actor_name') == actor_fingerprint]
    
    if len(actor_events) < 2:
        return {
            'evolving': False,
            'new_vectors': [],
            'new_techniques': [],
            'new_countries': [],
            'evolution_score': 0
        }
    
    # Dividi in prima metà e seconda metà
    midpoint = len(actor_events) // 2
    old_events = actor_events[:midpoint]
    new_events = actor_events[midpoint:]
    
    old_vectors = set(e.get('type') for e in old_events)
    new_vectors = set(e.get('type') for e in new_events)
    evolved_vectors = new_vectors - old_vectors
    
    old_countries = set(e.get('geo') for e in old_events)
    new_countries = set(e.get('geo') for e in new_events)
    evolved_countries = new_countries - old_countries
    
    old_techniques = set(e.get('mitre', {}).get('technique') for e in old_events if e.get('mitre'))
    new_techniques = set(e.get('mitre', {}).get('technique') for e in new_events if e.get('mitre'))
    evolved_techniques = new_techniques - old_techniques
    
    evolution_score = len(evolved_vectors) * 10 + len(evolved_countries) * 15 + len(evolved_techniques) * 5
    
    return {
        'evolving': evolution_score > 0,
        'new_vectors': list(evolved_vectors),
        'new_techniques': list(evolved_techniques),
        'new_countries': list(evolved_countries),
        'evolution_score': evolution_score
    }


# ============================================
# 4.5 - AUTONOMOUS PLAYBOOKS
# ============================================

def evaluate_autonomous_response(actor_data: Dict, risk_projection: Dict, evolution: Dict) -> Dict:
    """
    Valuta quale azione autonoma intraprendere basandosi su rischio ed evoluzione.
    """
    actions = []
    
    projected_risk = risk_projection.get('projected_risk', 0)
    trend = risk_projection.get('trend', 'STABLE')
    is_evolved = evolution.get('evolving', False)
    
    # Auto-ban intelligente
    if projected_risk >= 90 or trend == 'ESCALATING':
        actions.append({
            'action': 'AUTO_BAN',
            'priority': 'CRITICAL',
            'reason': f'Risk projection {projected_risk}/100, trend {trend}',
            'duration': '72h'
        })
    
    # Auto-isolamento se attore in evoluzione
    if is_evolved and evolution.get('evolution_score', 0) >= 20:
        actions.append({
            'action': 'AUTO_ISOLATE',
            'priority': 'HIGH',
            'reason': f'Actor evolving (score: {evolution["evolution_score"]})',
            'details': {
                'new_vectors': evolution.get('new_vectors', []),
                'new_countries': evolution.get('new_countries', [])
            }
        })
    
    # Auto-quarantena per rischio medio-alto
    if 70 <= projected_risk < 90:
        actions.append({
            'action': 'AUTO_QUARANTINE',
            'priority': 'MEDIUM',
            'reason': f'Projected risk {projected_risk}/100',
            'duration': '24h'
        })
    
    # Auto-escalation per trend critico
    if trend == 'ESCALATING' and projected_risk >= 80:
        actions.append({
            'action': 'AUTO_ESCALATE',
            'priority': 'CRITICAL',
            'reason': 'Rapid risk escalation detected',
            'notify': ['admin', 'soc-team']
        })
    
    # Auto-notifica
    if actions:
        actions.append({
            'action': 'AUTO_NOTIFY',
            'priority': 'INFO',
            'reason': f'{len(actions)} autonomous actions triggered',
            'channels': ['telegram', 'email']
        })
    
    return {
        'actions': actions,
        'total_actions': len(actions),
        'highest_priority': max([a['priority'] for a in actions]) if actions else 'NONE'
    }


# ============================================
# FUNZIONE DI RIEPILOGO
# ============================================

def get_autonomous_defense_summary(hours=72) -> Dict:
    """
    Riepilogo completo Autonomous Defense per la dashboard.
    Raggruppa direttamente per actor_name presente negli eventi per massima affidabilità.
    """
    events = load_threat_events(hours)
    
    # Raggruppa eventi per actor_name esistente
    actor_events_map = defaultdict(list)
    for e in events:
        actor = e.get('actor_name') or 'UNKNOWN_ACTOR'
        actor_events_map[actor].append(e)
    
    actor_analysis = []
    for actor_name, actor_evts in actor_events_map.items():
        risks = [ev.get('risk', 0) for ev in actor_evts]
        current_risk = sum(risks) / len(risks) if risks else 0
        
        midpoint = len(actor_evts) // 2
        if midpoint > 0:
            first_half = sum(risks[:midpoint]) / midpoint
            second_half = sum(risks[midpoint:]) / (len(risks) - midpoint)
            risk_delta = second_half - first_half
        else:
            risk_delta = 0
            
        trend = 'ESCALATING' if risk_delta > 10 else ('DECLINING' if risk_delta < -10 else 'STABLE')
        
        vectors = set(ev.get('type') for ev in actor_evts)
        countries = set(ev.get('geo') for ev in actor_evts)
        projected_risk = min(100, current_risk + len(vectors)*2 + len(countries)*3)
        
        risk_projection = {
            'current_risk': round(current_risk, 1),
            'projected_risk': round(projected_risk, 1),
            'trend': trend,
            'risk_delta': round(risk_delta, 1),
            'factors': {
                'vector_count': len(vectors),
                'country_count': len(countries),
                'event_count': len(actor_evts),
                'critical_events': sum(1 for ev in actor_evts if ev.get('severity') == 'CRITICAL')
            }
        }
        
        # Evolution
        if len(actor_evts) >= 2:
            old_evts = actor_evts[:midpoint]
            new_evts = actor_evts[midpoint:]
            new_vectors = list(set(ev.get('type') for ev in new_evts) - set(ev.get('type') for ev in old_evts))
            new_countries = list(set(ev.get('geo') for ev in new_evts) - set(ev.get('geo') for ev in old_evts))
            evolution_score = len(new_vectors)*10 + len(new_countries)*15
        else:
            new_vectors, new_countries = [], []
            evolution_score = 0
            
        evolution = {
            'evolving': evolution_score > 0,
            'new_vectors': new_vectors,
            'new_countries': new_countries,
            'evolution_score': evolution_score
        }
        
        # Autonomous response
        actions = []
        if projected_risk >= 90 or trend == 'ESCALATING':
            actions.append({'action': 'AUTO_BAN', 'priority': 'CRITICAL', 'reason': f'Risk {projected_risk}/100, trend {trend}'})
        if evolution_score >= 20:
            actions.append({'action': 'AUTO_ISOLATE', 'priority': 'HIGH', 'reason': f'Actor evolving (score: {evolution_score})'})
        elif 70 <= projected_risk < 90:
            actions.append({'action': 'AUTO_QUARANTINE', 'priority': 'MEDIUM', 'reason': f'Risk {projected_risk}/100'})
            
        if actions:
            actions.append({'action': 'AUTO_NOTIFY', 'priority': 'INFO', 'reason': f'{len(actions)} actions triggered'})
            
        actor_analysis.append({
            'actor_id': actor_name,
            'risk_projection': risk_projection,
            'evolution': evolution,
            'autonomous_response': {
                'actions': actions,
                'total_actions': len(actions),
                'highest_priority': max([a['priority'] for a in actions]) if actions else 'NONE'
            }
        })
        
    actor_analysis.sort(key=lambda x: x['risk_projection']['projected_risk'], reverse=True)
    
    return {
        'total_actors_analyzed': len(actor_analysis),
        'actors': actor_analysis,
        'generated_at': datetime.now().isoformat()
    }

if __name__ == "__main__":
    print("🧪 Testing Autonomous Defense Engine...")
    summary = get_autonomous_defense_summary()
    print(f"\n📊 Summary:")
    print(f"   Actors analyzed: {summary['total_actors_analyzed']}")
    
    for actor in summary['actors'][:3]:
        print(f"\n   👤 {actor['actor_id']}:")
        print(f"      Risk: {actor['risk_projection']['current_risk']} → {actor['risk_projection']['projected_risk']} ({actor['risk_projection']['trend']})")
        print(f"      Evolving: {actor['evolution']['evolving']} (score: {actor['evolution']['evolution_score']})")
        print(f"      Actions: {actor['autonomous_response']['total_actions']}")
