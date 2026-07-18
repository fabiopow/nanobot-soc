"""
Threat Intelligence Engine - Clustering e analisi di Threat Actors e Campagne
"""
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Dict, List, Tuple
import hashlib

# Path del file eventi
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
                # Parse timestamp
                ts_str = event.get('timestamp', '')
                if ts_str == 'now':
                    event['_parsed_ts'] = datetime.now()
                else:
                    try:
                        event['_parsed_ts'] = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                    except:
                        continue
                
                # Filtra per finestra temporale
                if event['_parsed_ts'] >= cutoff:
                    events.append(event)
            except:
                continue
    
    return events

def generate_actor_fingerprint(event: Dict) -> str:
    """
    Genera un fingerprint unico per un threat actor basato su:
    - ASN (provider)
    - Country (geo)
    - Vettori di attacco principali
    """
    asn = event.get('asn', 'UNKNOWN')
    country = event.get('geo', 'XX')
    vectors = sorted(event.get('vectors', []))[:3]  # Top 3 vettori
    
    # Crea hash del pattern
    pattern = f"{asn}|{country}|{','.join(vectors)}"
    fingerprint = hashlib.md5(pattern.encode()).hexdigest()[:8].upper()
    
    return f"TA-{country}-{asn}-{fingerprint}"

def cluster_threat_actors(hours=72) -> Dict:
    """
    Clusterizza eventi in Threat Actors basandosi su pattern comuni.
    
    Returns:
        Dict con struttura:
        {
            'actor_name': {
                'fingerprint': str,
                'ips': [list],
                'countries': [list],
                'asns': [list],
                'vectors': [list],
                'first_seen': datetime,
                'last_seen': datetime,
                'total_events': int,
                'risk_avg': float,
                'mitre_techniques': [list],
                'severity_counts': dict
            }
        }
    """
    events = load_threat_events(hours)
    
    # Raggruppa per fingerprint
    actor_clusters = defaultdict(lambda: {
        'ips': set(),
        'countries': set(),
        'asns': set(),
        'vectors': set(),
        'events': [],
        'risks': [],
        'severities': [],
        'mitre_techniques': set(),
        'timestamps': []
    })
    
    for event in events:
        fingerprint = generate_actor_fingerprint(event)
        cluster = actor_clusters[fingerprint]
        
        # Aggiungi dati
        cluster['ips'].add(event.get('ip'))
        cluster['countries'].add(event.get('geo', 'Unknown'))
        cluster['asns'].add(event.get('asn', 'Unknown'))
        cluster['vectors'].add(event.get('type', 'Unknown'))
        cluster['events'].append(event)
        cluster['risks'].append(event.get('risk', 0))
        cluster['severities'].append(event.get('severity', 'LOW'))
        cluster['timestamps'].append(event['_parsed_ts'])
        
        # MITRE techniques
        mitre = event.get('mitre', {})
        if mitre.get('technique'):
            cluster['mitre_techniques'].add(mitre['technique'])
    
    # Calcola statistiche finali
    result = {}
    for fingerprint, cluster in actor_clusters.items():
        timestamps = sorted(cluster['timestamps'])
        severity_counts = Counter(cluster['severities'])
        
        result[fingerprint] = {
            'fingerprint': fingerprint,
            'ips': sorted(list(cluster['ips'])),
            'countries': sorted(list(cluster['countries'])),
            'asns': sorted(list(cluster['asns'])),
            'vectors': sorted(list(cluster['vectors'])),
            'first_seen': timestamps[0].isoformat() if timestamps else None,
            'last_seen': timestamps[-1].isoformat() if timestamps else None,
            'total_events': len(cluster['events']),
            'risk_avg': round(sum(cluster['risks']) / len(cluster['risks']), 1) if cluster['risks'] else 0,
            'mitre_techniques': sorted(list(cluster['mitre_techniques'])),
            'severity_counts': dict(severity_counts),
            'duration_hours': round((timestamps[-1] - timestamps[0]).total_seconds() / 3600, 1) if len(timestamps) > 1 else 0
        }
    
    return result

def identify_campaigns(actor_data: Dict, time_window_hours=24) -> List[Dict]:
    """
    Identifica campagne basandosi su pattern temporali e geografici.
    Una campagna è un gruppo di attori che operano nello stesso timeframe
    con pattern simili.
    """
    campaigns = []
    
    # Raggruppa attori per finestra temporale
    time_buckets = defaultdict(list)
    
    for actor_id, actor in actor_data.items():
        if actor['first_seen']:
            # Bucket per ora
            ts = datetime.fromisoformat(actor['first_seen'])
            bucket_key = ts.strftime('%Y-%m-%d_%H')
            time_buckets[bucket_key].append(actor_id)
    
    # Identifica campagne (bucket con più attori)
    campaign_id = 1
    for bucket_key, actors in time_buckets.items():
        if len(actors) >= 2:  # Almeno 2 attori nello stesso timeframe
            # Verifica similarità vettori
            all_vectors = set()
            all_countries = set()
            
            for actor_id in actors:
                actor = actor_data[actor_id]
                all_vectors.update(actor['vectors'])
                all_countries.update(actor['countries'])
            
            # Se c'è overlap significativo, è una campagna
            if len(all_vectors) <= 5:  # Pattern coerente
                campaigns.append({
                    'campaign_id': f"CAMP-{bucket_key}-{campaign_id:03d}",
                    'actors': actors,
                    'timeframe': bucket_key,
                    'vectors': sorted(list(all_vectors)),
                    'countries': sorted(list(all_countries)),
                    'total_actors': len(actors),
                    'confidence': 'HIGH' if len(actors) >= 3 else 'MEDIUM'
                })
                campaign_id += 1
    
    return campaigns

def get_threat_intelligence_summary(hours=72) -> Dict:
    """
    Riepilogo completo Threat Intelligence per la dashboard.
    """
    actors = cluster_threat_actors(hours)
    campaigns = identify_campaigns(actors)
    
    # Statistiche globali
    total_ips = set()
    total_countries = set()
    total_vectors = set()
    
    for actor in actors.values():
        total_ips.update(actor['ips'])
        total_countries.update(actor['countries'])
        total_vectors.update(actor['vectors'])
    
    return {
        'total_actors': len(actors),
        'total_campaigns': len(campaigns),
        'total_ips': len(total_ips),
        'total_countries': len(total_countries),
        'total_vectors': len(total_vectors),
        'actors': actors,
        'campaigns': campaigns,
        'generated_at': datetime.now().isoformat()
    }

if __name__ == "__main__":
    # Test
    print("🧪 Testing Threat Intelligence Engine...")
    summary = get_threat_intelligence_summary()
    print(f"\n📊 Summary:")
    print(f"   Actors: {summary['total_actors']}")
    print(f"   Campaigns: {summary['total_campaigns']}")
    print(f"   IPs: {summary['total_ips']}")
    print(f"   Countries: {summary['total_countries']}")
    
    print(f"\n👤 Top Actors:")
    for actor_id, actor in list(summary['actors'].items())[:3]:
        print(f"   {actor_id}: {actor['total_events']} events, Risk: {actor['risk_avg']}")
