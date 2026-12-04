import statistics
from collections import defaultdict

def get_radar_intelligence(events):
    """
    [V1.1] RADAR ENGINE - Situational Awareness & Global Hunting.
    Analizza i log alla ricerca di anomalie comportamentali (Beaconing, Jitter).
    """
    findings = {
        'beacons': [],
        'newborn_domains': [],
        'role_anomalies': []
    }

    # Registro dei contatti: "IP_SORGENTE->TARGET" : [lista_timestamps]
    domain_registry = defaultdict(list)
    
    for e in events:
        src_ip = e.get('src_ip')
        # Filtriamo traffico locale e nullo
        if not src_ip or src_ip.startswith(('127.', '0.', '::1')): 
            continue
        
        # Estrazione Target: SNI (TLS) o RRNAME (DNS)
        target = e.get('dns', {}).get('rrname') or e.get('tls', {}).get('sni')
        
        if target:
            try:
                # Usiamo timestamp_nso (nanosecondi o float) fornito da Suricata
                ts = float(e.get('timestamp_nso', 0))
                if ts > 0:
                    key = f"{src_ip}->{target}"
                    domain_registry[key].append(ts)
            except (ValueError, TypeError):
                continue

    # --- LOGICA: BEACONING & JITTER ANALYSIS ---
    for key, ts_list in domain_registry.items():
        # Un beacon richiede almeno 5-6 connessioni per essere statisticamente rilevante
        if len(ts_list) < 6:
            continue
        
        ts_list.sort()
        # Calcolo degli intervalli (Delta-T) tra una connessione e l'altra
        intervals = [ts_list[i+1] - ts_list[i] for i in range(len(ts_list)-1)]
        
        # Calcolo Media e Deviazione Standard
        avg_interval = sum(intervals) / len(intervals)
        
        # Filtro: Ignoriamo il "rumore" (intervalli < 10s) e connessioni troppo rade (> 2 ore)
        if 10 < avg_interval < 7200:
            try:
                std_dev = statistics.stdev(intervals)
                # Jitter Ratio: quanto varia l'intervallo rispetto alla media?
                # 0.0 = Cadenza perfetta (macchina) | > 0.5 = Navigazione umana casuale
                jitter_ratio = std_dev / avg_interval
                
                # Soglia di sospetto: Jitter < 15%
                if jitter_ratio < 0.15:
                    src_ip, target_domain = key.split('->')
                    
                    # Calcolo criticità basato sulla regolarità
                    verdict = "🔴 CRITICAL" if jitter_ratio < 0.08 else "🟡 SUSPICIOUS"
                    
                    findings['beacons'].append({
                        'ip': src_ip,
                        'target': target_domain,
                        'interval': round(avg_interval, 1),
                        'jitter': round(jitter_ratio * 100, 1),
                        'score': verdict
                    })
            except statistics.StatisticsError:
                continue

    # Ordiniamo i beacon per criticità (prima i più regolari)
    findings['beacons'].sort(key=lambda x: x['jitter'])
    
    return findings
