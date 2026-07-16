from modules import telegram_playbooks
"""
Campaign Clustering Engine - FASE 7.2
Raggruppa eventi in campagne coordinate e genera alert di alto livello.
"""
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict
from modules import threat_logger
from modules import actor_intelligence

# Soglie per definire una "Campagna" degna di alert
CAMPAIGN_MIN_IPS = 2
CAMPAIGN_MIN_VECTORS = 2
CAMPAIGN_MIN_RISK = 80
CAMPAIGN_MIN_DURATION_MINUTES = 30

def get_active_campaigns(hours=24):
    """
    Raggruppa gli eventi in campagne basate sull'Actor Name o cluster ASN/Paese.
    """
    events = threat_logger.get_recent_threats(limit=2000)
    
    # Filtra per finestra temporale
    cutoff = datetime.now() - timedelta(hours=hours)
    recent_events = []
    for e in events:
        try:
            ts = datetime.fromisoformat(e.get('timestamp', ''))
            if ts >= cutoff:
                recent_events.append(e)
        except:
            continue
    
    # Raggruppa per Actor Name (il miglior indicatore di campagna)
    # Se non c'è actor_name, fallback su ASN + Paese
    campaigns = defaultdict(list)
    for e in recent_events:
        key = e.get('actor_name')
        if not key:
            key = f"CLUSTER-{e.get('geo', 'XX')}-{e.get('asn', 'AS0')}"
        campaigns[key].append(e)
    
    active_campaigns = []
    
    for actor_name, events in campaigns.items():
        if len(events) < 2:
            continue
            
        # Calcola metriche della campagna
        unique_ips = set(e.get('ip') for e in events if e.get('ip'))
        unique_vectors = set(e.get('type') for e in events if e.get('type'))
        unique_countries = set(e.get('geo') for e in events if e.get('geo'))
        unique_asns = set(e.get('asn') for e in events if e.get('asn'))
        
        # Raccogli tutte le tecniche MITRE
        mitre_techniques = set()
        for e in events:
            if 'mitre' in e and e['mitre'].get('technique'):
                mitre_techniques.add(f"{e['mitre']['technique']} ({e['mitre']['name']})")
        
        max_risk = max(e.get('risk', 0) for e in events)
        avg_risk = sum(e.get('risk', 0) for e in events) / len(events)
        
        # Timeline
        timestamps = []
        for e in events:
            try:
                ts = datetime.fromisoformat(e.get('timestamp', ''))
                timestamps.append(ts)
            except:
                continue
        
        if len(timestamps) >= 2:
            first_seen = min(timestamps)
            last_seen = max(timestamps)
            duration_minutes = (last_seen - first_seen).total_seconds() / 60
        else:
            first_seen = last_seen = datetime.now()
            duration_minutes = 0
            
        # Determina se è una campagna degna di alert
        is_alertworthy = (
            len(unique_ips) >= CAMPAIGN_MIN_IPS or
            len(unique_vectors) >= CAMPAIGN_MIN_VECTORS or
            max_risk >= CAMPAIGN_MIN_RISK
        )
        
        if is_alertworthy:
            severity = "CRITICAL" if max_risk >= 90 else "HIGH" if max_risk >= 70 else "MEDIUM"
            
            active_campaigns.append({
                'actor_name': actor_name,
                'campaign_id': f"CAMP-{first_seen.strftime('%Y%m%d')}-{unique_vectors.pop() if len(unique_vectors)==1 else 'MULTI'}-{actor_name.split('-')[-1]}",
                'unique_ips': list(unique_ips),
                'unique_vectors': list(unique_vectors),
                'unique_countries': list(unique_countries),
                'unique_asns': list(unique_asns),
                'mitre_techniques': list(mitre_techniques),
                'total_events': len(events),
                'max_risk': max_risk,
                'avg_risk': round(avg_risk, 1),
                'severity': severity,
                'first_seen': first_seen.isoformat(),
                'last_seen': last_seen.isoformat(),
                'duration_minutes': round(duration_minutes, 1),
                'events': events
            })
            
    # 🛰️ FASE 9.4: SOAR AUTOMATIC TRIGGERS
    for camp in active_campaigns:
        telegram_playbooks.check_automatic_triggers(campaign=camp)

    # Ordina per max_risk decrescente
    active_campaigns.sort(key=lambda x: x['max_risk'], reverse=True)
    return active_campaigns


def format_campaign_alert(campaign: dict) -> str:
    """Formatta un alert di campagna per Telegram."""
    icon = "🚨" if campaign['severity'] == "CRITICAL" else "⚠️"
    
    msg = f"{icon} *CAMPAIGN ALERT: {campaign['actor_name']}*\n"
    msg += "━━━━━━━━━━━━━━━━━━━━\n"
    msg += f"🆔 *Campagna:* `{campaign['campaign_id']}`\n"
    msg += f"🌐 *IP Coinvolti:* {len(campaign['unique_ips'])} (`{', '.join(campaign['unique_ips'][:3])}{'...' if len(campaign['unique_ips'])>3 else ''}`)\n"
    msg += f"🎯 *Vettori:* {', '.join(campaign['unique_vectors'])}\n"
    msg += f"🌍 *Paesi:* {', '.join(campaign['unique_countries'])} | 🏢 *ASN:* {', '.join(campaign['unique_asns'])}\n"
    msg += f"📊 *Eventi Totali:* {campaign['total_events']} | ⚠️ *Max Risk:* {campaign['max_risk']} ({campaign['severity']})\n"
    msg += f"🕒 *Durata:* {campaign['duration_minutes']} min ({campaign['first_seen'][:16]} - {campaign['last_seen'][:16]})\n"
    
    if campaign['mitre_techniques']:
        msg += f"🧬 *MITRE ATT&CK:* {', '.join(campaign['mitre_techniques'][:2])}{'...' if len(campaign['mitre_techniques'])>2 else ''}\n"
        
    # Controllo memoria
    memory = actor_intelligence.load_actor_memory()
    actor_data = memory.get(campaign['actor_name'], {})
    if actor_data.get('campaigns_count', 1) > 1:
        msg += f"\n🧠 *THREAT INTEL:* Attore già visto in {actor_data['campaigns_count']} campagne. Tecniche note: {', '.join(actor_data.get('known_techniques', [])[:3])}"
        
    return msg


def check_and_send_campaign_alerts():
    """Controlla nuove campagne e invia alert Telegram."""
    try:
        from modules.telegram_alert import send_alert
        import yaml
    except ImportError:
        return
    
    config_file = "/opt/nanobot/nanobot_config.yaml"
    if not os.path.exists(config_file):
        return
        
    try:
        with open(config_file, 'r') as f:
            config = yaml.safe_load(f)
        
        camp_config = config.get("campaign_alerts", {})
        if not camp_config.get("enabled", True):
            return
            
        min_severity = camp_config.get("min_severity", "HIGH")
        severity_order = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
        min_level = severity_order.get(min_severity, 2)
        
        campaigns = get_active_campaigns(hours=24)
        if not campaigns:
            return
            
        last_check_file = "/opt/nanobot/data/last_campaign_check.txt"
        last_check_ts = ""
        if os.path.exists(last_check_file):
            with open(last_check_file, 'r') as f:
                last_check_ts = f.read().strip()
                
        alerts_sent = 0
        for camp in campaigns:
            if severity_order.get(camp['severity'], 0) >= min_level:
                # Controlla se è una nuova campagna o un aggiornamento significativo
                if camp['last_seen'] > last_check_ts or camp['total_events'] > 5:
                    msg = format_campaign_alert(camp)
                    send_alert(msg, silent=False)
                    alerts_sent += 1
                    
        if alerts_sent > 0:
            latest_ts = datetime.now().isoformat()
            with open(last_check_file, 'w') as f:
                f.write(latest_ts)
            print(f"[CAMPAIGN ENGINE] Inviati {alerts_sent} alert di campagna.")
            
    except Exception as e:
        print(f"[CAMPAIGN ENGINE] Errore: {e}")
