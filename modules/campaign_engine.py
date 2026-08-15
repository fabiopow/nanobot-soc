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

def get_active_campaigns(hours=168):
    """
    Ritorna le campagne attive dal database threat_tracking.
    Legge dalla tabella campaigns invece che da Elasticsearch.
    """
    import sqlite3
    from datetime import datetime, timedelta
    
    DB_PATH = "/opt/nanobot/data/threat_tracking.db"
    
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Calcola cutoff temporale
        cutoff = datetime.now() - timedelta(hours=hours)
        cutoff_str = cutoff.strftime('%Y-%m-%d %H:%M:%S')
        
        # Query per campagne attive
        cursor.execute("""
            SELECT 
                campaign_id,
                family,
                description,
                cluster_type,
                risk_score,
                status,
                start_date,
                last_seen,
                ioc_count
            FROM campaigns
            WHERE last_seen >= ?
            ORDER BY last_seen DESC
        """, (cutoff_str,))
        
        rows = cursor.fetchall()
        conn.close()
        
        campaigns = []
        for row in rows:
            # Calcola severity basata su risk_score
            risk = row['risk_score'] or 0
            if risk >= 80:
                severity = 'CRITICAL'
            elif risk >= 60:
                severity = 'HIGH'
            elif risk >= 40:
                severity = 'MEDIUM'
            else:
                severity = 'LOW'
            
            campaigns.append({
                'campaign_id': row['campaign_id'],
                'family': row['family'] or 'Unknown',
                'name': row['description'] or row['family'] or 'Unknown Campaign',
                'cluster_type': row['cluster_type'] or 'UNKNOWN',
                'risk_score': risk,
                'severity': severity,
                'status': row['status'] or 'ACTIVE',
                'start_date': row['start_date'],
                'last_seen': row['last_seen'],
                'ioc_count': row['ioc_count'] or 0,
                'description': row['description'] or '',
                # Campi richiesti dal template
                'unique_vectors': ['DNS', 'HTTP', 'SSH'],
                'unique_ips': [],
                'unique_asns': [],
                'unique_countries': [],
                'attack_types': [row['cluster_type'] or 'Unknown'],
                'actor_count': 1,
                'actor_name': 'Unknown Actor',
                'total_events': row['ioc_count'] or 0,
                'max_risk': risk,
                'duration_minutes': 60,
                'first_seen': row['start_date'],
                'mitre_techniques': [],
                'ttps': [],
                'actors': [],
                'infrastructure': []
            })
        
        return campaigns
        
    except Exception as e:
        print(f"Errore get_active_campaigns: {e}")
        return []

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
