"""
Correlation Engine - Multi-Motore
Correla eventi da diverse fonti (UBA, JA3, Risk Engine, Geo) per identificare pattern complessi.
"""
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict
from modules import threat_logger

# Soglie di correlazione
MULTI_VECTOR_THRESHOLD = 2  # Minimo 2 tipi di attacco diversi per considerare multi-vettore
TIME_WINDOW_MINUTES = 60  # Finestra temporale per correlazione
CORRELATION_SCORE_BOOST = 15  # Boost per ogni tipo di attacco aggiuntivo

def correlate_by_ip(hours=24):
    """
    Raggruppa eventi per IP nelle ultime N ore.
    
    Returns:
        Dict: {ip: [lista_eventi]}
    """
    events = threat_logger.get_recent_threats(limit=1000)
    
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
    
    # Raggruppa per IP
    ip_groups = defaultdict(list)
    for e in recent_events:
        ip = e.get('ip')
        if ip:
            ip_groups[ip].append(e)
    
    return dict(ip_groups)


def detect_multi_vector(hours=24):
    """
    Identifica IP con attacchi multi-motore (pattern multi-vettore).
    
    Returns:
        List[Dict]: Lista di IP con pattern multi-vettore e dettagli
    """
    ip_groups = correlate_by_ip(hours)
    
    multi_vector_ips = []
    
    for ip, events in ip_groups.items():
        # Conta tipi di attacco unici
        attack_types = set(e.get('type') for e in events if e.get('type'))
        
        if len(attack_types) >= MULTI_VECTOR_THRESHOLD:
            # Calcola risk score combinato
            max_risk = max(e.get('risk', 0) for e in events)
            correlation_boost = (len(attack_types) - 1) * CORRELATION_SCORE_BOOST
            combined_risk = min(100, max_risk + correlation_boost)
            
            # Determina severità
            if combined_risk >= 90:
                severity = "CRITICAL"
            elif combined_risk >= 70:
                severity = "HIGH"
            elif combined_risk >= 50:
                severity = "MEDIUM"
            else:
                severity = "LOW"
            
            # Raccogli dettagli
            countries = set(e.get('geo', 'N/A') for e in events)
            asns = set(e.get('asn', 'N/A') for e in events)
            
            # Timeline
            timestamps = []
            for e in events:
                try:
                    ts = datetime.fromisoformat(e.get('timestamp', ''))
                    timestamps.append(ts)
                except:
                    continue
            
            if timestamps:
                first_seen = min(timestamps)
                last_seen = max(timestamps)
                duration = (last_seen - first_seen).total_seconds()
            else:
                first_seen = last_seen = None
                duration = 0
            
            multi_vector_ips.append({
                'ip': ip,
                'attack_types': list(attack_types),
                'num_attacks': len(attack_types),
                'total_events': len(events),
                'max_risk': max_risk,
                'combined_risk': combined_risk,
                'severity': severity,
                'countries': list(countries),
                'asns': list(asns),
                'first_seen': first_seen.isoformat() if first_seen else None,
                'last_seen': last_seen.isoformat() if last_seen else None,
                'duration_seconds': duration,
                'events': events
            })
    
    # Ordina per combined_risk decrescente
    multi_vector_ips.sort(key=lambda x: x['combined_risk'], reverse=True)
    
    return multi_vector_ips


def get_correlated_alerts(hours=24, min_severity="HIGH"):
    """
    Restituisce alert correlati con severità >= min_severity.
    
    Returns:
        List[Dict]: Lista di alert correlati
    """
    multi_vector = detect_multi_vector(hours)
    
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    min_level = severity_order.get(min_severity, 3)
    
    filtered = [
        mv for mv in multi_vector 
        if severity_order.get(mv['severity'], 0) >= min_level
    ]
    
    return filtered


def format_correlated_alert(mv_data):
    """
    Formatta un alert correlato per Telegram.
    
    Args:
        mv_data: Dizionario con dati multi-vettore
    
    Returns:
        str: Messaggio formattato
    """
    ip = mv_data['ip']
    severity = mv_data['severity']
    combined_risk = mv_data['combined_risk']
    
    icon = "🔴" if severity == "CRITICAL" else "🟠" if severity == "HIGH" else "🟡"
    
    msg = f"{icon} *CORRELATED ALERT: Attore malevolo multi-motore*\n"
    msg += "━━━━━━━━━━━━━━━━━━━━\n"
    msg += f"🌐 *IP:* `{ip}`\n"
    msg += f"🌍 *Paesi:* {', '.join(mv_data['countries'])}\n"
    msg += f"🏢 *ASN:* {', '.join(mv_data['asns'])}\n"
    msg += f"🎯 *Tipi di attacco:* {', '.join(mv_data['attack_types'])}\n"
    msg += f"📊 *Eventi totali:* {mv_data['total_events']}\n"
    msg += f"⚠️ *Risk combinato:* {combined_risk} ({severity})\n"
    
    if mv_data['duration_seconds'] > 0:
        duration_min = mv_data['duration_seconds'] / 60
        msg += f"🕒 *Durata campagna:* {duration_min:.1f} minuti\n"
    
    msg += f"📅 *Primo visto:* {mv_data['first_seen'][:19] if mv_data['first_seen'] else 'N/A'}\n"
    msg += f"📅 *Ultimo visto:* {mv_data['last_seen'][:19] if mv_data['last_seen'] else 'N/A'}\n"
    
    return msg


def check_and_send_correlated_alerts():
    """
    Controlla nuovi pattern multi-vettore e invia alert Telegram.
    Da chiamare periodicamente nel thread di background.
    """
    try:
        from modules.telegram_alert import send_alert
        import yaml
    except ImportError:
        return
    
    # Leggi configurazione
    config_file = "/opt/nanobot/nanobot_config.yaml"
    if not os.path.exists(config_file):
        return
    
    try:
        with open(config_file, 'r') as f:
            config = yaml.safe_load(f)
        
        correlation_config = config.get("correlation_alerts", {})
        if not correlation_config.get("enabled", True):
            return
        
        min_severity = correlation_config.get("min_severity", "HIGH")
        
        # Controlla ultimi 24h
        alerts = get_correlated_alerts(hours=24, min_severity=min_severity)
        
        if not alerts:
            return
        
        # Leggi ultimo check per evitare duplicati
        last_check_file = "/opt/nanobot/data/last_correlation_check.txt"
        last_check_ts = ""
        if os.path.exists(last_check_file):
            with open(last_check_file, 'r') as f:
                last_check_ts = f.read().strip()
        
        # Filtra solo alert nuovi (last_seen > last_check)
        new_alerts = []
        for alert in alerts:
            last_seen = alert.get('last_seen', '')
            if last_seen > last_check_ts:
                new_alerts.append(alert)
        
        # Invia alert
        alerts_sent = 0
        for alert in new_alerts:
            msg = format_correlated_alert(alert)
            send_alert(msg, silent=False)
            alerts_sent += 1
        
        # Aggiorna last check
        if new_alerts:
            latest_ts = max(a.get('last_seen', '') for a in new_alerts)
            with open(last_check_file, 'w') as f:
                f.write(latest_ts)
        
        if alerts_sent > 0:
            print(f"[CORRELATION ENGINE] Inviati {alerts_sent} alert multi-vettore.")
            
    except Exception as e:
        print(f"[CORRELATION ENGINE] Errore: {e}")
