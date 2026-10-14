# Autopilot v2 integration (FASE 31 - Step 6)
try:
    from modules.autopilot_hooks import hook_on_correlation
except ImportError:
    hook_on_correlation = None


"""
Correlation Engine - Multi-Motore
Correla eventi da diverse fonti (UBA, JA3, Risk Engine, Geo) per identificare pattern complessi.
"""
import json
import geoip2.database
import os
import os
from datetime import datetime, timedelta
from collections import defaultdict
from modules import threat_logger
from modules.ban_manager import ban_ip, get_ban_by_ip
from modules.playbook_engine import process_event_with_playbooks
from modules.soar_cooldown import check_and_set_cooldown
from modules.telegram_alert import send_alert

# Threat Tracking integration
try:
    from modules.threat_tracking import ThreatTracker
    THREAT_TRACKER_ENABLED = True
except ImportError:
    THREAT_TRACKER_ENABLED = False
    ThreatTracker = None

# Soglie di correlazione
MULTI_VECTOR_THRESHOLD = 1  # STEP 04: Minimo 3 tipi di attacco diversi per attivare Difesa Autonoma
TIME_WINDOW_MINUTES = 60  # Finestra temporale per correlazione
CORRELATION_SCORE_BOOST = 15  # Boost per ogni tipo di attacco aggiuntivo


def enrich_ip_with_geoip(ip):
    """
    Arricchisce un IP con dati GeoIP reali da MaxMind.
    
    Returns:
        dict: {country, city, lat, lon, asn, isp}
    """
    result = {
        'country': 'N/A',
        'city': 'N/A',
        'lat': None,
        'lon': None,
        'asn': 'N/A',
        'isp': 'N/A'
    }
    
    try:
        # Cerca il database GeoLite2-City
        db_paths = [
            '/usr/share/GeoIP/GeoLite2-City.mmdb',
            '/var/lib/GeoIP/GeoLite2-City.mmdb',
            'modules/GeoLite2-City.mmdb'
        ]
        
        db_path = None
        for path in db_paths:
            if os.path.exists(path):
                db_path = path
                break
        
        if not db_path:
            return result
        
        with geoip2.database.Reader(db_path) as reader:
            response = reader.city(ip)
            
            result['country'] = response.country.name or 'N/A'
            result['city'] = response.city.name or 'N/A'
            result['lat'] = response.location.latitude
            result['lon'] = response.location.longitude
            
            # ASN e ISP (se disponibili nel database)
            if hasattr(response, 'subdivisions') and response.subdivisions:
                result['isp'] = response.subdivisions[0].names.get('en', 'N/A')
    
    except Exception as e:
        # IP privato o errore - ritorna valori di default
        pass
    
    return result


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
            
            # Arricchisci con GeoIP reale
            geo_data = enrich_ip_with_geoip(ip)
            
            # Raccogli dettagli (usa GeoIP se disponibile, altrimenti fallback sugli eventi)
            countries = set()
            if geo_data['country'] != 'N/A':
                countries.add(geo_data['country'])
            else:
                countries.update(e.get('geo', 'N/A') for e in events)
            
            asns = set()
            if geo_data['asn'] != 'N/A':
                asns.add(geo_data['asn'])
            else:
                asns.update(e.get('asn', 'N/A') for e in events)
            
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
                'city': geo_data['city'],
                'lat': geo_data['lat'],
                'lon': geo_data['lon'],
                'isp': geo_data['isp'],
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



def track_threat_actor(ip: str, mv_data: dict = None):
    """
    Integrazione Threat Tracking - traccia threat actor per attacco
    
    Called when multi-vector attack detected or high severity alert
    """
    if not THREAT_TRACKER_ENABLED or ThreatTracker is None:
        return None
    
    try:
        tracker = ThreatTracker()
        
        # Build session data from correlation data
        session_data = {
            "start_time": datetime.now().isoformat(),
            "end_time": datetime.now().isoformat(),
            "duration_seconds": 0,
            "ttps": [],
            "ja3_fingerprints": [],
            "target_ports": [],
            "target_services": [],
            "max_severity": "UNKNOWN",
            "events": []
        }
        
        # Extract from mv_data if available
        if mv_data:
            events = mv_data.get("events", [])
            session_data["events"] = events
            session_data["ttps"] = mv_data.get("ttps", [])
            session_data["ja3_fingerprints"] = mv_data.get("ja3_hashes", [])
            session_data["target_ports"] = list(mv_data.get("ports", set()))
            session_data["max_severity"] = mv_data.get("max_severity", "UNKNOWN")
            
            # Calculate duration
            if events and len(events) > 1:
                try:
                    first_ts = events[0].get("timestamp")
                    last_ts = events[-1].get("timestamp")
                    if first_ts and last_ts:
                        from datetime import datetime as dt
                        t1 = dt.fromisoformat(first_ts.replace("Z", "+00:00"))
                        t2 = dt.fromisoformat(last_ts.replace("Z", "+00:00"))
                        session_data["duration_seconds"] = int((t2 - t1).total_seconds())
                        session_data["start_time"] = first_ts
                        session_data["end_time"] = last_ts
                except Exception:
                    pass
        
        # Process attack through tracker
        result = tracker.process_attack(ip, session_data)
        
        tracker.close()
        
        # Log for debugging
        try:
            import logging
            logging.getLogger(__name__).info(
                f"[THREAT-TRACKING] Actor tracked: {result['actor_id']} "
                f"(new={result['isNewActor']}, session={result['session_id'][:20]}...)"
            )
        except Exception:
            print(f"[THREAT-TRACKING] Actor tracked: {result['actor_id']}")
        
        return result
        
    except Exception as e:
        try:
            import logging
            logging.getLogger(__name__).error(f"[THREAT-TRACKING] Error: {e}")
        except Exception:
            print(f"[THREAT-TRACKING] Error: {e}")
        return None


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

# ============================================================
# STEP 04: DIFESA AUTONOMA (3 Segnali Correlati → Auto-Ban)
# ============================================================
def enforce_autonomous_defense(hours=1):
    """
    Controlla IP con >= 3 vettori di attacco correlati e applica auto-ban
    se il rischio è HIGH/CRITICAL e il cooldown è libero.
    """
    try:
        multi_vectors = detect_multi_vector(hours=hours)
        if not multi_vectors:
            return

        for mv in multi_vectors:
            ip = mv['ip']
            severity = mv['severity']
            risk = mv['combined_risk']
            vectors = mv['attack_types']
            
            # Triggera solo per HIGH o CRITICAL
            if severity not in ['HIGH', 'CRITICAL']:
                continue
                
            # Verifica se già bannato
            if get_ban_by_ip(ip):
                continue
                
            # === COOLDOWN INTELLIGENTE (Step 05) ===
            # 30 minuti di cooldown per difesa autonoma
            if check_and_set_cooldown(ip, "autonomous_defense", cooldown_minutes=30):
                print(f"[AUTONOMOUS_DEFENSE] 🛑 Cooldown attivo per {ip}, skip auto-ban")
                continue

            # === THREAT TRACKING (Step 06) ===
            # Traccia threat actor prima dell'azione difensiva
            try:
                track_threat_actor(ip, mv)
                print(f"[AUTONOMOUS_DEFENSE] 🎯 Threat actor tracked per {ip}")
            except Exception as e:
                print(f"[AUTONOMOUS_DEFENSE] ⚠️ Threat tracking error: {e}")
                
            # Accoda auto-ban con timeout risk-adaptive (CRITICAL=3m, HIGH=10m, MEDIUM=20m, LOW=30m)
            # invece di eseguirlo subito, per dare una finestra di revisione umana
            from modules.ban_manager import queue_autoban, PENDING_TIMEOUT_MINUTES

            reason = f"Autonomous Defense: {len(vectors)} correlated vectors ({', '.join(vectors)})"

            execute_at = queue_autoban(
                ip=ip,
                reason=reason,
                severity=severity,
                source="AutonomousDefense",
                duration="24h",
                actor_name="MULTI_VECTOR_AUTO",
                campaign_id=f"AUTO-CORR-{ip.replace('.', '-')}"
            )

            # Esegui playbook dinamici (Fase 5.2)
            try:
                playbook_event = {
                    'ip': ip,
                    'severity': severity,
                    'actor_name': 'MULTI_VECTOR_AUTO',
                    'vectors': vectors,
                    'reason': reason,
                    'campaign_id': f"AUTO-CORR-{ip.replace('.', '-')}"
                }
                playbook_results = process_event_with_playbooks(playbook_event, simulate=False)
                if playbook_results:
                    print(f"[PLAYBOOK] {len(playbook_results)} playbook eseguiti per {ip}")
            except Exception as e:
                print(f"[PLAYBOOK] Errore esecuzione playbook: {e}")

            if execute_at is not None:
                timeout_min = PENDING_TIMEOUT_MINUTES.get(severity, 15)
                print(
                    f"[AUTONOMOUS_DEFENSE] ⏳ AUTO-BAN QUEUED: {ip} "
                    f"(Risk: {risk}, Severity: {severity}, exec in {timeout_min}min)"
                )
                
                # Invia alert Telegram
                try:
                    alert_msg = (
                        f"🚨 *DIFESA AUTONOMA ATTIVATA* 🚨\n\n"
                        f"🎯 **Target:** `{ip}`\n"
                        f"⚠️ **Risk Score:** {risk}/100 ({severity})\n"
                        f"🔗 **Vettori Correlati:** {len(vectors)}\n"
                        f"   • {', '.join(vectors)}\n\n"
                        f"🛡️ **Azione:** Auto-Ban 24h applicato\n"
                        f"⏱️ **Cooldown:** 30 min attivi"
                    )
                    send_alert(alert_msg)
                except Exception as e:
                    print(f"[AUTONOMOUS_DEFENSE] Errore invio alert: {e}")
                    
    except Exception as e:
        print(f"[AUTONOMOUS_DEFENSE] Errore critico: {e}")
