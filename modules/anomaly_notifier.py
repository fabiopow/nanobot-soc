"""
Anomaly Notifier - Fase 5.5 Step 2
Rileva pattern anomali e invia alert immediati via Telegram.
Include sistema di cooldown per evitare spam.
"""
import json
import os
from datetime import datetime, timedelta
import sys
sys.path.insert(0, '/opt/nanobot')
from collections import Counter

DATA_DIR = "/opt/nanobot/data"
COOLDOWN_FILE = os.path.join(DATA_DIR, "anomaly_cooldown.json")

# SOGLIE DI ALLARME (modificabili)
THRESHOLDS = {
    "playbook_spam": {"count": 10, "window_mins": 15},      # 10 esecuzioni stesso playbook in 15 min
    "ti_trigger_spam": {"count": 50, "window_mins": 15},     # 50 trigger TI stesso IP in 15 min
    "critical_spike": {"count": 20, "window_mins": 15}       # 20 eventi CRITICAL in 15 min
}

def load_cooldown():
    try:
        if os.path.exists(COOLDOWN_FILE):
            with open(COOLDOWN_FILE, 'r') as f:
                return json.load(f)
    except:
        pass
    return {}

def save_cooldown(data):
    try:
        with open(COOLDOWN_FILE, 'w') as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"[ANOMALY] Errore salvataggio cooldown: {e}")

def is_in_cooldown(alert_type, cooldown_mins=60):
    """Restituisce True se l'alert è in periodo di cooldown"""
    cooldowns = load_cooldown()
    last_alert = cooldowns.get(alert_type, 0)
    now = datetime.now().timestamp()
    
    if now - last_alert < (cooldown_mins * 60):
        return True
    
    # Aggiorna il timestamp
    cooldowns[alert_type] = now
    save_cooldown(cooldowns)
    return False

def check_playbook_spam():
    """Controlla se un playbook viene eseguito troppo spesso"""
    log_file = os.path.join(DATA_DIR, "playbook_executions.jsonl")
    if not os.path.exists(log_file):
        return None
    
    cutoff = datetime.now() - timedelta(minutes=THRESHOLDS["playbook_spam"]["window_mins"])
    executions = []
    
    try:
        # Legge solo le ultime 500 righe per performance
        with open(log_file, 'r') as f:
            lines = f.readlines()[-500:]
            for line in lines:
                if line.strip():
                    try:
                        record = json.loads(line)
                        ts = datetime.fromisoformat(record.get("timestamp", ""))
                        if ts >= cutoff:
                            executions.append(record.get("playbook_name", "Unknown"))
                    except:
                        continue
    except Exception as e:
        print(f"[ANOMALY] Errore lettura playbook log: {e}")
        return None
    
    counts = Counter(executions)
    threshold = THRESHOLDS["playbook_spam"]["count"]
    
    for pb_name, count in counts.items():
        if count >= threshold:
            return f"🔄 *Playbook Spam Rilevato*\nIl playbook `{pb_name}` è stato eseguito {count} volte negli ultimi {THRESHOLDS['playbook_spam']['window_mins']} minuti."
    return None

def check_ti_trigger_spam():
    """Controlla se un IP sta triggerando costantemente le regole TI"""
    try:
        from modules import threat_logger
        events = threat_logger.get_recent_threats(limit=2000)
        cutoff = datetime.now() - timedelta(minutes=THRESHOLDS["ti_trigger_spam"]["window_mins"])
        
        ip_counts = Counter()
        for e in events:
            try:
                ts = datetime.fromisoformat(e.get('timestamp', ''))
                if ts >= cutoff and e.get('ti_matched'): # Assumiamo che ci sia un flag ti_matched o simile
                    ip_counts[e.get('ip')] += 1
            except:
                continue
        
        threshold = THRESHOLDS["ti_trigger_spam"]["count"]
        for ip, count in ip_counts.items():
            if count >= threshold:
                return f"🎯 *TI Trigger Spam Rilevato*\nL'IP `{ip}` ha triggerato regole di Threat Intelligence {count} volte negli ultimi {THRESHOLDS['ti_trigger_spam']['window_mins']} minuti."
    except Exception as e:
        print(f"[ANOMALY] Errore check TI spam: {e}")
    return None

def check_critical_spike():
    """Controlla picchi anomali di eventi CRITICAL"""
    try:
        from modules import threat_logger
        events = threat_logger.get_recent_threats(limit=2000)
        cutoff = datetime.now() - timedelta(minutes=THRESHOLDS["critical_spike"]["window_mins"])
        
        critical_count = 0
        for e in events:
            try:
                ts = datetime.fromisoformat(e.get('timestamp', ''))
                if ts >= cutoff:
                    severity = str(e.get('severity', '')).upper()
                    if severity in ['CRITICAL', 'HIGH']:
                        critical_count += 1
            except:
                continue
        
        threshold = THRESHOLDS["critical_spike"]["count"]
        if critical_count >= threshold:
            return f"🚨 *Picco Anomalo Eventi CRITICAL/HIGH*\nRilevati {critical_count} eventi ad alta severità negli ultimi {THRESHOLDS['critical_spike']['window_mins']} minuti."
    except Exception as e:
        print(f"[ANOMALY] Errore check critical spike: {e}")
    return None

def run_anomaly_checks():
    """Esegue tutti i check e invia alert se necessario"""
    print("[ANOMALY] Avvio controllo anomalie...")
    alerts = []
    
    # 1. Playbook Spam
    alert = check_playbook_spam()
    if alert and not is_in_cooldown("playbook_spam", cooldown_mins=60):
        alerts.append(alert)
        
    # 2. TI Trigger Spam
    alert = check_ti_trigger_spam()
    if alert and not is_in_cooldown("ti_spam", cooldown_mins=30):
        alerts.append(alert)
        
    # 3. Critical Spike
    alert = check_critical_spike()
    if alert and not is_in_cooldown("critical_spike", cooldown_mins=30):
        alerts.append(alert)
        
    # Invio alert
    if alerts:
        try:
            from modules.telegram_alert import send_alert
            message = "⚠️ *ANOMALY DETECTION ALERT*\n" + "-"*30 + "\n\n" + "\n\n".join(alerts)
            send_alert(message, silent=False)
            print(f"[ANOMALY] ✅ Inviati {len(alerts)} alert anomali.")
        except Exception as e:
            print(f"[ANOMALY] ❌ Errore invio Telegram: {e}")
    else:
        print("[ANOMALY] ✅ Nessuna anomalia rilevata.")

if __name__ == "__main__":
    run_anomaly_checks()
