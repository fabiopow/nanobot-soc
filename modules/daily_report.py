"""
Daily Report Generator - Fase 5.5
Genera report giornalieri automatici via Telegram con:
- Minacce bloccate (24h)
- Playbook eseguiti
- Top IP pericolosi
- Stato API
- Persona UBA summary
"""
import json
import os
from datetime import datetime, timedelta
from collections import Counter

DATA_DIR = "/opt/nanobot/data"

def safe_load_json(filepath, default=None):
    """Carica un file JSON in modo sicuro"""
    try:
        if os.path.exists(filepath):
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
    except Exception as e:
        print(f"[DAILY_REPORT] Errore caricamento {filepath}: {e}")
    return default if default is not None else {}

def get_banned_ips_24h():
    """Conta IP bannati nelle ultime 24h"""
    ban_file = os.path.join(DATA_DIR, "banned_ips.json")
    bans = safe_load_json(ban_file, [])
    
    if not isinstance(bans, list):
        return 0
    
    cutoff = datetime.now() - timedelta(hours=24)
    recent_bans = []
    
    for ban in bans:
        try:
            ts = ban.get("timestamp") or ban.get("banned_at") or ban.get("ts")
            if not ts:
                continue
            ban_time = datetime.fromisoformat(ts.replace('Z', '+00:00'))
            if ban_time.replace(tzinfo=None) >= cutoff:
                recent_bans.append(ban)
        except:
            continue
    
    # Contiamo anche i ban storici totali
    total_bans = len(bans)
    
    return len(recent_bans), total_bans

def get_playbook_stats_24h():
    """Statistiche playbook ultime 24h"""
    log_file = os.path.join(DATA_DIR, "playbook_executions.jsonl")
    
    if not os.path.exists(log_file):
        return {"total": 0, "real": 0, "simulated": 0, "top_playbooks": []}
    
    cutoff = datetime.now() - timedelta(hours=24)
    executions = []
    
    try:
        with open(log_file, 'r', encoding='utf-8') as f:
            for line in f:
                if line.strip():
                    try:
                        record = json.loads(line)
                        exec_time = datetime.fromisoformat(record.get("timestamp", ""))
                        if exec_time >= cutoff:
                            executions.append(record)
                    except:
                        continue
    except Exception as e:
        print(f"[DAILY_REPORT] Errore lettura playbook log: {e}")
        return {"total": 0, "real": 0, "simulated": 0, "top_playbooks": []}
    
    total = len(executions)
    real = sum(1 for e in executions if not e.get("simulated", False))
    simulated = total - real
    
    # Top playbook
    playbook_counts = Counter(e.get("playbook_name", "Unknown") for e in executions)
    top_playbooks = playbook_counts.most_common(3)
    
    return {
        "total": total,
        "real": real,
        "simulated": simulated,
        "top_playbooks": top_playbooks
    }

def get_top_risky_ips(limit=5):
    """Top IP per risk score"""
    risk_data = safe_load_json(os.path.join(DATA_DIR, "persona_risk.json"), {})
    
    ip_scores = []
    for ip, entries in risk_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            score = latest.get("risk_score", 0)
            level = latest.get("risk_level", "UNKNOWN")
            ip_scores.append({"ip": ip, "score": score, "level": level})
    
    ip_scores.sort(key=lambda x: x["score"], reverse=True)
    return ip_scores[:limit]

def get_api_status():
    """Stato delle API configurate"""
    try:
        from modules.secret_loader import get_secret
        
        apis = {
            "AbuseIPDB": get_secret("abuseipdb"),
            "GreyNoise": get_secret("greynoise"),
            "OTX": get_secret("otx")
        }
        
        status = {}
        for name, key in apis.items():
            status[name] = "✅" if key else "❌"
        
        return status
    except Exception as e:
        print(f"[DAILY_REPORT] Errore API status: {e}")
        return {}

def get_persona_summary():
    """Riepilogo Persona UBA"""
    risk_data = safe_load_json(os.path.join(DATA_DIR, "persona_risk.json"), {})
    drift_data = safe_load_json(os.path.join(DATA_DIR, "persona_drift.json"), {})
    
    total_hosts = len(risk_data)
    high_risk_hosts = 0
    
    for ip, entries in risk_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            if latest.get("risk_level") in ["HIGH", "CRITICAL"]:
                high_risk_hosts += 1
    
    # Drift medio
    drift_values = []
    for ip, entries in drift_data.items():
        if isinstance(entries, list) and len(entries) > 0:
            latest = entries[-1]
            d = latest.get("drift_score") or latest.get("drift") or 0
            if isinstance(d, (int, float)):
                drift_values.append(d)
    
    avg_drift = sum(drift_values) / len(drift_values) if drift_values else 0
    
    return {
        "total_hosts": total_hosts,
        "high_risk_hosts": high_risk_hosts,
        "avg_drift": round(avg_drift, 1)
    }

def get_top_attackers_24h(limit=5):
    """Top IP per numero di alert nelle ultime 24h"""
    try:
        from modules import threat_logger
        events = threat_logger.get_recent_threats(limit=10000)
        cutoff = datetime.now() - timedelta(hours=24)
        
        ip_counter = Counter()
        for e in events:
            try:
                ts = datetime.fromisoformat(e.get('timestamp', ''))
                if ts >= cutoff:
                    ip = e.get('ip')
                    if ip:
                        ip_counter[ip] += 1
            except:
                continue
        
        return ip_counter.most_common(limit)
    except Exception as e:
        print(f"[DAILY_REPORT] Errore top attackers: {e}")
        return []

def generate_daily_report():
    """Genera il report giornaliero completo"""
    now = datetime.now()
    date_str = now.strftime("%d/%m/%Y %H:%M")
    
    # Raccogli tutti i dati
    recent_bans, total_bans = get_banned_ips_24h()
    playbook_stats = get_playbook_stats_24h()
    top_ips = get_top_risky_ips(5)
    api_status = get_api_status()
    persona_summary = get_persona_summary()
    top_attackers = get_top_attackers_24h(5)
    
    # Costruisci il messaggio
    msg = f"🛡️ *NANOBOT SOAR: Daily Report*\n"
    msg += f"📅 *Data:* {date_str}\n"
    msg += "━━━━━━━━━━━━━━━━━━━━\n\n"
    
    # Top Attackers
    if top_attackers:
        msg += "🔥 *Top Attackers (24h)*\n"
        for ip, count in top_attackers:
            msg += f"• `{ip}`: {count} alert\n"
        msg += "\n"
    
    # Ban Summary
    msg += "🚫 *Ban Summary*\n"
    msg += f"• Totale IP bannati (storico): {total_bans}\n"
    msg += f"• Ban nelle ultime 24h: {recent_bans}\n\n"
    
    # Playbook eseguiti
    msg += "🎯 *Playbook Eseguiti (24h)*\n"
    msg += f"• Totali: {playbook_stats['total']}\n"
    msg += f"• Reali: {playbook_stats['real']} | Simulati: {playbook_stats['simulated']}\n"
    if playbook_stats['top_playbooks']:
        top_names = ", ".join([f"{name} ({count})" for name, count in playbook_stats['top_playbooks']])
        msg += f"• Top: {top_names}\n"
    msg += "\n"
    
    # Top IP per Risk Score
    if top_ips:
        msg += "⚠️ *Top IP per Risk Score*\n"
        for i, ip_data in enumerate(top_ips[:3], 1):
            level_icon = "🔴" if ip_data['level'] in ["HIGH", "CRITICAL"] else "🟡"
            msg += f"{i}. `{ip_data['ip']}` - Score: {ip_data['score']} {level_icon}\n"
        msg += "\n"
    
    # Stato API
    if api_status:
        msg += "🔑 *Stato Threat Intelligence API*\n"
        for api_name, status in api_status.items():
            msg += f"• {api_name}: {status}\n"
        msg += "\n"
    
    # Persona UBA
    msg += "🧠 *Persona UBA*\n"
    msg += f"• Host tracciati: {persona_summary['total_hosts']}\n"
    msg += f"• Host ad alto rischio: {persona_summary['high_risk_hosts']}\n"
    msg += f"• Drift medio: {persona_summary['avg_drift']}\n\n"
    
    msg += "━━━━━━━━━━━━━━━━━━━━\n"
    msg += "✅ _Sistema operativo e stabile._"
    
    return msg

def send_daily_report():
    """Invia il report giornaliero via Telegram"""
    try:
        from modules.telegram_alert import send_alert
        
        report = generate_daily_report()
        send_alert(report, silent=False)
        print(f"[DAILY_REPORT] ✅ Report giornaliero inviato con successo")
        return True
    except Exception as e:
        print(f"[DAILY_REPORT] ❌ Errore invio report: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    print("🚀 Generazione Daily Report di test...")
    print(generate_daily_report())
    print("\n--- INVIO A TELEGRAM ---")
    send_daily_report()
