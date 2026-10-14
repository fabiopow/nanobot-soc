# modules/ja3_alert_engine.py
import sys
sys.path.insert(0, "/opt/nanobot")

import json
import os
import time
from datetime import datetime
from modules.telegram_alert import send_alert as send_telegram
from modules import threat_logger

LOG_PATH = "/opt/nanobot/logs/ja3_alerts.log"
COOLDOWN_PATH = "/opt/nanobot/data/ja3_alert_cooldown.json"
COOLDOWN_MINUTES = 15

def log_alert(data):
    try:
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(data) + "\n")
    except Exception as e:
        print(f"[JA3 ALERT] Errore scrittura log: {e}")

def is_cooldown_active(ja3_hash):
    """Restituisce True se l'allarme per questo JA3 è stato inviato di recente"""
    try:
        if os.path.exists(COOLDOWN_PATH):
            with open(COOLDOWN_PATH, 'r') as f:
                cooldowns = json.load(f)
        else:
            cooldowns = {}
        
        now = time.time()
        if ja3_hash in cooldowns:
            if now - cooldowns[ja3_hash] < (COOLDOWN_MINUTES * 60):
                return True  # Ancora in cooldown
        
        # Aggiorna o imposta il nuovo cooldown
        cooldowns[ja3_hash] = now
        with open(COOLDOWN_PATH, 'w') as f:
            json.dump(cooldowns, f)
        return False
    except Exception:
        return False  # In caso di errore, permette l'allarme (fail-open)

def should_alert(ev):
    if ev.get("ja3_threat_level") == "CRIT":
        return True
    if ev.get("ja3_family") in ["malware", "c2", "tor"]:
        return True
    tags = ev.get("ja3_tags", [])
    if "malware" in tags or "c2" in tags or "tor" in tags:
        return True
    return False

def trigger_ja3_alert(ev):
    ja3_hash = ev.get('ja3') or ev.get('ja3s') or 'unknown'
    
    # 🛡️ CONTROLLO ANTI-SPAM
    if is_cooldown_active(ja3_hash):
        print(f"[JA3 ALERT] ⏸️ Cooldown attivo per {ja3_hash[:16]}... (salto invio)")
        return

    mitre = ev.get("mitre_techniques", [])
    mitre_str = f"\n<b>MITRE:</b> <code>{', '.join(mitre)}</code>" if mitre else ""
    
    msg = (
        f"🚨 <b>JA3 Threat Detected</b>\n"
        f"<b>Family:</b> <code>{ev.get('ja3_family', 'Unknown')}</code>\n"
        f"<b>Status:</b> {ev.get('ja3_threat_level', 'UNKNOWN')}\n"
        f"<b>Source:</b> <code>{ev.get('source', {}).get('ip')}:{ev.get('source', {}).get('port')}</code>\n"
        f"<b>Destination:</b> <code>{ev.get('destination', {}).get('ip')}:{ev.get('destination', {}).get('port')}</code>\n"
        f"<b>JA3:</b> <code>{ev.get('ja3', 'N/A')}</code>\n"
        f"<b>SNI:</b> {ev.get('tls', {}).get('sni', 'N/A')}\n"
        f"<b>Tags:</b> {', '.join(ev.get('ja3_tags', []))}{mitre_str}\n"
    )

    # 🛰️ INTEGRAZIONE THREAT ACTOR MAP (FASE 6.1)
    try:
        # Calcolo risk score coerente
        risk_score = 60
        if ev.get("ja3_threat_level") == "CRIT":
            risk_score = 95
        elif ev.get("ja3_family") in ["malware", "c2", "tor"]:
            risk_score = 85
        elif any(tag in ev.get("ja3_tags", []) for tag in ["malware", "c2", "tor"]):
            risk_score = 80
            
        threat_logger.log_threat_event({
            "ip": ev.get('source', {}).get('ip', 'unknown'),
            "type": "JA3_SUSPICIOUS",
            "risk": risk_score,
            "details": f"JA3: {ev.get('ja3', 'N/A')[:32]}... | Family: {ev.get('ja3_family', 'Unknown')} | SNI: {ev.get('tls', {}).get('sni', 'N/A')}",
            "ja3_hash": ev.get('ja3') or ev.get('ja3s') or 'unknown'
        })
    except Exception as e:
        print(f"[JA3 ALERT] Errore logging su Threat Logger: {e}")

    try:
        send_telegram(msg)
        log_alert(ev)
        print(f"[JA3 ALERT] ✅ Inviato a Telegram: {ev.get('ja3_family')} da {ev.get('source', {}).get('ip')}")
    except Exception as e:
        print(f"[JA3 ALERT] ❌ Errore invio Telegram: {e}")
