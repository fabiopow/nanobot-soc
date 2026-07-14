import sys
sys.path.insert(0, "/opt/nanobot")
# modules/ja3_alert_engine.py
import json
import os
from datetime import datetime
from modules.telegram_alert import send_alert as send_telegram

LOG_PATH = "/opt/nanobot/logs/ja3_alerts.log"

def log_alert(data):
    try:
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(data) + "\n")
    except Exception as e:
        print(f"[JA3 ALERT] Errore scrittura log: {e}")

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
    # Formattato in HTML per compatibilità con parse_mode di telegram_alert.py
    msg = (
        f"🚨 <b>JA3 Threat Detected</b>\n"
        f"<b>Family:</b> <code>{ev.get('ja3_family', 'Unknown')}</code>\n"
        f"<b>Status:</b> {ev.get('ja3_threat_level', 'UNKNOWN')}\n"
        f"<b>Source:</b> <code>{ev.get('source', {}).get('ip')}:{ev.get('source', {}).get('port')}</code>\n"
        f"<b>Destination:</b> <code>{ev.get('destination', {}).get('ip')}:{ev.get('destination', {}).get('port')}</code>\n"
        f"<b>JA3:</b> <code>{ev.get('ja3', 'N/A')}</code>\n"
        f"<b>SNI:</b> {ev.get('tls', {}).get('sni', 'N/A')}\n"
        f"<b>Tags:</b> {', '.join(ev.get('ja3_tags', []))}\n"
        f"<b>Timestamp:</b> {ev.get('@timestamp')}"
    )

    try:
        send_telegram(msg)
        log_alert(ev)
        print(f"[JA3 ALERT] ✅ Inviato a Telegram: {ev.get('ja3_family')} da {ev.get('source', {}).get('ip')}")
    except Exception as e:
        print(f"[JA3 ALERT] ❌ Errore invio Telegram: {e}")
