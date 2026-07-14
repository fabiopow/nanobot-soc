# modules/ja3_alert_engine.py
import json
import os
from datetime import datetime

LOG_PATH = "/opt/nanobot/logs/ja3_alerts.log"

def log_alert(data):
    try:
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(data) + "\n")
    except Exception as e:
        print(f"[JA3 ALERT] Errore scrittura log: {e}")

def should_alert(ev):
    # Allineato con le chiavi generate da ja3_enricher.py
    if ev.get("ja3_threat_level") == "CRIT":
        return True
    if ev.get("ja3_family") in ["malware", "c2", "tor"]:
        return True
    tags = ev.get("ja3_tags", [])
    if "malware" in tags or "c2" in tags or "tor" in tags:
        return True
    return False

def send_alert(ev):
    try:
        from modules.alert_dispatcher import send_telegram_alert
    except ImportError:
        # Fallback se il modulo si chiama diversamente nel tuo progetto
        try:
            from modules.telegram_bot import send_telegram_alert
        except ImportError:
            print("[JA3 ALERT] Impossibile importare send_telegram_alert")
            return

    msg = (
        f"🚨 *JA3 Threat Detected*\n"
        f"*Family:* `{ev.get('ja3_family', 'Unknown')}`\n"
        f"*Status:* {ev.get('ja3_threat_level', 'UNKNOWN')}\n"
        f"*Source:* `{ev.get('source', {}).get('ip')}:{ev.get('source', {}).get('port')}`\n"
        f"*Destination:* `{ev.get('destination', {}).get('ip')}:{ev.get('destination', {}).get('port')}`\n"
        f"*JA3:* `{ev.get('ja3', 'N/A')}`\n"
        f"*SNI:* {ev.get('tls', {}).get('sni', 'N/A')}\n"
        f"*Tags:* {', '.join(ev.get('ja3_tags', []))}\n"
        f"*Timestamp:* {ev.get('@timestamp')}"
    )

    try:
        send_telegram_alert(msg)
        log_alert(ev)
        print(f"[JA3 ALERT] Inviato: {ev.get('ja3_family')} da {ev.get('source', {}).get('ip')}")
    except Exception as e:
        print(f"[JA3 ALERT] Errore invio Telegram: {e}")
