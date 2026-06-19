import json
import subprocess
from datetime import datetime
import os

BANS_FILE = "/opt/nanobot/data/bans.json"

def sync_crowdsec_to_bot():
    try:
        # 1. Recupera i ban da CrowdSec
        raw = subprocess.check_output(["sudo", "cscli", "decisions", "list", "-o", "json"], text=True)
        data = json.loads(raw)
        
        # 2. Carica il database locale
        try:
            with open(BANS_FILE, 'r') as f:
                bot_db = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            bot_db = []

        existing_ips = {b['ip'] for b in bot_db}
        added_count = 0

        # 3. Estrazione e Normalizzazione
        found_decisions = []
        if isinstance(data, list):
            for item in data:
                if 'value' in item:
                    found_decisions.append(item)
                elif 'decisions' in item and item['decisions']:
                    for sub in item['decisions']:
                        found_decisions.append(sub)

        for d in found_decisions:
            ip = d.get('value')
            if ip and ip not in existing_ips:
                bot_db.append({
                    "ip": ip,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "reason": d.get('reason', 'crowdsec_sync'),
                    "source": "sync",
                    "active": True,            # INDISPENSABILE per /listban
                    "duration": d.get('duration', '24h'),
                    "iptables": True
                })
                added_count += 1
                existing_ips.add(ip)

        # 4. Salva il database
        with open(BANS_FILE, 'w') as f:
            json.dump(bot_db, f, indent=4)
            
        print(f"✅ Sincronizzazione completata! IP totali: {len(bot_db)} (Aggiunti: {added_count})")

    except Exception as e:
        print(f"❌ Errore: {e}")

if __name__ == "__main__":
    sync_crowdsec_to_bot()
