import json
import subprocess
from datetime import datetime
import os

# Configurazione percorsi
BANS_FILE = "/opt/nanobot/data/bans.json"

def parse_crowdsec_time(ts_string):
    """Converte il timestamp ISO di CrowdSec in un formato leggibile YYYY-MM-DD HH:MM:SS"""
    if not ts_string:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        # Gestisce i formati 2026-04-18T23:26:46Z o con microsecondi
        clean_ts = ts_string.split('.')[0].replace('Z', '').replace('T', ' ')
        return clean_ts
    except Exception:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def sync_logic():
    print(f"[{datetime.now()}] Avvio scansione CrowdSec con recupero timestamp reali...")
    try:
        # 1. Recupera i dati RAW da CrowdSec
        import shutil
        cmd = ["cscli", "decisions", "list", "-o", "json"]
        if os.geteuid() != 0 and shutil.which("sudo"):
            cmd = ["sudo"] + cmd
        raw = subprocess.check_output(cmd, text=True)
        data = json.loads(raw)

        # 2. Carica il database locale del bot
        if not os.path.exists(BANS_FILE):
            bot_db = []
        else:
            try:
                with open(BANS_FILE, 'r') as f:
                    bot_db = json.load(f)
            except json.JSONDecodeError:
                bot_db = []

        existing_ips = {b['ip'] for b in bot_db}
        added_count = 0

        # 3. Parsing flessibile (Cerca IP in liste piatte o annidate)
        found_decisions = []
        if isinstance(data, list):
            for item in data:
                if 'value' in item: # Formato piatto (decisions list standard)
                    found_decisions.append(item)
                elif 'decisions' in item and item['decisions']: # Formato annidato (alerts list)
                    for sub in item['decisions']:
                        found_decisions.append(sub)

        # 4. Aggiornamento Database
        for d in found_decisions:
            ip = d.get('value')
            if ip and ip not in existing_ips:
                # Recupera il timestamp originale di CrowdSec
                real_ts = parse_crowdsec_time(d.get('updated_at') or d.get('created_at'))
                
                bot_db.append({
                    "ip": ip,
                    "timestamp": real_ts,           # <--- ORA USA IL TEMPO REALE
                    "reason": d.get('scenario') or d.get('reason', 'crowdsec_sync'),
                    "source": "sync",
                    "active": True,                 # Forza visibilità in /listban
                    "duration": d.get('duration', '24h'),
                    "iptables": True
                })
                added_count += 1
                existing_ips.add(ip)

        # 5. Scrittura su disco
        with open(BANS_FILE, 'w') as f:
            json.dump(bot_db, f, indent=4)

        return f"✅ Sincronizzazione riuscita. IP totali: {len(bot_db)} (Nuovi: {added_count})"

    except Exception as e:
        return f"❌ Errore critico: {str(e)}"

if __name__ == "__main__":
    result = sync_logic()
    print(result)
