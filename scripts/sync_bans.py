import json
import subprocess
from datetime import datetime

# ═══════════════════════════════════════════════════════════════
# WHITELIST CHECK - SOLO IP specifici, NO subnet
# ═══════════════════════════════════════════════════════════════
def is_ip_whitelisted(ip):
    """Controlla se IP è fidato - MAI bannare questi IP.
    Usa SOLO IP singoli, niente subnet per sicurezza pivoting."""
    from pathlib import Path
    import json
    
    # IP fidati hardcoded
    TRUSTED_IPS = {
        '192.168.1.54',    # PC principale
        '192.168.1.52',    # Wazuh SIEM server
        '192.168.1.155',   # Nanobot server
        '192.168.1.195',   # Server Debian admin
        '192.168.1.254',   # Router
        '127.0.0.1',       # Localhost
        '::1',             # IPv6 localhost
    }
    
    # Da whitelist_persistent.txt
    wl_file = Path('/opt/nanobot/config/whitelist_persistent.txt')
    if wl_file.exists():
        for line in wl_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                TRUSTED_IPS.add(line)
    
    # Da soc_whitelist.json
    soc_wl = Path('/opt/nanobot/config/soc_whitelist.json')
    if soc_wl.exists():
        try:
            data = json.loads(soc_wl.read_text())
            for wl_ip in data.get('whitelisted_ips', []):
                TRUSTED_IPS.add(wl_ip)
        except:
            pass
    
    # Check diretto
    return ip in TRUSTED_IPS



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
