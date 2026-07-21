from modules.hunt_playbook_trigger import evaluate_and_respond
from modules.hunt_campaign_integrator import integrate_hunt_finding
"""
Auto-Hunting Periodico - STEP 4
Esegue cacce proattive, filtra i duplicati e invia alert Telegram solo per nuove minacce.
"""
import os
import sys
import json
import urllib.request
from datetime import datetime

# Aggiungi la directory radice al path per gli import
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.hunt_automation import execute_hunt

STATE_FILE = "/opt/nanobot/data/auto_hunt_state.json"
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

def get_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, 'r') as f:
                return json.load(f)
        except:
            pass
    return {"last_run": None, "seen_findings": []}

def save_state(state):
    with open(STATE_FILE, 'w') as f:
        json.dump(state, f, indent=2)

def send_telegram(message):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("⚠️ Telegram non configurato (mancano TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID nelle env).")
        return False
    
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "Markdown"
    }
    req = urllib.request.Request(url, data=json.dumps(data).encode('utf-8'), headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            print("✅ Messaggio Telegram inviato con successo.")
            return True
    except Exception as e:
        print(f"❌ Errore invio Telegram: {e}")
        return False

def run_auto_hunt():
    print(f"[{datetime.now().isoformat()}] 🕵️ Avvio Auto-Hunting Periodico...")
    state = get_state()
    seen = set(state.get("seen_findings", []))
    new_findings = []
    
    hunt_types = [
        ("c2_beaconing", "📡 C2 Beaconing"),
        ("lateral_movement", "🕸️ Movimento Laterale"),
        ("data_exfiltration", "📤 Esfiltrazione Dati")
    ]
    
    for h_type, h_name in hunt_types:
        print(f"  🔍 Esecuzione caccia: {h_name}")
        try:
            results = execute_hunt(h_type)
            if isinstance(results, list):
                for r in results:
                    # ID univoco per evitare duplicati (IP + Destinazione + Ipotesi)
                    finding_id = f"{r.get('source_ip')}_{r.get('destination')}_{r.get('hypothesis')}"
                    if finding_id not in seen:
                        r['_id'] = finding_id
                        r['_hunt_type'] = h_name
                        new_findings.append(r)
                        seen.add(finding_id)
                        
                        # STEP 5: Integra con il Campaign Engine
                        try:
                            integrate_hunt_finding(r)
                        except Exception as e:
                            print(f"  ⚠️ Errore integrazione campaign per {r.get('source_ip')}: {e}")
                        
                        # STEP 6: Valuta e scatena risposta automatica (SOAR Playbook)
                        try:
                            evaluate_and_respond(r)
                        except Exception as e:
                            print(f"  ⚠️ Errore trigger playbook per {r.get('source_ip')}: {e}")
        except Exception as e:
            print(f"  ❌ Errore durante {h_name}: {e}")
            
    if new_findings:
        print(f"🚨 Trovati {len(new_findings)} NUOVI indicatori di compromissione!")
        msg = "🚨 *NANOBOT AUTO-HUNTING ALERT* 🚨\n\n"
        msg += f"🕒 *Data:* {datetime.now().strftime('%d/%m/%Y %H:%M')}\n"
        msg += f"🔍 *Nuove minacce rilevate:* {len(new_findings)}\n\n"
        
        for f in new_findings:
            sev = f.get('severity', 'MEDIUM')
            emoji = "🔴" if sev == 'CRITICAL' else "🟠" if sev == 'HIGH' else "🟡"
            msg += f"{emoji} *{f.get('_hunt_type')}*\n"
            msg += f"   👤 *Source:* `{f.get('source_ip')}`\n"
            msg += f"   🎯 *Dest:* `{f.get('destination')}`\n"
            msg += f"   📝 *Dettaglio:* {f.get('details')}\n\n"
            
        msg += "⚠️ *Azione:* Verificare la dashboard Threat Hunting per i dettagli completi."
        
        send_telegram(msg)
    else:
        print("✅ Nessuna nuova minaccia rilevata. La rete appare pulita.")
        
    # Aggiorniamo lo stato (manteniamo solo gli ultimi 2000 ID per efficienza)
    state["last_run"] = datetime.now().isoformat()
    state["seen_findings"] = list(seen)[-2000:]
    save_state(state)
    print("✅ Auto-Hunting completato e stato salvato.")

if __name__ == "__main__":
    run_auto_hunt()
