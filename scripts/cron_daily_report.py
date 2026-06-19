#!/usr/bin/env python3
import sys
import os
import requests

# Aggiungi il percorso del bot
sys.path.append('/opt/nanobot')
os.chdir('/opt/nanobot')

def load_secrets():
    """Carica le variabili dal file secrets.env"""
    secrets = {}
    secrets_file = '/opt/nanobot/config/secrets.env'
    
    if not os.path.exists(secrets_file):
        return None, None
    
    with open(secrets_file, 'r') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                secrets[key.strip()] = value.strip()
    
    return secrets.get('TELEGRAM_BOT_TOKEN'), secrets.get('TELEGRAM_CHAT_ID')

try:
    # 1. Carica token e chat_id dal file secrets.env
    token, chat_id = load_secrets()
    
    if not token or not chat_id:
        print("❌ Errore: TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID non trovati in secrets.env")
        sys.exit(1)
    
    # 2. Importa il modulo che gestisce il report
    from modules.hunt import hunt_generic

    # 3. Funzione fittizia per catturare TUTTI i messaggi
    captured_messages = []
    def mock_send_message(msg):
        print(f"[DEBUG] Messaggio catturato: {len(msg)} caratteri")
        captured_messages.append(msg)

    # 4. Esegui la logica del report giornaliero
    print("[INFO] Esecuzione handle_dailyreport...")
    hunt_generic.handle_dailyreport(["/daily"], mock_send_message)
    print(f"[INFO] Catturati {len(captured_messages)} messaggi")

    # 5. Concatena tutti i messaggi
    if captured_messages:
        report_text = "\n\n".join(captured_messages)
        print(f"[INFO] Report totale: {len(report_text)} caratteri")
        
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": "🌅 **REPORT GIORNALIERO NANOBOT SOC**\n\n" + report_text,
            "parse_mode": "Markdown"
        }
        response = requests.post(url, json=payload)
        if response.status_code == 200:
            print("✅ Report giornaliero inviato con successo a Telegram.")
        else:
            print(f"❌ Errore Telegram API: {response.text}")
    else:
        print("⚠️ Nessun messaggio generato da handle_dailyreport.")

except Exception as e:
    print(f"❌ Errore durante l'esecuzione dello script: {e}")
    import traceback
    traceback.print_exc()
