"""
Comando Telegram /cancel_autoban per annullare ban pending
"""
import sys
sys.path.insert(0, '/opt/nanobot')

def handle_cancel_autoban(message_text, chat_id):
    """
    Gestisce il comando /cancel_autoban <ip>
    """
    import json
    from modules.telegram_alert import send_alert
    
    # Estrai l'IP dal messaggio
    parts = message_text.split()
    if len(parts) < 2:
        send_alert("❌ Uso corretto: /cancel_autoban <IP>")
        return
    
    ip = parts[1]
    
    # Carica la coda pending
    try:
        with open('/opt/nanobot/data/pending_autoban.json', 'r') as f:
            pending = json.load(f)
    except:
        pending = {}
    
    if ip in pending:
        del pending[ip]
        with open('/opt/nanobot/data/pending_autoban.json', 'w') as f:
            json.dump(pending, f, indent=2)
        send_alert(f"✅ Ban pending per {ip} ANNULLATO con successo.")
        print(f"[CANCEL_AUTOBAN] ✅ Ban per {ip} annullato dall'operatore")
    else:
        send_alert(f"⚠️ Nessun ban pending trovato per {ip}")
        print(f"[CANCEL_AUTOBAN] ⚠️ IP {ip} non trovato nella coda pending")
