import os
import requests
import re
from logger import log_error, log_debug

# Token caricato dinamicamente da secret_loader
from modules.secret_loader import get_telegram_token, get_telegram_chat_id
TOKEN = get_telegram_token()
CHAT_ID = get_telegram_chat_id()

def clean_html(raw_html):
    """Rimuove brutalmente tutti i tag HTML."""
    if not raw_html: return ""
    cleanr = re.compile('<.*?>')
    return re.sub(cleanr, '', str(raw_html))

def send_alert(message, silent=False):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    
    # Prepariamo il payload standard
    payload = {
        "chat_id": CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_notification": silent
    }

    try:
        # Usiamo json= invece di data= per maggiore compatibilità
        r = requests.post(url, json=payload, timeout=10)
        
        if r.status_code != 200:
            log_error(f"[TELEGRAM] Errore {r.status_code}: {r.text}")
            # Se il parser HTML fallisce, lanciamo l'eccezione per andare al fallback
            if "can't parse entities" in r.text or "bad request" in r.text.lower():
                raise ValueError("Telegram HTML Parse Error")
        return True

    except Exception as e:
        log_debug(f"[TELEGRAM] Fallback attivato a causa di: {e}")
        
        # FALLBACK: Testo pulito, senza parse_mode
        clean_text = clean_html(message)
        payload_fallback = {
            "chat_id": CHAT_ID,
            "text": f"⚠️ [BOT FALLBACK]\n{clean_text}",
            "disable_notification": silent
        }
        
        try:
            rf = requests.post(url, json=payload_fallback, timeout=10)
            return rf.status_code == 200
        except Exception as e2:
            log_error(f"[TELEGRAM] Fallimento totale: {e2}")
            return False
