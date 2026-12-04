import requests
import re
import threading
import asyncio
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


def _extract_ip_from_text(text: str):
    """
    Estrae il primo IP valido da un testo (HTML o plain).
    Ritorna l'IP come stringa, o None se non trovato.
    """
    if not text:
        return None
    
    # Rimuovi tag HTML per pulizia
    clean_text = clean_html(text)
    
    # Pattern IPv4
    ipv4_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    matches = re.findall(ipv4_pattern, clean_text)
    
    for ip in matches:
        # Validazione IP (evita falsi positivi come 999.999.999.999)
        parts = ip.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            # Evita IP di loopback e multicast
            if not ip.startswith('127.') and not ip.startswith('224.'):
                return ip
    
    return None


def _extract_severity_from_text(text: str) -> str:
    """
    Estrae la severity da un testo (cerca parole chiave).
    Ritorna: 'critical', 'high', 'medium', 'low'
    Default: 'medium' se non trovata
    """
    if not text:
        return 'medium'
    
    text_lower = text.lower()
    
    # Cerca parole chiave in ordine di priorità
    if any(word in text_lower for word in ['critical', 'critico', 'emergency', 'emergenza']):
        return 'critical'
    if any(word in text_lower for word in ['high', 'alto', 'elevato', 'grave']):
        return 'high'
    if any(word in text_lower for word in ['medium', 'medio', 'moderato']):
        return 'medium'
    if any(word in text_lower for word in ['low', 'basso', 'info', 'informativo']):
        return 'low'
    
    # Default: medium
    return 'medium'




def send_document(filepath, caption=None, silent=False):
    """
    Invia un documento (PDF) via Telegram.
    
    Args:
        filepath: Path del file da inviare
        caption: Caption opzionale
        silent: Invio silenzioso
        
    Returns:
        True se inviato con successo
    """
    import os
    
    if not os.path.exists(filepath):
        log_error(f"[TELEGRAM] File non trovato: {filepath}")
        return False
    
    url = f"https://api.telegram.org/bot{TOKEN}/sendDocument"
    
    try:
        with open(filepath, 'rb') as f:
            files = {'document': f}
            data = {
                'chat_id': CHAT_ID,
                'disable_notification': silent
            }
            if caption:
                data['caption'] = caption[:1024]  # Max 1024 chars
            
            r = requests.post(url, data=data, files=files, timeout=30)
            
            if r.status_code == 200:
                return True
            else:
                log_error(f"[TELEGRAM] Errore send_document {r.status_code}: {r.text}")
                return False
                
    except Exception as e:
        log_error(f"[TELEGRAM] Errore invio documento: {e}")
        return False



def _try_auto_investigate(message: str):
    """
    Prova ad avviare investigazione automatica se il messaggio contiene un IP.
    Esegue in background per non bloccare l'invio dell'alert.
    """
    try:
        # Import qui per evitare circular import
        from modules.auto_investigate import on_alert, is_enabled
        
        # Check se auto-investigation è attivo
        if not is_enabled():
            return
        
        # Estrai IP dal messaggio
        target_ip = _extract_ip_from_text(message)
        if not target_ip:
            return
        
        # Estrai severity
        severity = _extract_severity_from_text(message)
        
        # Costruisci alert dict
        alert = {
            'target_ip': target_ip,
            'severity': severity,
            'source': 'telegram_alert',
            'message': message[:500]  # Limita lunghezza per sicurezza
        }

        # Hook Autopilot: genera decisione automatica
        try:
            from modules.autopilot_hooks import hook_pre_investigate
            decision = hook_pre_investigate(
                target_ip,
                {'severity': severity, 'trigger': 'alert', 'source': 'telegram_alert'}
            )
            if decision:
                log_debug(f"[Autopilot] Decision for {target_ip}: {decision.get('action_type', 'unknown')}")
        except Exception as e:
            log_debug(f"[Autopilot] Hook error (non-blocking): {e}")

        
        # Esegui on_alert in modo non bloccante (thread separato)
        def _run_async():
            try:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                loop.run_until_complete(on_alert(alert))
                loop.close()
            except Exception as e:
                log_error(f"[AutoInvestigate] Errore hook automatico: {e}")
        
        thread = threading.Thread(target=_run_async, daemon=True)
        thread.start()
        
    except Exception as e:
        # Se il modulo non è disponibile o c'è un errore, non blocchiamo l'alert
        log_debug(f"[AutoInvestigate] Hook skipped: {e}")


def send_alert(message, silent=False, reply_markup=None):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

    # Prepariamo il payload standard
    payload = {
        "chat_id": CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_notification": silent
    }
    
    # FASE 38: supporto reply_markup per bottoni inline
    if reply_markup:
        payload["reply_markup"] = reply_markup

    try:
        # Usiamo json= invece di data= per maggiore compatibilità
        r = requests.post(url, json=payload, timeout=10)

        if r.status_code != 200:
            log_error(f"[TELEGRAM] Errore {r.status_code}: {r.text}")
            # Se il parser HTML fallisce, lanciamo l'eccezione per andare al fallback
            if "can't parse entities" in r.text or "bad request" in r.text.lower():
                raise ValueError("Telegram HTML Parse Error")
        
        # HOOK AUTO-INVESTIGATE: prova ad avviare investigazione automatica
        _try_auto_investigate(message)
        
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
            
            # HOOK AUTO-INVESTIGATE: prova anche con il fallback
            if rf.status_code == 200:
                _try_auto_investigate(message)
            
            return rf.status_code == 200
        except Exception as e2:
            log_error(f"[TELEGRAM] Fallimento totale: {e2}")
            return False
