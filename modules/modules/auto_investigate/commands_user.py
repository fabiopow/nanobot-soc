"""
Comando /auto_investigate user <username> [force]
"""
import re
import logging
from .cooldown import is_in_cooldown, set_cooldown

logger = logging.getLogger(__name__)


def is_valid_username(username: str) -> bool:
    """
    Valida username: deve essere alfanumerico con caratteri speciali limitati.
    Non deve essere un IP address.
    """
    # Rifiuta se sembra un IP
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if re.match(ip_pattern, username):
        return False
    
    # Accetta solo caratteri validi per username Unix
    # Lettere, numeri, _, -, . (max 32 caratteri)
    username_pattern = r'^[a-zA-Z0-9_\-\.]{1,32}$'
    return bool(re.match(username_pattern, username))


def handle_user_investigation(parts) -> str:
    """Gestisce il comando user <username> [force]"""
    if len(parts) < 3:
        return "❌ **Uso**: `/auto_investigate user <username> [force]`\n\nEsempio: `/auto_investigate user fabiopow`"
    
    username = parts[2].strip()
    force = len(parts) >= 4 and parts[3].lower() == "force"
    
    # Validazione username
    if not is_valid_username(username):
        return (
            f"❌ **Username non valido**: `{username}`\n\n"
            f"• Deve essere alfanumerico (max 32 caratteri)\n"
            f"• Caratteri ammessi: a-z, A-Z, 0-9, _, -, .\n"
            f"• Non può essere un IP address"
        )
    
    # Cooldown con prefisso user: per distinguere da host e IP
    cooldown_key = f"user:{username}"
    
    if not force and is_in_cooldown(cooldown_key):
        return (
            f"⏸️ **Cooldown attivo**: utente `{username}` già investigato di recente.\n"
            f"Usa `/auto_investigate user {username} force` per forzare."
        )
    
    # Messaggio di avvio
    if force:
        header = f"🚀 **Forzo investigazione user su** `{username}` (cooldown ignorato)...\n"
    else:
        header = f"🔍 **Avvio investigazione user su** `{username}`...\n"
    
    # Invia messaggio "sto lavorando" subito (UX migliore)
    try:
        from nanobot import send_message, get_telegram_chat_id
        chat_id = int(get_telegram_chat_id())
        if chat_id:
            send_message(chat_id, header + "⏳ Questo processo può richiedere 1-2 minuti")
    except Exception as e:
        logger.warning(f"[CommandsUser] Impossibile inviare messaggio di avvio: {e}")
    
    # Esegui investigazione
    try:
        import asyncio
        from .pipelines.user_pipeline import run_user_pipeline
        from .report import build_user_report, save_report
        
        # Crea event loop se non esiste
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        # Esegui pipeline
        results = loop.run_until_complete(run_user_pipeline(username))
        
        # Costruisci report
        trigger_info = {
            "source": "USER_INVESTIGATION",
            "severity": "manual",
        }
        report_text = build_user_report(username, results, trigger_info)
        
        # Salva report
        filepath = save_report(report_text, username, report_type="user")
        
        # Registra cooldown
        set_cooldown(cooldown_key)
        
        # Invia a Telegram
        try:
            send_message(chat_id, report_text)
        except Exception as e:
            logger.error(f"[CommandsUser] Errore invio Telegram: {e}")
        
        # Ritorna risultato
        file_info = f"\n💾 Report salvato: `{filepath}`" if filepath else ""
        return f"✅ **Investigazione user completata per** `{username}`{file_info}"
    
    except Exception as e:
        logger.error(f"[CommandsUser] Errore investigazione user: {e}", exc_info=True)
        return f"❌ Errore investigazione user: `{str(e)[:200]}`"
