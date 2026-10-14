"""
Comando /auto_investigate run <IP> [force]
"""
import logging
from .trigger import run_manual

logger = logging.getLogger(__name__)


def handle_run_ip(parts) -> str:
    """Gestisce il comando run <IP> [force]"""
    if len(parts) < 3:
        return "❌ **Uso**: `/auto_investigate run <IP> [force]`"
    
    target_ip = parts[2].strip()
    force = len(parts) >= 4 and parts[3].lower() == "force"
    
    # Messaggio di avvio
    if force:
        header = f"🚀 **Forzo investigazione manuale su** `{target_ip}` (cooldown ignorato)...\n"
    else:
        header = f"🔍 **Avvio investigazione manuale su** `{target_ip}`...\n"
    
    # Invia messaggio "sto lavorando" subito (UX migliore)
    try:
        from nanobot import send_message, get_telegram_chat_id
        chat_id = int(get_telegram_chat_id())
        if chat_id:
            send_message(chat_id, header + "⏳ Questo processo può richiedere 1-3 minuti")
    except Exception as e:
        logger.warning(f"[CommandsIP] Impossibile inviare messaggio di avvio: {e}")
    
    # Esegui investigazione
    try:
        result = run_manual(target_ip, force=force)
        return result
    except Exception as e:
        logger.error(f"[CommandsIP] Errore run manuale: {e}", exc_info=True)
        return f"❌ Errore investigazione: `{str(e)[:200]}`"
