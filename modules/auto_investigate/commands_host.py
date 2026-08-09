"""
Comando /auto_investigate host <hostname|IP> [force]
"""
import logging
from .cooldown import is_in_cooldown, set_cooldown

logger = logging.getLogger(__name__)


def handle_host_investigation(parts) -> str:
    """Gestisce il comando host <hostname|IP> [force]"""
    if len(parts) < 3:
        return "❌ **Uso**: `/auto_investigate host <hostname|IP> [force]`"
    
    target = parts[2].strip()
    force = len(parts) >= 4 and parts[3].lower() == "force"
    
    # Cooldown con prefisso host: per distinguere da IP
    cooldown_key = f"host:{target}"
    
    if not force and is_in_cooldown(cooldown_key):
        return (
            f"⏸️ **Cooldown attivo**: host `{target}` già investigato di recente.\n"
            f"Usa `/auto_investigate host {target} force` per forzare."
        )
    
    # Messaggio di avvio
    if force:
        header = f"🚀 **Forzo investigazione host su** `{target}` (cooldown ignorato)...\n"
    else:
        header = f"🔍 **Avvio investigazione host su** `{target}`...\n"
    
    # Invia messaggio "sto lavorando" subito (UX migliore)
    try:
        from nanobot import send_message, get_telegram_chat_id
        chat_id = int(get_telegram_chat_id())
        if chat_id:
            send_message(chat_id, header + "⏳ Questo processo può richiedere 2-4 minuti")
    except Exception as e:
        logger.warning(f"[CommandsHost] Impossibile inviare messaggio di avvio: {e}")
    
    # Esegui investigazione
    try:
        import asyncio
        from .pipelines.host_pipeline import run_host_pipeline
        from .report import build_host_report, save_report
        
        # Crea event loop se non esiste
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        # Esegui pipeline
        results = loop.run_until_complete(run_host_pipeline(target))
        
        # Costruisci report
        trigger_info = {
            "source": "HOST_INVESTIGATION",
            "severity": "manual",
        }
        report_text = build_host_report(target, results, trigger_info)
        
        # Salva report
        filepath = save_report(report_text, target, report_type="host")
        
        # Registra cooldown
        set_cooldown(cooldown_key)
        
        # Invia a Telegram
        try:
            send_message(chat_id, report_text)
        except Exception as e:
            logger.error(f"[CommandsHost] Errore invio Telegram: {e}")
        
        # Ritorna risultato
        file_info = f"\n💾 Report salvato: `{filepath}`" if filepath else ""
        return f"✅ **Investigazione host completata per** `{target}`{file_info}"
    
    except Exception as e:
        logger.error(f"[CommandsHost] Errore investigazione host: {e}", exc_info=True)
        return f"❌ Errore investigazione host: `{str(e)[:200]}`"
