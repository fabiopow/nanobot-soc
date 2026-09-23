"""
Comando /auto_investigate full <target> [force]
Investigazione multi-target completa (IP/host/user)
"""
import re
import logging
from .cooldown import is_in_cooldown, set_cooldown

logger = logging.getLogger(__name__)


def is_valid_target(target: str) -> bool:
    """Valida formato target (IP, hostname o username)."""
    # Pattern IPv4
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if re.match(ip_pattern, target):
        parts = target.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            return True
    
    # Pattern hostname/username (alfanumerico con punti, trattini, underscore)
    name_pattern = r'^[a-zA-Z0-9][a-zA-Z0-9\-\._]{0,253}[a-zA-Z0-9]$|^[a-zA-Z0-9]$'
    if re.match(name_pattern, target):
        return True
    
    return False


def handle_full_investigation(parts) -> str:
    """Gestisce il comando full <target> [force]"""
    if len(parts) < 3:
        return (
            "❌ **Uso**: `/auto_investigate full <target> [force]`\n\n"
            "**Esempi**:\n"
            "• `/auto_investigate full 192.168.1.54`\n"
            "• `/auto_investigate full web-server-01`\n"
            "• `/auto_investigate full fabiopow`\n\n"
            "**Descrizione**: Investigazione completa multi-target\n"
            "• Rileva automaticamente tipo (IP/host/user)\n"
            "• Esegue pipeline pertinenti\n"
            "• Genera narrative AI finale\n"
            "• Crea report unificato"
        )
    
    target = parts[2].strip()
    force = len(parts) >= 4 and parts[3].lower() == "force"
    
    # Validazione target
    if not is_valid_target(target):
        return (
            f"❌ **Target non valido**: `{target}`\n\n"
            f"• Deve essere un IPv4 valido, hostname o username\n"
            f"• Caratteri ammessi: a-z, A-Z, 0-9, -, _, .\n"
            f"• Max 253 caratteri"
        )
    
    # Cooldown con prefisso full:
    cooldown_key = f"full:{target}"
    
    if not force and is_in_cooldown(cooldown_key):
        return (
            f"⏸️ **Cooldown attivo**: investigazione completa per `{target}` già eseguita di recente.\n"
            f"Usa `/auto_investigate full {target} force` per forzare."
        )
    
    # Messaggio di avvio
    if force:
        header = f"🚀 **Forzo investigazione completa per** `{target}` (cooldown ignorato)...\n"
    else:
        header = f"🔥 **Avvio investigazione completa per** `{target}`...\n"
    
    # Invia messaggio "sto lavorando"
    try:
        from nanobot import send_message, get_telegram_chat_id
        chat_id = int(get_telegram_chat_id())
        if chat_id:
            send_message(chat_id, header + "⏳ Questo processo può richiedere 5-8 minuti")
    except Exception as e:
        logger.warning(f"[CommandsFull] Impossibile inviare messaggio di avvio: {e}")
    
    # Esegui investigazione
    try:
        import asyncio
        from .pipelines.full_pipeline import run_full_pipeline
        from .report import build_full_report, save_report
        
        # Crea event loop se non esiste
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        # Esegui pipeline completa
        results = loop.run_until_complete(run_full_pipeline(target, force=force))
        
        # Costruisci report
        trigger_info = {
            "source": "FULL_INVESTIGATION",
            "severity": "critical",
        }
        report_text = build_full_report(target, results, trigger_info)
        
        # Salva report
        filepath = save_report(report_text, target, report_type="full")
        
        # Registra cooldown (60 minuti per full, più delle altre)
        set_cooldown(cooldown_key)
        
        # Invia a Telegram (con chunking se necessario)
        try:
            if len(report_text) < 4000:
                send_message(chat_id, report_text)
            else:
                # Chunking
                chunk_size = 3800
                for i in range(0, len(report_text), chunk_size):
                    chunk = report_text[i:i+chunk_size]
                    send_message(chat_id, chunk)
        except Exception as e:
            logger.error(f"[CommandsFull] Errore invio Telegram: {e}")
        
        # Ritorna risultato
        file_info = f"\n💾 Report salvato: `{filepath}`" if filepath else ""
        return f"✅ **Investigazione completa terminata per** `{target}`{file_info}"
    
    except Exception as e:
        logger.error(f"[CommandsFull] Errore investigazione completa: {e}", exc_info=True)
        return f"❌ Errore investigazione completa: `{str(e)[:200]}`"
