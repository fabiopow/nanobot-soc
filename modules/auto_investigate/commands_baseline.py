"""
Comando /auto_investigate baseline <IP> [force]
Analizza deviazioni dalla baseline storica per un IP
"""
import re
import logging
from .cooldown import is_in_cooldown, set_cooldown

logger = logging.getLogger(__name__)


def is_valid_ip(ip: str) -> bool:
    """Valida formato IPv4."""
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if not re.match(ip_pattern, ip):
        return False
    
    parts = ip.split('.')
    return all(0 <= int(p) <= 255 for p in parts)


def handle_baseline_investigation(parts) -> str:
    """Gestisce il comando baseline <IP> [force]"""
    if len(parts) < 3:
        return "❌ **Uso**: `/auto_investigate baseline <IP> [force]`\n\nEsempio: `/auto_investigate baseline 192.168.1.54`"
    
    target = parts[2].strip()
    force = len(parts) >= 4 and parts[3].lower() == "force"
    
    # Validazione IP
    if not is_valid_ip(target):
        return (
            f"❌ **IP non valido**: `{target}`\n\n"
            f"• Deve essere un IPv4 valido\n"
            f"• Esempio: `192.168.1.54`"
        )
    
    # Cooldown con prefisso baseline:
    cooldown_key = f"baseline:{target}"
    
    if not force and is_in_cooldown(cooldown_key):
        return (
            f"⏸️ **Cooldown attivo**: baseline per `{target}` già analizzata di recente.\n"
            f"Usa `/auto_investigate baseline {target} force` per forzare."
        )
    
    # Messaggio di avvio
    if force:
        header = f"🚀 **Forzo analisi baseline per** `{target}` (cooldown ignorato)...\n"
    else:
        header = f"📊 **Avvio analisi baseline per** `{target}`...\n"
    
    # Invia messaggio "sto lavorando"
    try:
        from nanobot import send_message, get_telegram_chat_id
        chat_id = int(get_telegram_chat_id())
        if chat_id:
            send_message(chat_id, header + "⏳ Analisi in corso (max 60 secondi)")
    except Exception as e:
        logger.warning(f"[CommandsBaseline] Impossibile inviare messaggio di avvio: {e}")
    
    # Esegui analisi
    try:
        import asyncio
        from .pipelines.baseline_pipeline import run_baseline_pipeline
        from .report import build_baseline_report, save_report
        
        # Crea event loop se non esiste
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        # Esegui pipeline
        results = loop.run_until_complete(run_baseline_pipeline(target))
        
        # Costruisci report
        trigger_info = {
            "source": "BASELINE_ANALYSIS",
            "severity": "analysis",
        }
        report_text = build_baseline_report(target, results, trigger_info)
        
        # Salva report
        filepath = save_report(report_text, target, report_type="baseline")
        
        # Registra cooldown (15 minuti per baseline, meno delle altre investigazioni)
        set_cooldown(cooldown_key)
        
        # Invia a Telegram
        try:
            if len(report_text) < 4000:
                send_message(chat_id, report_text)
            else:
                # Chunking se troppo lungo
                chunk_size = 3800
                for i in range(0, len(report_text), chunk_size):
                    chunk = report_text[i:i+chunk_size]
                    send_message(chat_id, chunk)
        except Exception as e:
            logger.error(f"[CommandsBaseline] Errore invio Telegram: {e}")
        
        # Ritorna risultato
        file_info = f"\n💾 Report salvato: `{filepath}`" if filepath else ""
        return f"✅ **Analisi baseline completata per** `{target}`{file_info}"
    
    except Exception as e:
        logger.error(f"[CommandsBaseline] Errore analisi baseline: {e}", exc_info=True)
        return f"❌ Errore analisi baseline: `{str(e)[:200]}`"
