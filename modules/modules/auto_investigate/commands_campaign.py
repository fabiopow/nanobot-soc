"""
Comando /auto_investigate campaign <IP> [force]
"""
import re
import logging
from .cooldown import is_in_cooldown, set_cooldown

logger = logging.getLogger(__name__)


def is_valid_ip_or_hostname(target: str) -> bool:
    """
    Valida target: può essere IP o hostname.
    """
    # Pattern IPv4
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if re.match(ip_pattern, target):
        parts = target.split('.')
        return all(0 <= int(p) <= 255 for p in parts)
    
    # Pattern hostname (alfanumerico con punti e trattini)
    hostname_pattern = r'^[a-zA-Z0-9][a-zA-Z0-9\-\.]{0,253}[a-zA-Z0-9]$|^[a-zA-Z0-9]$'
    return bool(re.match(hostname_pattern, target))


def handle_campaign_investigation(parts) -> str:
    """Gestisce il comando campaign <target> [force]"""
    if len(parts) < 3:
        return "❌ **Uso**: `/auto_investigate campaign <IP|hostname> [force]`\n\nEsempio: `/auto_investigate campaign 192.168.1.54`"
    
    target = parts[2].strip()
    force = len(parts) >= 4 and parts[3].lower() == "force"
    
    # Validazione target
    if not is_valid_ip_or_hostname(target):
        return (
            f"❌ **Target non valido**: `{target}`\n\n"
            f"• Deve essere un IP valido o un hostname\n"
            f"• Esempio: `192.168.1.54` o `malicious-domain.com`"
        )
    
    # Cooldown con prefisso campaign: per distinguere da altri tipi
    cooldown_key = f"campaign:{target}"
    
    if not force and is_in_cooldown(cooldown_key):
        return (
            f"⏸️ **Cooldown attivo**: campagna `{target}` già investigata di recente.\n"
            f"Usa `/auto_investigate campaign {target} force` per forzare."
        )
    
    # Messaggio di avvio
    if force:
        header = f"🚀 **Forzo investigazione campaign su** `{target}` (cooldown ignorato)...\n"
    else:
        header = f"🔍 **Avvio investigazione campaign su** `{target}`...\n"
    
    # Invia messaggio "sto lavorando" subito (UX migliore)
    try:
        from nanobot import send_message, get_telegram_chat_id
        chat_id = int(get_telegram_chat_id())
        if chat_id:
            send_message(chat_id, header + "⏳ Questo processo può richiedere 2-3 minuti")
    except Exception as e:
        logger.warning(f"[CommandsCampaign] Impossibile inviare messaggio di avvio: {e}")
    
    # Esegui investigazione
    try:
        import asyncio
        from .pipelines.campaign_pipeline import run_campaign_pipeline
        from .report import build_campaign_report, save_report
        
        # Crea event loop se non esiste
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        # Esegui pipeline
        results = loop.run_until_complete(run_campaign_pipeline(target))
        
        # Costruisci report
        trigger_info = {
            "source": "CAMPAIGN_INVESTIGATION",
            "severity": "manual",
        }
        report_text = build_campaign_report(target, results, trigger_info)
        
        # Salva report
        filepath = save_report(report_text, target, report_type="campaign")
        
        # Registra cooldown
        set_cooldown(cooldown_key)
        
        # Invia a Telegram (solo se non troppo lungo)
        try:
            if len(report_text) < 4000:
                send_message(chat_id, report_text)
            else:
                # Dividi in chunk
                chunk_size = 3800
                for i in range(0, len(report_text), chunk_size):
                    chunk = report_text[i:i+chunk_size]
                    send_message(chat_id, chunk)
        except Exception as e:
            logger.error(f"[CommandsCampaign] Errore invio Telegram: {e}")
        
        # Ritorna risultato
        file_info = f"\n💾 Report salvato: `{filepath}`" if filepath else ""
        return f"✅ **Investigazione campaign completata per** `{target}`{file_info}"
    
    except Exception as e:
        logger.error(f"[CommandsCampaign] Errore investigazione campaign: {e}", exc_info=True)
        return f"❌ Errore investigazione campaign: `{str(e)[:200]}`"
