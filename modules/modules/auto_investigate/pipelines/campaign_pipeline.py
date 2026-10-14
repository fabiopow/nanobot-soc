"""
Pipeline specifica per investigazione campaign
Esegue comandi per analizzare campagne di attacco
"""
import asyncio
import logging
from typing import Dict

logger = logging.getLogger(__name__)


async def execute_campaign_command(cmd: str, target: str, timeout: int) -> str:
    """
    Esegue un comando campaign tramite il dispatcher esistente.
    """
    try:
        from modules.campaign_dispatcher import handle_campaign_commands
        from nanobot import send_message
        
        # Prepara i parts come li riceve il dispatcher
        # Esempio: /campaigngraph 192.168.1.54 → ["/campaigngraph", "192.168.1.54"]
        if target and cmd in ["/campaignstory", "/campaignstory_v2", "/campaigngraph", "/campaigndraw"]:
            parts = [cmd, target]
        else:
            parts = [cmd]
        
        # Il dispatcher può:
        # - Ritornare None e inviare messaggi tramite send_message (es. /campaigns)
        # - Ritornare una stringa (es. /campaigngraph)
        # 
        # Per la pipeline, catturiamo solo le stringhe di ritorno.
        # I messaggi inviati direttamente verranno mostrati all'utente finale.
        
        result = await asyncio.wait_for(
            asyncio.to_thread(
                handle_campaign_commands,
                cmd,
                parts,
                send_message
            ),
            timeout=timeout
        )
        
        return result if result else "✅ Comando eseguito (messaggi inviati separatamente)"
    
    except asyncio.TimeoutError:
        logger.warning(f"[CampaignPipeline] Timeout per {cmd}")
        return f"⏱️ Timeout dopo {timeout}s"
    
    except Exception as e:
        logger.error(f"[CampaignPipeline] Errore {cmd}: {e}", exc_info=True)
        return f"❌ Errore: {str(e)[:100]}"


async def run_campaign_pipeline(target: str) -> Dict[str, str]:
    """
    Esegue la pipeline completa per investigazione campaign.
    
    Args:
        target: IP target da investigare (opzionale per alcuni comandi)
    
    Returns:
        Dizionario {comando: risultato}
    """
    from ..config import CAMPAIGN_PIPELINE_COMMANDS
    
    logger.info(f"[CampaignPipeline] Avvio investigazione campaign su {target}")
    results = {}
    
    for step in CAMPAIGN_PIPELINE_COMMANDS:
        cmd = step["cmd"]
        timeout = step["timeout"]
        
        logger.info(f"[CampaignPipeline] Eseguo {cmd}...")
        result = await execute_campaign_command(cmd, target, timeout)
        results[cmd] = result
    
    return results
