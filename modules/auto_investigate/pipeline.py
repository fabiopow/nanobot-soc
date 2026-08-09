"""
Pipeline Orchestrator: esegue la sequenza di comandi e aggrega risultati
"""
import asyncio
import logging
from datetime import datetime
from typing import Dict, List, Optional
from .config import IP_PIPELINE_COMMANDS
from .cooldown import set_cooldown

logger = logging.getLogger(__name__)


async def execute_command(cmd: str, target_ip: str, timeout: int) -> Optional[str]:
    """
    Esegue un comando del dispatcher nanobot e ritorna il risultato.
    Importa dinamicamente per evitare circular imports.
    """
    try:
        # Importa il dispatcher principale (assumiamo si chiami process_command o simile)
        from nanobot import handle_command
        
        # Costruisci il comando completo
        full_command = f"{cmd} {target_ip}"
        
        # Esegui con timeout
        result = await asyncio.wait_for(
            asyncio.to_thread(handle_command, full_command),
            timeout=timeout
        )
        
        return result if result else "⚠️ Nessun risultato"
    
    except asyncio.TimeoutError:
        logger.warning(f"[Pipeline] Timeout per {cmd} su {target_ip}")
        return f"⏱️ Timeout dopo {timeout}s"
    
    except Exception as e:
        logger.error(f"[Pipeline] Errore {cmd} su {target_ip}: {e}")
        return f"❌ Errore: {str(e)[:100]}"


async def run_pipeline(target_ip: str) -> Dict[str, str]:
    """
    Esegue l'intera pipeline di investigazione su un target.
    Ritorna dizionario {comando: risultato}
    """
    logger.info(f"[Pipeline] Avvio investigazione su {target_ip}")
    results = {}
    
    for step in IP_PIPELINE_COMMANDS:
        cmd = step["cmd"]
        timeout = step["timeout"]
        
        logger.info(f"[Pipeline] Eseguo {cmd}...")
        result = await execute_command(cmd, target_ip, timeout)
        results[cmd] = result
    
    # Registra cooldown dopo investigazione completata
    set_cooldown(target_ip)
    
    return results
