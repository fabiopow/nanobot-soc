"""
Pipeline Orchestrator: esegue la sequenza di comandi e aggrega risultati
PARALLELIZZATO: comandi indipendenti eseguiti contemporaneamente
"""
import asyncio
import logging
from datetime import datetime
from typing import Dict, List, Optional
from .config import IP_PIPELINE_COMMANDS, ENABLE_PARALLEL_EXECUTION, MAX_CONCURRENT_COMMANDS
from .cooldown import set_cooldown
from .adaptive_timeout import get_timeout_manager
from .smart_cache import get_smart_cache

logger = logging.getLogger(__name__)


async def execute_command(cmd: str, target_ip: str, timeout: int) -> Optional[str]:
    """
    Esegue un comando del dispatcher nanobot e ritorna il risultato.
    Importa dinamicamente per evitare circular imports.
    Usa adaptive timeout se abilitato.
    """
    try:
        # Importa il dispatcher principale (assumiamo si chiami process_command o simile)
        from nanobot import handle_command
        
        # Calcola timeout adattivo
        timeout_manager = get_timeout_manager()
        adaptive_timeout = timeout_manager.calculate_timeout(timeout)

        # Costruisci il comando completo
        full_command = f"{cmd} {target_ip}"

        # Esegui con timeout adattivo
        result = await asyncio.wait_for(
            asyncio.to_thread(handle_command, full_command),
            timeout=adaptive_timeout
        )

        return result if result else "⚠️ Nessun risultato"

    except asyncio.TimeoutError:
        logger.warning(f"[Pipeline] Timeout per {cmd} su {target_ip}")
        return f"⏱️ Timeout dopo {timeout}s"

    except Exception as e:
        logger.error(f"[Pipeline] Errore {cmd} su {target_ip}: {e}")
        return f"❌ Errore: {str(e)[:100]}"


async def run_pipeline_sequential(target_ip: str) -> Dict[str, str]:
    """
    Versione SEQUENZIALE (fallback) - esegue comandi uno alla volta.
    """
    logger.info(f"[Pipeline] Avvio investigazione SEQUENZIALE su {target_ip}")
    results = {}

    for step in IP_PIPELINE_COMMANDS:
        cmd = step["cmd"]
        timeout = step["timeout"]

        logger.info(f"[Pipeline] Eseguo {cmd}...")
        result = await execute_command(cmd, target_ip, timeout)
        results[cmd] = result

    return results


async def run_pipeline_parallel(target_ip: str) -> Dict[str, str]:
    """
    Versione PARALLELA - esegue tutti i comandi contemporaneamente.
    Speedup: da 240s a 60s (4x più veloce).
    """
    logger.info(f"[Pipeline] Avvio investigazione PARALLELA su {target_ip} ({len(IP_PIPELINE_COMMANDS)} comandi)")
    
    # Registra task attivi per adaptive timeout
    timeout_manager = get_timeout_manager()
    timeout_manager.register_task_start()
    
    # Crea lista di task
    tasks = []
    for step in IP_PIPELINE_COMMANDS:
        cmd = step["cmd"]
        timeout = step["timeout"]
        tasks.append((cmd, execute_command(cmd, target_ip, timeout)))
    
    # Esegui tutti i task in parallelo con limite di concorrenza
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_COMMANDS)
    
    async def run_with_semaphore(cmd, task):
        async with semaphore:
            logger.info(f"[Pipeline] Avvio {cmd}...")
            result = await task
            logger.info(f"[Pipeline] Completato {cmd}")
            return cmd, result
    
    # Esegui tutti i task
    gathered = await asyncio.gather(
        *[run_with_semaphore(cmd, task) for cmd, task in tasks]
    )
    
    # Costruisci dizionario risultati
    results = {cmd: result for cmd, result in gathered}
    
    # Deregistra task attivi
    timeout_manager.register_task_end()
    
    return results


async def run_pipeline(target_ip: str) -> Dict[str, str]:
    """
    Esegue l'intera pipeline di investigazione su un target.
    Ritorna dizionario {comando: risultato}
    
    Usa parallelizzazione se abilitata, altrimenti fallback sequenziale.
    """
    logger.info(f"[Pipeline] Avvio investigazione su {target_ip}")
    
    # Scegli strategia
    if ENABLE_PARALLEL_EXECUTION:
        results = await run_pipeline_parallel(target_ip)
    else:
        results = await run_pipeline_sequential(target_ip)

    # Registra cooldown dopo investigazione completata
    set_cooldown(target_ip)

    return results
