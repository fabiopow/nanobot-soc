"""
Pipeline specifica per investigazione host
Esegue 5 comandi in sequenza e aggrega i risultati
"""
import asyncio
import logging
from typing import Dict, Optional

logger = logging.getLogger(__name__)


async def execute_host_command(cmd: str, target: str, timeout: int) -> Optional[str]:
    """
    Esegue un comando del dispatcher nanobot e ritorna il risultato.
    Importa dinamicamente per evitare circular imports.
    """
    try:
        # Importa le funzioni direttamente per evitare invii multipli a Telegram
        if cmd == "/host":
            from modules.telegram_uba import get_host_info
            result = await asyncio.wait_for(
                asyncio.to_thread(get_host_info, target),
                timeout=timeout
            )
            return result if result else "⚠️ Nessun risultato"
        
        elif cmd == "/hostprofile":
            from modules.profile import profile_handler
            # profile_handler si aspetta [comando, ip]
            parts = ["/hostprofile", target]
            result = await asyncio.wait_for(
                asyncio.to_thread(profile_handler, parts),
                timeout=timeout
            )
            # profile_handler può ritornare lista o stringa
            if isinstance(result, list):
                return "\n\n".join(result)
            return result if result else "⚠️ Nessun risultato"
        
        elif cmd == "/persona":
            from modules.persona_cmd import get_persona_report
            result = await asyncio.wait_for(
                asyncio.to_thread(get_persona_report, target),
                timeout=timeout
            )
            return result if result else "⚠️ Nessun risultato"
        
        elif cmd == "/incident":
            from nanobot import handle_command
            result = await asyncio.wait_for(
                asyncio.to_thread(handle_command, f"/incident {target}"),
                timeout=timeout
            )
            return result if result else "⚠️ Nessun risultato"
        
        elif cmd == "/incident ai":
            from nanobot import handle_command
            result = await asyncio.wait_for(
                asyncio.to_thread(handle_command, f"/incident ai {target}"),
                timeout=timeout
            )
            return result if result else "⚠️ Nessun risultato"
        
        else:
            return f"❌ Comando non supportato: {cmd}"
    
    except asyncio.TimeoutError:
        logger.warning(f"[HostPipeline] Timeout per {cmd} su {target}")
        return f"⏱️ Timeout dopo {timeout}s"
    
    except RuntimeError as e:
        msg = str(e)
        if "interpreter shutdown" in msg or "cannot schedule new futures" in msg or "Event loop is closed" in msg:
            logger.warning(f"[HostPipeline] Executor/loop in shutdown per {cmd} su {target}: {msg}")
            return "⚠️ Analisi AI/host saltata (executor in shutdown)"
        logger.error(f"[HostPipeline] RuntimeError {cmd} su {target}: {e}", exc_info=True)
        return f"❌ Errore: {msg[:100]}"
    except Exception as e:
        logger.error(f"[HostPipeline] Errore {cmd} su {target}: {e}", exc_info=True)
        return f"❌ Errore: {str(e)[:100]}"


async def run_host_pipeline(target: str) -> Dict[str, str]:
    """
    Esegue la pipeline completa per investigazione host.
    Ritorna dizionario {comando: risultato}
    """
    from ..config import HOST_PIPELINE_COMMANDS
    
    logger.info(f"[HostPipeline] Avvio investigazione host su {target}")
    results = {}
    
    for step in HOST_PIPELINE_COMMANDS:
        cmd = step["cmd"]
        timeout = step["timeout"]
        
        logger.info(f"[HostPipeline] Eseguo {cmd}...")
        result = await execute_host_command(cmd, target, timeout)
        results[cmd] = result
    
    return results
