"""
Pipeline specifica per investigazione user
Esegue comandi e filtra per username specifico
"""
import asyncio
import json
import os
import logging
from datetime import datetime
from typing import Dict, Optional

logger = logging.getLogger(__name__)

# Path file UBA (stessi usati in telegram_uba.py)
UBA_PROFILES_FILE = "/opt/nanobot/data/uba_profiles.json"
UBA_ALERTS_FILE = "/opt/nanobot/data/uba_alerts.json"


def get_user_info_safe(username: str) -> str:
    """Wrapper sicuro per get_user_info"""
    try:
        from modules.telegram_uba import get_user_info
        return get_user_info(username)
    except Exception as e:
        logger.error(f"[UserPipeline] Errore get_user_info: {e}")
        return f"❌ Errore lettura profilo: {e}"


def get_user_alerts(username: str, max_alerts: int = 10) -> str:
    """
    Ritorna alert UBA filtrati per username.
    Simile a get_uba_high() ma ritorna testo invece di inviare.
    """
    if not os.path.exists(UBA_ALERTS_FILE):
        return "⚠️ File alert UBA non trovato."
    
    try:
        with open(UBA_ALERTS_FILE, 'r') as f:
            data = json.load(f)
        
        alerts = data.get("alerts", [])
        user_alerts = [a for a in alerts if a.get("user") == username][:max_alerts]
        
        if not user_alerts:
            return f"✅ Nessun alert UBA per utente `{username}`"
        
        msg = f"🚨 **Alert UBA per** `{username}` ({len(user_alerts)} totali)\n"
        msg += "━━━━━━━━━━━━━━━━━━━━\n"
        
        for a in user_alerts[:5]:
            msg += f"🔹 **Tipo:** `{a.get('type')}`\n"
            msg += f"   **IP:** `{a.get('source_ip')}` | **Risk:** `{a.get('risk_score')}` ({a.get('severity')})\n"
            msg += f"   **Dettagli:** {a.get('details', 'N/A')}\n"
            if a.get("timestamp"):
                msg += f"   🕒 {a.get('timestamp')[:19].replace('T', ' ')}\n"
            msg += "\n"
        
        if len(user_alerts) > 5:
            msg += f"_... e altri {len(user_alerts) - 5} alert_"
        
        return msg.strip()
    
    except Exception as e:
        logger.error(f"[UserPipeline] Errore get_user_alerts: {e}")
        return f"❌ Errore lettura alert: {e}"


def get_user_commands(username: str, limit: int = 50) -> str:
    """
    Ritorna ultimi comandi shell filtrati per username.
    Usa ForensicsHandler e filtra il risultato.
    """
    try:
        from modules.forensics_handler import ForensicsHandler
        fh = ForensicsHandler()
        
        # Ottieni ultimi comandi (tutti gli utenti)
        all_commands = fh.get_last_commands(limit=limit)
        
        if not all_commands or "Errore" in str(all_commands):
            return "⚠️ Impossibile recuperare storico comandi."
        
        # Filtra per username (cerca nel testo)
        lines = all_commands.split("\n")
        user_lines = [line for line in lines if username.lower() in line.lower()]
        
        if not user_lines:
            return f"✅ Nessun comando shell recente per utente `{username}`"
        
        msg = f"💻 **Ultimi comandi per** `{username}` ({len(user_lines)} trovati)\n"
        msg += "```\n"
        msg += "\n".join(user_lines[:15])
        msg += "\n```"
        
        if len(user_lines) > 15:
            msg += f"\n_... e altri {len(user_lines) - 15} comandi_"
        
        return msg
    
    except Exception as e:
        logger.error(f"[UserPipeline] Errore get_user_commands: {e}")
        return f"❌ Errore recupero comandi: {e}"


def get_host_users_highlight(username: str) -> str:
    """
    Ritorna statistiche utenti con highlight sull'utente target.
    """
    try:
        import subprocess
        result = subprocess.run(['sa', '-u'], capture_output=True, text=True, check=True, timeout=10)
        lines = result.stdout.splitlines()
        
        if not lines:
            return "⚠️ Nessun dato statistiche utenti."
        
        # Header
        header = lines[0] if lines else "user cpu mem"
        
        # Filtra righe relative all'utente
        user_lines = [line for line in lines[1:] if username.lower() in line.lower()][:10]
        
        msg = f"👤 **Attività utenti** (focus su `{username}`)\n"
        msg += "```\n"
        msg += header + "\n"
        
        if user_lines:
            msg += "\n".join(user_lines)
        else:
            msg += f"(Nessuna attività recente per {username})"
        
        msg += "\n```"
        
        return msg
    
    except subprocess.TimeoutExpired:
        return "⏱️ Timeout comando sa."
    except Exception as e:
        logger.error(f"[UserPipeline] Errore get_host_users: {e}")
        return f"❌ Errore: {e}"


async def run_user_pipeline(username: str) -> Dict[str, str]:
    """
    Esegue la pipeline completa per investigazione user.
    Ritorna dizionario {step: risultato}
    """
    from ..config import USER_PIPELINE_COMMANDS
    
    logger.info(f"[UserPipeline] Avvio investigazione user su {username}")
    results = {}
    
    # Esegui ogni step della pipeline
    # Nota: le funzioni sono sincrone, le wrappiamo in to_thread per compatibilità async
    for step in USER_PIPELINE_COMMANDS:
        step_name = step["name"]
        timeout = step["timeout"]
        
        logger.info(f"[UserPipeline] Eseguo {step_name}...")
        
        try:
            if step_name == "user_info":
                result = await asyncio.wait_for(
                    asyncio.to_thread(get_user_info_safe, username),
                    timeout=timeout
                )
            elif step_name == "user_alerts":
                result = await asyncio.wait_for(
                    asyncio.to_thread(get_user_alerts, username),
                    timeout=timeout
                )
            elif step_name == "user_commands":
                result = await asyncio.wait_for(
                    asyncio.to_thread(get_user_commands, username),
                    timeout=timeout
                )
            elif step_name == "host_users":
                result = await asyncio.wait_for(
                    asyncio.to_thread(get_host_users_highlight, username),
                    timeout=timeout
                )
            else:
                result = f"❌ Step non riconosciuto: {step_name}"
            
            results[step_name] = result
        
        except asyncio.TimeoutError:
            logger.warning(f"[UserPipeline] Timeout per {step_name}")
            results[step_name] = f"⏱️ Timeout dopo {timeout}s"
        
        except Exception as e:
            logger.error(f"[UserPipeline] Errore {step_name}: {e}", exc_info=True)
            results[step_name] = f"❌ Errore: {str(e)[:100]}"
    
    return results
