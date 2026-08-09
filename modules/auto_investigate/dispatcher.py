"""
Dispatcher modulare per tutti i comandi /auto_investigate
Gestisce il routing ai sotto-moduli senza appesantire nanobot.py
"""
import logging

logger = logging.getLogger(__name__)


def dispatch(parts):
    """
    Entry point per tutti i comandi /auto_investigate.
    
    Args:
        parts: lista di parti del comando (es. ['/auto_investigate', 'run', '8.8.8.8'])
    
    Returns:
        Risposta testuale da inviare a Telegram
    """
    # Nessun argomento → help
    if len(parts) < 2:
        from .commands_admin import cmd_help
        return cmd_help()
    
    action = parts[1].lower()
    
    # Routing ai sotto-moduli
    if action in ("on", "off", "status", "config"):
        from .commands_admin import handle_admin
        return handle_admin(action)
    
    elif action == "run":
        from .commands_ip import handle_run_ip
        return handle_run_ip(parts)
    
    elif action == "host":
        from .commands_host import handle_host_investigation
        return handle_host_investigation(parts)
    
    # Qui verranno aggiunti i nuovi comandi nelle fasi successive:
    # elif action == "host": ...
    # elif action == "user": ...
    # elif action == "campaign": ...
    # elif action == "baseline": ...
    
    else:
        return (
            f"❌ **Azione non valida**: `{action}`\n\n"
            f"Usa: `on`, `off`, `status`, `config`, `run <IP>`, `host <hostname|IP>`"
        )
