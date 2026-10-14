"""
Dispatcher modulare per tutti i comandi /auto_investigate
Gestisce il routing ai sotto-moduli senza appesantire nanobot.py
"""
import logging

logger = logging.getLogger(__name__)


def dispatch(parts):
    """
    Entry point per tutti i comandi /auto_investigate.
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
    
    elif action == "user":
        from .commands_user import handle_user_investigation
        return handle_user_investigation(parts)
    
    elif action == "campaign":
        from .commands_campaign import handle_campaign_investigation
        return handle_campaign_investigation(parts)
    
    elif action == "baseline":
        from .commands_baseline import handle_baseline_investigation
        return handle_baseline_investigation(parts)
    
    elif action == "full":
        from .commands_full import handle_full_investigation
        return handle_full_investigation(parts)
    
    elif action == "schedule":
        from .commands_schedule import handle_schedule_command
        return handle_schedule_command(parts)
    
    # Qui verranno aggiunti i nuovi comandi nelle fasi successive:
    # elif action == "campaign": ...
    # elif action == "baseline": ...
    
    elif action == "track":
        from modules.threat_tracking.commands_tracking import handle_tracking_command
        return handle_tracking_command(parts)

    else:
        return (
            f"❌ **Azione non valida**: `{action}`\n\n"
            f"Usa: `on`, `off`, `status`, `config`, `run <IP>`, `host <hostname|IP>`, `user <username>`, `campaign <target>`, `baseline <IP>`, `full <target>`, `schedule`, `track <action>`"
        )
