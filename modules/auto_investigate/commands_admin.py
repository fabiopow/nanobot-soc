"""
Comandi di amministrazione: on/off/status/config/help
"""
import logging
from .store import is_enabled, enable, disable
from .config import MIN_SEVERITY, COOLDOWN_MINUTES, MAX_INVESTIGATIONS_PER_HOUR

logger = logging.getLogger(__name__)


def cmd_help():
    """Mostra l'help del comando /auto_investigate"""
    status = "🟢 ATTIVO" if is_enabled() else "🔴 DISATTIVO"
    return (
        f"🤖 **Auto-Investigation**\n\n"
        f"Stato: {status}\n\n"
        f"**Uso**: `/auto_investigate <azione>`\n\n"
        f"• `on` - Attiva investigazione automatica\n"
        f"• `off` - Disattiva investigazione automatica\n"
        f"• `status` - Mostra stato corrente\n"
        f"• `config` - Mostra configurazione\n"
        f"• `run <IP>` - Investigazione manuale su IP specifico\n"
        f"• `run <IP> force` - Forza investigazione (ignora cooldown)"
    )


def handle_admin(action: str) -> str:
    """Gestisce i comandi on/off/status/config"""
    if action == "on":
        enable()
        return (
            f"🟢 **Auto-Investigation ATTIVATA**\n\n"
            f"Il SOC indagherà automaticamente sugli alert con "
            f"severity >= `{MIN_SEVERITY.upper()}`"
        )
    elif action == "off":
        disable()
        return (
            f"🔴 **Auto-Investigation DISATTIVATA**\n\n"
            f"Le investigazioni automatiche sono state fermate"
        )
    elif action == "status":
        status = "🟢 ATTIVO" if is_enabled() else "🔴 DISATTIVO"
        return f"🤖 **Auto-Investigation**\n\nStato: {status}"
    elif action == "config":
        return (
            f"⚙️ **Configurazione Auto-Investigation**\n\n"
            f"• **Severity minima**: `{MIN_SEVERITY.upper()}`\n"
            f"• **Cooldown IP**: {COOLDOWN_MINUTES} minuti\n"
            f"• **Rate limit**: {MAX_INVESTIGATIONS_PER_HOUR} investigazioni/ora\n\n"
            f"📁 Report salvati in: `/opt/nanobot/data/investigations/`\n\n"
            f"_Per modificare, edita `modules/auto_investigate/config.py`_"
        )
    else:
        return f"❌ Azione non valida: {action}"
