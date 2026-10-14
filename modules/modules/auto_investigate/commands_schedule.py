"""
Comandi per gestione schedulazioni investigazioni automatiche
"""
import logging
from .schedule import (
    add_schedule,
    remove_schedule,
    list_schedules,
    get_schedule
)

logger = logging.getLogger(__name__)


def handle_schedule_command(parts) -> str:
    """
    Gestisce comandi /auto_investigate schedule
    
    Usage:
        /auto_investigate schedule daily HH:MM <target> [pipeline]
        /auto_investigate schedule weekly HH:MM <target> [pipeline]
        /auto_investigate schedule list
        /auto_investigate schedule cancel <id>
        /auto_investigate schedule run <id>
    """
    if len(parts) < 3:
        return _help_message()
    
    action = parts[2].lower()
    
    if action == "list":
        return _list_schedules()
    
    elif action == "cancel":
        if len(parts) < 4:
            return "❌ **Uso**: `/auto_investigate schedule cancel <id>`"
        return _cancel_schedule(parts[3])
    
    elif action == "run":
        if len(parts) < 4:
            return "❌ **Uso**: `/auto_investigate schedule run <id>`"
        return _run_schedule_now(parts[3])
    
    elif action == "status":
        return _status_scheduler()
    
    elif action in ["daily", "weekly", "monthly"]:
        return _create_schedule(parts, action)
    
    else:
        return f"❌ **Azione non valida**: `{action}`\n\n{_help_message()}"


def _help_message() -> str:
    """Messaggio help per comandi schedule"""
    return (
        "📅 **Schedulazione Investigazioni Automatiche**\n\n"
        "**Comandi disponibili**:\n"
        "• `schedule daily HH:MM <target> [pipeline]` - Schedulazione giornaliera\n"
        "• `schedule weekly HH:MM <target> [pipeline]` - Schedulazione settimanale\n"
        "• `schedule monthly HH:MM <target> [pipeline]` - Schedulazione mensile (1° del mese)\n"
        "• `schedule list` - Lista schedulazioni attive\n"
        "• `schedule cancel <id>` - Cancella schedulazione\n"
        "• `schedule run <id>` - Esegui schedulazione immediatamente\n"
        "• `schedule status` - Mostra stato scheduler worker\n\n"
        "**Pipeline disponibili**: `full`, `run`, `host`, `user`, `campaign`, `baseline`\n\n"
        "**Esempi**:\n"
        "• `/auto_investigate schedule daily 03:00 192.168.1.54`\n"
        "• `/auto_investigate schedule weekly 02:00 fabiopow full`\n"
        "• `/auto_investigate schedule daily 04:00 web-server-01 baseline`\n"
        "• `/auto_investigate schedule daily 03:00 --auto` — Auto-discovery IP attivi"
    )


def _create_schedule(parts, frequency: str) -> str:
    """Crea nuova schedulazione"""
    # /auto_investigate schedule daily 03:00 <target> [pipeline]
    # /auto_investigate schedule daily 03:00 --auto [pipeline]
    # parts: ["/auto_investigate", "schedule", "daily", "03:00", "<target>", "[pipeline]"]
    
    if len(parts) < 5:
        return f"❌ **Uso**: `/auto_investigate schedule {frequency} HH:MM <target|--auto> [pipeline]`"
    
    time_str = parts[3]
    target = parts[4]
    pipeline = parts[5] if len(parts) > 5 else "full"
    
    # Gestisci flag --auto
    auto_discovery = False
    if target.lower() == "--auto":
        auto_discovery = False  # DISABLED: causa loop TG
        target = "auto"  # Placeholder
    
    # Valida time_str
    if ':' not in time_str:
        return "❌ **Formato ora non valido**. Usa HH:MM (es. 03:00)"
    
    # Crea schedulazione
    result = add_schedule(
        target=target,
        frequency=frequency,
        time_str=time_str,
        pipeline=pipeline,
        auto_discovery=auto_discovery
    )
    
    if "error" in result:
        return f"❌ **Errore**: {result['error']}"
    
    # Successo
    auto_info = ""
    if auto_discovery:
        auto_info = "• **Modalità**: 🔍 Auto-discovery (IP attivi 24h, max 20)\n"
    
    return (
        f"✅ **Schedulazione creata**\n\n"
        f"• **ID**: `{result['id']}`\n"
        f"• **Target**: `{result['target']}`\n"
        f"{auto_info}"
        f"• **Frequenza**: `{result['frequency']}`\n"
        f"• **Ora**: `{result['time']}`\n"
        f"• **Pipeline**: `{result['pipeline']}`\n"
        f"• **Prossima esecuzione**: {result['next_run']}\n\n"
        f"💡 Usa `/auto_investigate schedule list` per vedere tutte le schedulazioni"
    )


def _list_schedules() -> str:
    """Lista tutte le schedulazioni attive"""
    schedules = list_schedules()
    
    if not schedules:
        return (
            "📅 **Nessuna schedulazione attiva**\n\n"
            "Usa `/auto_investigate schedule daily HH:MM <target>` per crearne una"
        )
    
    # Costruisci lista
    lines = [f"📅 **Schedulazioni attive** ({len(schedules)})\n"]
    
    for s in schedules:
        lines.append(
            f"**{s['id']}**\n"
            f"• Target: `{s['target']}`\n"
            f"• {s['frequency'].capitalize()} alle {s['time']}\n"
            f"• Pipeline: `{s['pipeline']}`\n"
            f"• Prossima: {s['next_run']}\n"
            f"• Ultima: {s.get('last_run', 'Mai')}\n"
        )
    
    return "\n".join(lines)


def _cancel_schedule(schedule_id: str) -> str:
    """Cancella schedulazione"""
    if remove_schedule(schedule_id):
        return f"✅ **Schedulazione cancellata**: `{schedule_id}`"
    else:
        return f"❌ **Schedulazione non trovata**: `{schedule_id}`"


def _run_schedule_now(schedule_id: str) -> str:
    """Esegue schedulazione immediatamente"""
    schedule = get_schedule(schedule_id)
    
    if not schedule:
        return f"❌ **Schedulazione non trovata**: `{schedule_id}`"
    
    # Esegui manualmente
    from .scheduler_worker import get_scheduler_worker
    worker = get_scheduler_worker()
    
    try:
        worker._execute_schedule(schedule)
        return (
            f"✅ **Schedulazione eseguita manualmente**\n\n"
            f"• **ID**: `{schedule_id}`\n"
            f"• **Target**: `{schedule['target']}`\n"
            f"• **Pipeline**: `{schedule['pipeline']}`"
        )
    except Exception as e:
        logger.error(f"[CommandsSchedule] Errore esecuzione manuale: {e}", exc_info=True)
        return f"❌ **Errore esecuzione**: {str(e)[:200]}"

def _status_scheduler() -> str:
    """Mostra stato del scheduler worker"""
    from .scheduler_worker import get_scheduler_worker
    
    worker = get_scheduler_worker()
    is_running = worker.thread and worker.thread.is_alive()
    thread_id = worker.thread.ident if worker.thread else None
    
    schedules = list_schedules()
    
    lines = [
        "🤖 **Stato Scheduler Worker**",
        "",
        f"• **Worker attivo**: {'🟢 Sì' if is_running else '🔴 No'}",
        f"• **Thread ID**: `{thread_id}`" if thread_id else "• **Thread ID**: N/A",
        f"• **Check interval**: `{worker.check_interval}s`",
        f"• **Schedulazioni attive**: `{len(schedules)}`",
        "",
    ]
    
    if schedules:
        lines.append("**Prossime esecuzioni**:")
        sorted_schedules = sorted(schedules, key=lambda s: s["next_run"])[:5]
        for s in sorted_schedules:
            lines.append(f"• `{s['id']}` → {s['next_run']}")
    
    return "\n".join(lines)
