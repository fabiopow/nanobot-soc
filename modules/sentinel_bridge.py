# /opt/nanobot/modules/sentinel_bridge.py

from modules.sentinel_engine import sentinel_scan, SentinelState
from modules.system_notes import set_last_system_note as add_system_note
from modules.decision_engine import ContextSnapshot

def update_sentinel_context(snapshot: ContextSnapshot) -> ContextSnapshot:
    """
    Esegue una scansione Sentinel XDR e aggiorna il ContextSnapshot.
    Invia System Notes solo in caso di cambio di stato (State-Change Logic).
    """

    # Inizializzazione della memoria dello stato precedente (se non esiste)
    if not hasattr(update_sentinel_context, "last_state"):
        update_sentinel_context.last_state = None

    try:
        report, stats = sentinel_scan()
    except Exception as e:
        if update_sentinel_context.last_state != "ERROR":
            add_system_note(f"❌ Sentinel Bridge Error: {e}")
            update_sentinel_context.last_state = "ERROR"
        
        snapshot.sentinel_state = SentinelState.UNKNOWN
        snapshot.sentinel_risk = 0
        snapshot.sentinel_tags = []
        return snapshot

    # ============================
    #  MAPPATURA STATO SENTINEL
    # ============================
    current_status = stats.status # "CLEAN", "SUSPICIOUS", "CRITICAL"

    if current_status == "CLEAN":
        snapshot.sentinel_state = SentinelState.CLEAN
    elif current_status == "SUSPICIOUS":
        snapshot.sentinel_state = SentinelState.SUSPICIOUS
    elif current_status == "CRITICAL":
        snapshot.sentinel_state = SentinelState.CRITICAL
    else:
        snapshot.sentinel_state = SentinelState.UNKNOWN

    # ============================
    #  DATI DI RISCHIO
    # ============================
    snapshot.sentinel_risk = stats.risk_score
    snapshot.sentinel_tags = stats.mitre_tags

    # ============================
    #  LOGICA DELLE NOTE (Solo su cambio stato)
    # ============================
    if current_status != update_sentinel_context.last_state:
        
        if snapshot.sentinel_state == SentinelState.CRITICAL:
            add_system_note(
                "🚨 Sentinel XDR: Rilevato evento CRITICAL "
                f"(Risk {stats.risk_score}/100, MITRE: {', '.join(stats.mitre_tags)})"
            )

        elif snapshot.sentinel_state == SentinelState.SUSPICIOUS:
            add_system_note(
                f"⚠️ Sentinel XDR: Rilevata attività sospetta (Risk {stats.risk_score}/100)"
            )
            
        elif snapshot.sentinel_state == SentinelState.CLEAN and update_sentinel_context.last_state is not None:
            # Opzionale: nota di rientro se prima c'era un'allerta
            add_system_note("✅ Sentinel XDR: Sistema tornato in stato CLEAN.")

        # Aggiorna la memoria per il prossimo ciclo
        update_sentinel_context.last_state = current_status

    return snapshot
