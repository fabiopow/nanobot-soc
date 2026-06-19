# modules/decision_engine.py

import enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict
from modules.sentinel_engine import SentinelState

class SensorState(enum.Enum):
    OK = "OK"
    SILENT = "SILENT"          # log fermi ma non vuoti
    ZOMBIE = "ZOMBIE"          # file esiste ma è vuoto
    ORPHANED = "ORPHANED"      # Suricata scrive altrove / file sbagliato
    DEGRADED = "DEGRADED"      # errori stream, drop, anomalie
    DEAD = "DEAD"              # processo giù / nessun log


class SystemState(enum.Enum):
    HEALTHY = "HEALTHY"
    DISK_FULL = "DISK_FULL"
    PERM_ISSUE = "PERM_ISSUE"
    HIGH_CPU = "HIGH_CPU"
    HIGH_RAM = "HIGH_RAM"
    UNKNOWN = "UNKNOWN"


class TrafficState(enum.Enum):
    NORMAL = "NORMAL"
    BUSY = "BUSY"              # tanto traffico ma non ostile
    ATTACK_LIKE = "ATTACK_LIKE"  # flood, scanning, anomalie
    QUIET = "QUIET"            # quasi nessun traffico


class FaultSeverity(enum.Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"

@dataclass
class ContextSnapshot:
    sensor_state: SensorState
    system_state: SystemState
    traffic_state: TrafficState
    has_scanning: bool = False
    has_dns_anomaly: bool = False
    has_tls_anomaly: bool = False
    eve_path: str = "/var/log/suricata/eve.json"
    # 🔥 DEVONO STARE QUI:
    sentinel_state: SentinelState = SentinelState.UNKNOWN
    sentinel_risk: int = 0
    sentinel_tags: List[str] = field(default_factory=list)

@dataclass
class Decision:
    severity: FaultSeverity
    actions: List[str]          # es. ["RESTART_SURICATA", "FIX_PERMS"]
    note: str                   # messaggio SOC da mostrare all'utente
    tags: List[str]             # es. ["SELF-HEALING", "SENSOR-ISSUE"]

def classify_fault(ctx: ContextSnapshot) -> FaultSeverity:
    """
    Classifica la gravità del problema combinando sensore (Suricata), 
    stato dell'host (Sentinel) e contesto di rete.
    """

    # 🚨 PRIORITÀ ASSOLUTA: Sentinel rileva un attacco confermato sull'host
    if ctx.sentinel_state == SentinelState.CRITICAL:
        return FaultSeverity.CRITICAL

    # Caso critico sensore: sensore morto/orfano durante traffico ostile
    if ctx.sensor_state in {SensorState.DEAD, SensorState.ORPHANED} and ctx.traffic_state == TrafficState.ATTACK_LIKE:
        return FaultSeverity.CRITICAL

    # ⚠️ ERROR: Sentinel sospetto + sensore non operativo
    if ctx.sentinel_state == SentinelState.SUSPICIOUS and ctx.sensor_state != SensorState.OK:
        return FaultSeverity.ERROR

    # Sensore zombie o silenzioso con problemi di sistema (disco/permessi)
    if ctx.sensor_state in {SensorState.ZOMBIE, SensorState.SILENT} and ctx.system_state in {SystemState.DISK_FULL, SystemState.PERM_ISSUE}:
        return FaultSeverity.ERROR

    # 🟡 WARNING: Sentinel sospetto (anche con sensore OK) o sensore degradato
    if ctx.sentinel_state == SentinelState.SUSPICIOUS or ctx.sensor_state == SensorState.DEGRADED:
        return FaultSeverity.WARNING

    # Casi di anomalia minore
    if ctx.sensor_state != SensorState.OK and ctx.sensor_state != SensorState.SILENT:
        return FaultSeverity.WARNING

    # INFO: Tutto regolare o silenzio giustificato dal traffico
    return FaultSeverity.INFO



def decide_actions(ctx: ContextSnapshot) -> Decision:
    """
    Decide le contromisure basandosi sulla severità e sul contesto XDR + Network.
    """
    severity = classify_fault(ctx)
    actions: List[str] = []
    tags: List[str] = ["SELF-HEALING"]

    # ============================================================
    # 🚨 SEVERITÀ: CRITICAL
    # ============================================================
    if severity == FaultSeverity.CRITICAL:

        # Caso 1: Sentinel conferma compromissione host
        if ctx.sentinel_state == SentinelState.CRITICAL:
            actions.extend(["ALERT_SOC", "ISOLATE_HOST_ADVISORY", "SNAPSHOT_SYSTEM"])
            note = (
                "🚨 ALLERTA XDR CRITICA: Sentinel ha rilevato una compromissione host confermata. "
                f"Pattern: {', '.join(ctx.sentinel_tags)} (Risk: {ctx.sentinel_risk}/100). "
                "Intervento immediato richiesto."
            )
            tags.append("XDR-ATTACK")

        # Caso 2: Sensore Suricata KO durante attacco di rete
        else:
            actions.extend(["RESTART_SURICATA", "FIX_PERMS", "CHECK_DISK", "ALERT_SOC"])
            note = (
                "🚨 Il sensore Suricata è KO mentre è in corso un attacco di rete. "
                "Ho avviato il ripristino d'emergenza dei sensori e allertato il SOC."
            )
            tags.append("SENSOR-CRITICAL")

        return Decision(severity=severity, actions=actions, note=note, tags=tags)

    # ============================================================
    # ⚠️ SEVERITÀ: ERROR
    # ============================================================
    if severity == FaultSeverity.ERROR:

        if ctx.system_state == SystemState.DISK_FULL:
            actions.extend(["CLEAN_LOGS", "CHECK_DISK", "RESTART_SURICATA"])
            note = "⚠️ Log bloccati per spazio su disco insufficiente. Pulizia e riavvio sensore eseguiti."
            tags.append("DISK-ISSUE")

        elif ctx.system_state == SystemState.PERM_ISSUE:
            actions.extend(["FIX_PERMS", "RESTART_SURICATA"])
            note = "⚠️ Problemi di permessi su eve.json. Correzione e riavvio eseguiti."
            tags.append("PERM-ISSUE")

        else:
            actions.append("RESTART_SURICATA")
            note = "⚠️ Sensore in stato anomalo con possibili problemi di sistema. Riavvio preventivo eseguito."
            tags.append("RECOVERY")

        return Decision(severity=severity, actions=actions, note=note, tags=tags)

    # ============================================================
    # 🟡 SEVERITÀ: WARNING
    # ============================================================
    if severity == FaultSeverity.WARNING:

        # Caso 1: Sentinel sospetto
        if ctx.sentinel_state == SentinelState.SUSPICIOUS:
            actions.append("MONITOR_XDR_DEEP")
            note = (
                f"🟡 ATTIVITÀ HOST SOSPETTA: Sentinel rileva anomalie (Risk {ctx.sentinel_risk}/100). "
                "Monitoraggio approfondito dei processi attivato."
            )
            tags.append("XDR-SUSPICIOUS")

        # Caso 2: Sensore Suricata degradato
        elif ctx.sensor_state == SensorState.DEGRADED:
            actions.append("CHECK_SURICATA_STATS")
            note = "🟡 Sensore degradato (errori stream/drop). Verifica statistiche Suricata programmata."
            tags.append("DEGRADED")

        # Caso 3: Silenzio non ostile
        else:
            actions.append("MONITOR_ONLY")
            note = "🟡 Sensore silenzioso senza minacce evidenti. Monitoraggio passivo."
            tags.append("SILENT")

        return Decision(severity=severity, actions=actions, note=note, tags=tags)

    # ============================================================
    # ℹ️ SEVERITÀ: INFO
    # ============================================================
    if severity == FaultSeverity.INFO:

        if ctx.sentinel_state == SentinelState.CLEAN and ctx.sensor_state == SensorState.OK:
            note = "✅ Sistema e Sensori operativi. Nessuna anomalia rilevata (XDR Clean)."
        else:
            note = "ℹ️ Stato nominale. Il silenzio dei sensori è coerente con il traffico di rete."

        return Decision(severity=severity, actions=[], note=note, tags=tags)

    # ============================================================
    # Fallback
    # ============================================================
    return Decision(
        severity=FaultSeverity.INFO,
        actions=[],
        note="ℹ️ Analisi completata: nessuna azione necessaria.",
        tags=tags,
    )
