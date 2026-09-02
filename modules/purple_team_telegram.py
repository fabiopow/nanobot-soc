#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 33 — Purple Team Telegram Commands
========================================
Modulo separato per comandi Telegram Purple Team.
8 comandi: /pt run, status, last, gaps, coverage, simulate, validate, report

Autore: Nanobot SOC Team
Versione: 1.0.0
"""

import logging
from datetime import datetime
from typing import Optional, Dict

logger = logging.getLogger("nanobot.purple_team_telegram")


# ============================================================
# COMANDI DISPONIBILI
# ============================================================

PT_COMMANDS = {
    "run": "/pt run <scenario>",
    "status": "/pt status",
    "last": "/pt last",
    "gaps": "/pt gaps",
    "coverage": "/pt coverage",
    "simulate": "/pt simulate <technique>",
    "validate": "/pt validate <technique>",
    "report": "/pt report"
}

PT_HELP = """🎯 *Purple Team Automation*

*Esecuzione:*
`/pt run <scenario>` 🚀 — Esegui scenario (dry run)
`/pt simulate <technique>` 🎭 — Simula tecnica MITRE
`/pt validate <technique>` ✅ — Valida detection

*Status & Reports:*
`/pt status` 📊 — Status engine
`/pt last` 🕐 — Ultima esecuzione
`/pt report` 📄 — Report completo

*Analysis:*
`/pt coverage` 📈 — MITRE coverage %
`/pt gaps` ⚠️ — Tecniche non coperte

*Scenari disponibili:*
T1110 (Brute Force), T1046 (Port Scan), T1071 (C2),
T1021 (Lateral), T1041 (Exfil), T1053 (Scheduled),
T1087 (Account Disc), T1083 (File Disc)
"""


# ============================================================
# HANDLER PRINCIPALE
# ============================================================

def handle_pt_command(cmd: str, args: str) -> str:
    """
    Handler principale per comandi /pt.
    
    Args:
        cmd: comando base (/pt)
        args: argomenti dopo /pt
    
    Returns:
        Risposta formattata per Telegram
    """
    try:
        from modules.purple_team_engine import get_purple_team_engine
        
        parts = args.strip().split()
        subcmd = parts[0].lower() if parts else ""
        subargs = parts[1:] if len(parts) > 1 else []
        
        # Dispatch
        if subcmd == "" or subcmd == "help":
            return PT_HELP
        
        elif subcmd == "run":
            return _cmd_run(subargs)
        
        elif subcmd == "status":
            return _cmd_status()
        
        elif subcmd == "last":
            return _cmd_last()
        
        elif subcmd == "gaps":
            return _cmd_gaps()
        
        elif subcmd == "coverage":
            return _cmd_coverage()
        
        elif subcmd == "simulate":
            return _cmd_simulate(subargs)
        
        elif subcmd == "validate":
            return _cmd_validate(subargs)
        
        elif subcmd == "report":
            return _cmd_report()
        
        else:
            return f"❌ Sottocomando non riconosciuto: {subcmd}\n\n{PT_HELP}"
    
    except Exception as e:
        logger.error(f"[PT Telegram] Errore: {e}", exc_info=True)
        return f"❌ Errore Purple Team: {str(e)}"


# ============================================================
# IMPLEMENTAZIONE COMANDI
# ============================================================

def _cmd_run(args: list) -> str:
    """Esegue uno scenario"""
    from modules.purple_team_engine import get_purple_team_engine
    
    if not args:
        engine = get_purple_team_engine()
        scenarios = engine.list_scenarios()
        msg = "🎯 *Scenari disponibili:*\n\n"
        for s in scenarios:
            msg += f"• `{s['id']}` — {s['name']}\n"
            msg += f"  MITRE: {s['mitre_technique']} | {s['severity']}\n\n"
        msg += "\n*Uso:* `/pt run <scenario_id>`"
        return msg
    
    scenario_id = args[0]
    engine = get_purple_team_engine()
    
    # Verifica che lo scenario esista
    scenario = engine.get_scenario(scenario_id)
    if not scenario:
        return f"❌ Scenario non trovato: {scenario_id}\n\nUsa `/pt run` per la lista"
    
    # Esegui in dry-run per sicurezza
    result = engine.execute_scenario(scenario_id, dry_run=True)
    
    # Mappa emoji detection result
    detection_emoji = {
        "detected": "✅",
        "partial": "⚠️",
        "not_detected": "❌",
        "unknown": "❓"
    }
    
    emoji = detection_emoji.get(result.detection_result.value, "❓")
    
    msg = f"🎯 *Esecuzione completata*\n\n"
    msg += f"*Scenario:* {scenario['name']}\n"
    msg += f"*MITRE:* {scenario['mitre_technique']} — {scenario['mitre_tactic']}\n"
    msg += f"*Severity:* {scenario['severity'].upper()}\n\n"
    msg += f"*Detection:* {emoji} {result.detection_result.value.upper()}\n"
    msg += f"*Duration:* {result.duration_seconds:.1f}s\n"
    msg += f"*Alerts triggered:* {result.alerts_triggered}\n"
    msg += f"*Execution ID:* `{result.execution_id}`\n"
    
    if result.detection_result.value == "detected":
        msg += f"\n🎉 *Detection rule VALIDATA!*"
    elif result.detection_result.value == "not_detected":
        msg += f"\n⚠️ *GAP di detection!*"
    
    return msg


def _cmd_status() -> str:
    """Status generale"""
    from modules.purple_team_engine import get_purple_team_engine
    
    engine = get_purple_team_engine()
    stats = engine.get_stats()
    
    msg = f"🎯 *Purple Team Status*\n\n"
    msg += f"*Scenari disponibili:* {stats['total_scenarios']}\n"
    msg += f"*Esecuzioni totali:* {stats['total_executions']}\n"
    msg += f"*Completate:* {stats['completed']}\n"
    msg += f"*Detectate:* {stats['detected']}\n"
    msg += f"*Detection rate:* {stats['detection_rate']}%\n\n"
    
    if stats['last_execution']['scenario']:
        msg += f"*Ultima esecuzione:*\n"
        msg += f"• Scenario: `{stats['last_execution']['scenario']}`\n"
        msg += f"• Time: {stats['last_execution']['time']}\n"
    
    return msg


def _cmd_last() -> str:
    """Ultima esecuzione"""
    from modules.purple_team_engine import get_purple_team_engine
    
    engine = get_purple_team_engine()
    history = engine.get_execution_history(limit=1)
    
    if not history:
        return "📭 Nessuna esecuzione registrata\n\nUsa `/pt run <scenario>` per iniziare"
    
    exec_data = history[0]
    
    msg = f"🕐 *Ultima esecuzione*\n\n"
    msg += f"*Scenario:* `{exec_data['scenario_id']}`\n"
    msg += f"*Status:* {exec_data['status']}\n"
    msg += f"*Detection:* {exec_data['detection_result']}\n"
    msg += f"*Duration:* {exec_data['duration_seconds']:.1f}s\n"
    msg += f"*Started:* {exec_data['started_at']}\n"
    msg += f"*Execution ID:* `{exec_data['execution_id']}`\n"
    
    return msg


def _cmd_gaps() -> str:
    """Gap analysis - tecniche non coperte"""
    from modules.purple_team_engine import get_purple_team_engine
    
    engine = get_purple_team_engine()
    stats = engine.get_stats()
    
    # Tecniche MITRE principali (semplificato)
    all_techniques = [
        ("T1110", "Credential Access", "Brute Force"),
        ("T1046", "Discovery", "Network Service Scanning"),
        ("T1071", "C2", "Application Layer Protocol"),
        ("T1021", "Lateral Movement", "Remote Services"),
        ("T1041", "Exfiltration", "Exfil Over C2"),
        ("T1053", "Persistence", "Scheduled Task"),
        ("T1087", "Discovery", "Account Discovery"),
        ("T1083", "Discovery", "File Discovery"),
        ("T1055", "Defense Evasion", "Process Injection"),
        ("T1070", "Defense Evasion", "Indicator Removal"),
        ("T1027", "Defense Evasion", "Obfuscated Files"),
        ("T1078", "Persistence", "Valid Accounts"),
    ]
    
    scenarios = engine.list_scenarios()
    covered_ids = {s['mitre_technique'] for s in scenarios}
    
    gaps = [t for t in all_techniques if t[0] not in covered_ids]
    
    msg = f"⚠️ *Gap Analysis*\n\n"
    msg += f"*Coverage:* {len(covered_ids)}/{len(all_techniques)} tecniche\n\n"
    
    if gaps:
        msg += "*Tecniche NON implementate:*\n\n"
        for tid, tactic, name in gaps:
            msg += f"• `{tid}` — {tactic}\n  {name}\n\n"
        msg += "_Queste tecniche richiedono scenari aggiuntivi._"
    else:
        msg += "✅ *Tutte le tecniche principali coperte!*"
    
    return msg


def _cmd_coverage() -> str:
    """MITRE ATT&CK coverage"""
    from modules.purple_team_engine import get_purple_team_engine
    
    engine = get_purple_team_engine()
    scenarios = engine.list_scenarios()
    
    # Raggruppa per tactic
    tactics = {}
    for s in scenarios:
        tactic = s.get('mitre_tactic', 'Unknown')
        tactics.setdefault(tactic, []).append(s)
    
    msg = f"📈 *MITRE ATT&CK Coverage*\n\n"
    msg += f"*Totale scenari:* {len(scenarios)}\n\n"
    
    for tactic, tactic_scenarios in sorted(tactics.items()):
        msg += f"*{tactic}* ({len(tactic_scenarios)}):\n"
        for s in tactic_scenarios:
            msg += f"  • `{s['mitre_technique']}` — {s['name']}\n"
        msg += "\n"
    
    return msg


def _cmd_simulate(args: list) -> str:
    """Simula una tecnica MITRE"""
    if not args:
        return "🎭 *Uso:* `/pt simulate <technique>`\n\nEsempio: `/pt simulate T1046`"
    
    technique = args[0].upper()
    
    # Mappa tecnica → scenario
    technique_map = {
        "T1110": "T1110_brute_force_ssh",
        "T1046": "T1046_port_scanning",
        "T1071": "T1071_c2_beaconing",
        "T1021": "T1021_lateral_movement",
        "T1041": "T1041_data_exfiltration",
        "T1053": "T1053_scheduled_task",
        "T1087": "T1087_account_discovery",
        "T1083": "T1083_file_discovery",
    }
    
    scenario_id = technique_map.get(technique)
    if not scenario_id:
        return f"❌ Tecnica non mappata: {technique}\n\nDisponibili: {', '.join(technique_map.keys())}"
    
    # Delega a run
    return _cmd_run([scenario_id])


def _cmd_validate(args: list) -> str:
    """Valida detection per una tecnica"""
    if not args:
        return "✅ *Uso:* `/pt validate <technique>`\n\nEsegue scenario e verifica detection"
    
    # Simile a simulate ma con enfasi sulla validazione
    return _cmd_simulate(args)


def _cmd_report() -> str:
    """Report completo"""
    from modules.purple_team_engine import get_purple_team_engine
    
    engine = get_purple_team_engine()
    stats = engine.get_stats()
    history = engine.get_execution_history(limit=5)
    
    msg = f"📄 *Purple Team Report*\n"
    msg += f"_{datetime.now().strftime('%Y-%m-%d %H:%M')}_\n\n"
    
    msg += f"*📊 Overview*\n"
    msg += f"• Scenari: {stats['total_scenarios']}\n"
    msg += f"• Esecuzioni: {stats['total_executions']}\n"
    msg += f"• Detection rate: {stats['detection_rate']}%\n\n"
    
    msg += f"*🎯 Detection Breakdown*\n"
    for result, count in stats['detection_counts'].items():
        emoji = "✅" if result == "detected" else "⚠️" if result == "partial" else "❌"
        msg += f"• {emoji} {result}: {count}\n"
    
    if history:
        msg += f"\n*📜 Ultime esecuzioni*\n"
        for h in history[:5]:
            msg += f"• `{h['scenario_id']}` — {h['detection_result']}\n"
    
    return msg


# ============================================================
# EXPORT
# ============================================================

def get_pt_help() -> str:
    """Ritorna help formattato"""
    return PT_HELP

def get_pt_commands() -> dict:
    """Ritorna lista comandi"""
    return PT_COMMANDS
