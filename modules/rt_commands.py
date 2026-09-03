#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 34.2+ — Red Team Commands (rt list, rt start, rt status)
================================================================
Modulo modulare per comandi Red Team CLI.

Comandi:
- /rt list                → Template, campagne attive/completate, statistiche
- /rt start <template>    → Avvia campagna in dry-run
- /rt status <campaign_id>→ Dettagli campagna (stages, detection, timeline, MITRE)
- /rt templates           → Lista dettagliata template
- /rt history             → Storico esecuzioni
- /rt report <execution_id>→ Report esecuzione
- /rt help                → Help comandi rt

Autore: Nanobot SOC Team
Versione: 1.0.0
"""

import logging
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger("nanobot.rt_commands")


# ============================================================
# FORMATTERS
# ============================================================

def _fmt_severity(severity: str) -> str:
    """Formatta severity con emoji"""
    mapping = {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🟢",
        "info": "🔵"
    }
    return mapping.get(severity.lower(), "⚪")


def _fmt_status(status: str) -> str:
    """Formatta status con emoji"""
    mapping = {
        "completed": "✅",
        "running": "🔄",
        "pending": "⏳",
        "failed": "❌",
        "skipped": "⏭️",
        "detected": "🚨",
        "not_detected": "✅",
        "active": "🟢",
        "draft": "📝"
    }
    return mapping.get(status.lower(), "❓")


def _fmt_time(dt_str: str) -> str:
    """Formatta timestamp in modo leggibile"""
    try:
        if isinstance(dt_str, str):
            dt = datetime.fromisoformat(dt_str.replace('Z', '+00:00'))
        else:
            dt = dt_str
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(dt_str)


# ============================================================
# RT LIST
# ============================================================

def cmd_rt_list() -> str:
    """
    /rt list
    Mostra template campagne, campagne attive/completate, statistiche globali.
    """
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        # Ottieni dati
        templates = mgr.list_templates()
        campaigns = mgr.list_campaigns()
        stats = mgr.get_stats()
        
        # Separa campagne per stato
        active = [c for c in campaigns if c.get('status') == 'active']
        completed = [c for c in campaigns if c.get('status') == 'completed']
        draft = [c for c in campaigns if c.get('status') == 'draft']
        
        # Costruisci output
        lines = []
        lines.append("🎯 *RED TEAM — Panoramica Globale*")
        lines.append("")
        
        # Template
        lines.append(f"📋 *Template Campagne* ({len(templates)}):")
        if templates:
            for t in templates[:10]:
                stage_count = t.get('stage_count', 0)
                lines.append(f"   • `{t.get('name', 'unknown')}` — {stage_count} stages")
        else:
            lines.append("   _Nessun template disponibile_")
        lines.append("")
        
        # Campagne attive
        lines.append(f"🟢 *Campagne Attive* ({len(active)}):")
        if active:
            for c in active[:5]:
                lines.append(f"   • `{c.get('campaign_id', 'unknown')}` — {c.get('name', 'unknown')}")
        else:
            lines.append("   _Nessuna campagna attiva_")
        lines.append("")
        
        # Campagne completate
        lines.append(f"✅ *Campagne Completate* ({len(completed)}):")
        if completed:
            for c in completed[:5]:
                created = c.get('created_at', '')
                lines.append(f"   • `{c.get('campaign_id', 'unknown')}` — {c.get('name', 'unknown')} ({_fmt_time(created)})")
        else:
            lines.append("   _Nessuna campagna completata_")
        lines.append("")
        
        # Statistiche globali
        lines.append("📊 *Statistiche Globali:*")
        lines.append(f"   • Totale campagne: {stats.get('total_campaigns', 0)}")
        lines.append(f"   • Totale esecuzioni: {stats.get('total_executions', 0)}")
        lines.append(f"   • Totale stages: {stats.get('total_stages', 0)}")
        lines.append(f"   • Detection rate medio: {stats.get('avg_detection_rate', 0):.1f}%")
        lines.append(f"   • Tecniche coperte: {stats.get('unique_techniques', 0)}")
        
        return "\n".join(lines)
        
    except Exception as e:
        logger.error(f"rt list error: {e}")
        return f"❌ Errore: {str(e)}"


# ============================================================
# RT START
# ============================================================

def cmd_rt_start(template_name: str) -> str:
    """
    /rt start <template>
    Avvia una campagna in dry-run.
    """
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        # Verifica che il template esista
        templates = mgr.list_templates()
        template_names = [t.get('name', '').lower() for t in templates]
        
        if template_name.lower() not in template_names:
            available = ", ".join([f"`{t}`" for t in template_names[:5]])
            return f"❌ Template `{template_name}` non trovato.\n\nDisponibili: {available}"
        
        # Crea campagna da template
        campaign = mgr.create_from_template(template_name)
        if not campaign:
            return f"❌ Impossibile creare campagna dal template `{template_name}`"
        
        campaign_id = campaign.get('campaign_id')
        
        # Esegui in dry-run
        result = mgr.execute_campaign(campaign_id, mode="dry")
        
        # Costruisci output
        lines = []
        lines.append("🎯 *RED TEAM — Campagna Avviata (DRY-RUN)*")
        lines.append("")
        lines.append(f"📋 *Template:* `{template_name}`")
        lines.append(f"🆔 *Campaign ID:* `{campaign_id}`")
        lines.append(f"📊 *Modalità:* DRY-RUN (nessuna esecuzione reale)")
        lines.append("")
        
        # Risultato esecuzione
        if result.get('success'):
            lines.append("✅ *Esecuzione completata*")
            lines.append(f"   • Stages eseguiti: {result.get('stages_executed', 0)}")
            lines.append(f"   • Stages rilevati: {result.get('stages_detected', 0)}")
            lines.append(f"   • Detection rate: {result.get('detection_rate', 0):.1f}%")
            lines.append(f"   • Durata: {result.get('duration_seconds', 0):.1f}s")
            
            execution_id = result.get('execution_id')
            if execution_id:
                lines.append("")
                lines.append(f"📄 *Execution ID:* `{execution_id}`")
                lines.append(f"   Usa `/rt report {execution_id}` per il report completo")
        else:
            lines.append(f"❌ *Errore:* {result.get('error', 'unknown')}")
        
        lines.append("")
        lines.append(f"📊 *Status:* `/rt status {campaign_id}`")
        
        return "\n".join(lines)
        
    except Exception as e:
        logger.error(f"rt start error: {e}")
        return f"❌ Errore: {str(e)}"


# ============================================================
# RT STATUS
# ============================================================

def cmd_rt_status(campaign_id: str) -> str:
    """
    /rt status <campaign_id>
    Mostra stage completati, stage rilevati, detection rate, timeline, mapping MITRE.
    """
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        # Ottieni campagna
        campaign = mgr.get_campaign(campaign_id)
        if not campaign:
            return f"❌ Campagna `{campaign_id}` non trovata.\nUsa `/rt list` per vedere le campagne disponibili."
        
        # Ottieni stages
        stages = mgr.get_campaign_stages(campaign_id)
        
        # Costruisci output
        lines = []
        lines.append(f"🎯 *RED TEAM — Status Campagna*")
        lines.append("")
        lines.append(f"🆔 *ID:* `{campaign_id}`")
        lines.append(f"📋 *Nome:* {campaign.get('name', 'unknown')}")
        lines.append(f"📊 *Stato:* {_fmt_status(campaign.get('status', 'unknown'))} {campaign.get('status', 'unknown')}")
        lines.append(f"📅 *Creata:* {_fmt_time(campaign.get('created_at', ''))}")
        
        if campaign.get('description'):
            lines.append(f"📝 *Descrizione:* {campaign.get('description')}")
        lines.append("")
        
        # Statistiche stages
        total_stages = len(stages)
        completed_stages = [s for s in stages if s.get('status') == 'completed']
        detected_stages = [s for s in stages if s.get('detected') == True]
        
        lines.append("📊 *Statistiche Stages:*")
        lines.append(f"   • Totale: {total_stages}")
        lines.append(f"   • Completati: {len(completed_stages)}")
        lines.append(f"   • Rilevati: {len(detected_stages)}")
        
        detection_rate = (len(detected_stages) / total_stages * 100) if total_stages > 0 else 0
        lines.append(f"   • Detection rate: {detection_rate:.1f}%")
        lines.append("")
        
        # Timeline stages
        lines.append("⏱️ *Timeline Stages:*")
        if stages:
            for stage in stages[:20]:
                status_icon = _fmt_status(stage.get('status', 'unknown'))
                detected_icon = "🚨" if stage.get('detected') else "✅"
                technique = stage.get('technique', 'N/A')
                name = stage.get('name', 'unknown')
                order = stage.get('order', 0)
                
                lines.append(f"   {order}. {status_icon} {detected_icon} `{technique}` — {name}")
        else:
            lines.append("   _Nessuno stage trovato_")
        lines.append("")
        
        # Mapping MITRE
        lines.append("🎯 *MITRE ATT&CK Mapping:*")
        techniques = set()
        tactics = set()
        for stage in stages:
            tech = stage.get('technique')
            if tech:
                techniques.add(tech)
            tactic = stage.get('tactic')
            if tactic:
                tactics.add(tactic)
        
        if techniques:
            lines.append(f"   • Tecniche: {', '.join(sorted(techniques)[:10])}")
        if tactics:
            lines.append(f"   • Tattiche: {', '.join(sorted(tactics)[:10])}")
        
        if not techniques and not tactics:
            lines.append("   _Nessun mapping MITRE disponibile_")
        
        return "\n".join(lines)
        
    except Exception as e:
        logger.error(f"rt status error: {e}")
        return f"❌ Errore: {str(e)}"


# ============================================================
# RT TEMPLATES
# ============================================================

def cmd_rt_templates() -> str:
    """
    /rt templates
    Lista dettagliata dei template disponibili.
    """
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        templates = mgr.list_templates()
        
        lines = []
        lines.append("📋 *RED TEAM — Template Disponibili*")
        lines.append("")
        
        if not templates:
            lines.append("_Nessun template disponibile_")
            return "\n".join(lines)
        
        for t in templates:
            lines.append(f"🎯 *{t.get('name', 'unknown')}*")
            lines.append(f"   📝 {t.get('description', 'Nessuna descrizione')}")
            lines.append(f"   📊 Stages: {t.get('stage_count', 0)}")
            
            if t.get('tags'):
                lines.append(f"   🏷️ Tags: {', '.join(t.get('tags', []))}")
            
            lines.append(f"   ▶️ Avvia: `/rt start {t.get('name')}`")
            lines.append("")
        
        return "\n".join(lines)
        
    except Exception as e:
        logger.error(f"rt templates error: {e}")
        return f"❌ Errore: {str(e)}"


# ============================================================
# RT HISTORY
# ============================================================

def cmd_rt_history(limit: int = 10) -> str:
    """
    /rt history
    Storico esecuzioni campagne.
    """
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        history = mgr.get_execution_history(limit=limit)
        
        lines = []
        lines.append("📜 *RED TEAM — Storico Esecuzioni*")
        lines.append("")
        
        if not history:
            lines.append("_Nessuna esecuzione trovata_")
            return "\n".join(lines)
        
        for h in history:
            status_icon = _fmt_status(h.get('status', 'unknown'))
            mode = h.get('mode', 'unknown').upper()
            detection_rate = h.get('detection_rate', 0)
            
            lines.append(f"{status_icon} `{h.get('execution_id', 'unknown')}` — {mode}")
            lines.append(f"   📊 Detection: {detection_rate:.1f}% | Stages: {h.get('stages_executed', 0)}/{h.get('stages_total', 0)}")
            lines.append(f"   📅 {_fmt_time(h.get('started_at', ''))}")
            lines.append("")
        
        return "\n".join(lines)
        
    except Exception as e:
        logger.error(f"rt history error: {e}")
        return f"❌ Errore: {str(e)}"


# ============================================================
# RT REPORT
# ============================================================

def cmd_rt_report(execution_id: str) -> str:
    """
    /rt report <execution_id>
    Report dettagliato di un'esecuzione.
    """
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        report = mgr.generate_campaign_report(execution_id)
        
        if not report:
            return f"❌ Esecuzione `{execution_id}` non trovata."
        
        lines = []
        lines.append("📄 *RED TEAM — Report Esecuzione*")
        lines.append("")
        lines.append(f"🆔 *Execution ID:* `{execution_id}`")
        lines.append(f"📋 *Campagna:* {report.get('campaign_name', 'unknown')}")
        lines.append(f"📊 *Stato:* {_fmt_status(report.get('status', 'unknown'))} {report.get('status', 'unknown')}")
        lines.append(f"🎯 *Modalità:* {report.get('mode', 'unknown').upper()}")
        lines.append(f"📅 *Avviata:* {_fmt_time(report.get('started_at', ''))}")
        lines.append(f"🏁 *Completata:* {_fmt_time(report.get('completed_at', ''))}")
        lines.append("")
        
        # Statistiche
        lines.append("📊 *Statistiche:*")
        lines.append(f"   • Stages eseguiti: {report.get('stages_executed', 0)}")
        lines.append(f"   • Stages rilevati: {report.get('stages_detected', 0)}")
        lines.append(f"   • Detection rate: {report.get('detection_rate', 0):.1f}%")
        lines.append(f"   • Durata: {report.get('duration_seconds', 0):.1f}s")
        lines.append("")
        
        # Stages dettagliati
        stages = report.get('stages', [])
        if stages:
            lines.append("⏱️ *Dettaglio Stages:*")
            for stage in stages[:30]:
                status_icon = _fmt_status(stage.get('status', 'unknown'))
                detected_icon = "🚨" if stage.get('detected') else "✅"
                
                lines.append(f"   {status_icon} {detected_icon} `{stage.get('technique', 'N/A')}` — {stage.get('name', 'unknown')}")
                
                if stage.get('output'):
                    output_preview = stage.get('output', '')[:100]
                    lines.append(f"      📝 {output_preview}...")
            lines.append("")
        
        # MITRE coverage
        lines.append("🎯 *MITRE ATT&CK Coverage:*")
        techniques = report.get('techniques_covered', [])
        if techniques:
            lines.append(f"   • Tecniche: {', '.join(techniques[:10])}")
        else:
            lines.append("   _Nessuna tecnica tracciata_")
        
        return "\n".join(lines)
        
    except Exception as e:
        logger.error(f"rt report error: {e}")
        return f"❌ Errore: {str(e)}"


# ============================================================
# RT HELP
# ============================================================

def cmd_rt_help() -> str:
    """
    /rt help
    Help comandi Red Team.
    """
    return (
        "🎯 *RED TEAM — Comandi Disponibili*\n\n"
        "📋 `/rt list` — Panoramica: template, campagne attive/completate, statistiche\n"
        "🚀 `/rt start <template>` — Avvia campagna in DRY-RUN\n"
        "📊 `/rt status <campaign_id>` — Status dettagliato campagna\n"
        "📋 `/rt templates` — Lista dettagliata template disponibili\n"
        "📜 `/rt history` — Storico esecuzioni\n"
        "📄 `/rt report <execution_id>` — Report dettagliato esecuzione\n"
        "❓ `/rt help` — Questo help\n\n"
        "💡 *Esempi:*\n"
        "   `/rt list`\n"
        "   `/rt start apt_intrusion`\n"
        "   `/rt status cmp_abc123`\n"
        "   `/rt report exec_xyz789`\n\n"
        "⚠️ *Nota:* `rt start` esegue SOLO in dry-run.\n"
        "Per esecuzione reale usa la dashboard web."
    )


# ============================================================
# DISPATCHER
# ============================================================

def handle_rt_commands(cmd: str, parts: List[str]) -> str:
    """
    Master dispatcher per comandi /rt*
    
    Args:
        cmd: comando (es. "/rt")
        parts: lista parti del comando (es. ["/rt", "start", "apt_intrusion"])
    
    Returns:
        str: risposta formattata
    """
    # /rt da solo = help
    if len(parts) < 2:
        return cmd_rt_help()
    
    subcmd = parts[1].lower()
    
    if subcmd == "list":
        return cmd_rt_list()
    
    elif subcmd == "start":
        if len(parts) < 3:
            return "❌ Uso: `/rt start <template>`\n\nUsa `/rt templates` per vedere i template disponibili."
        template_name = parts[2]
        return cmd_rt_start(template_name)
    
    elif subcmd == "status":
        if len(parts) < 3:
            return "❌ Uso: `/rt status <campaign_id>`\n\nUsa `/rt list` per vedere le campagne."
        campaign_id = parts[2]
        return cmd_rt_status(campaign_id)
    
    elif subcmd == "templates":
        return cmd_rt_templates()
    
    elif subcmd == "history":
        limit = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 10
        return cmd_rt_history(limit)
    
    elif subcmd == "report":
        if len(parts) < 3:
            return "❌ Uso: `/rt report <execution_id>`"
        execution_id = parts[2]
        return cmd_rt_report(execution_id)
    
    elif subcmd == "help":
        return cmd_rt_help()
    
    else:
        return f"❌ Sottocomando `{subcmd}` non riconosciuto.\n\nUsa `/rt help` per vedere i comandi disponibili."


# ============================================================
# SINGLETON / ENTRY POINT
# ============================================================

def get_rt_commands_handler():
    """Restituisce la funzione handler per i comandi rt"""
    return handle_rt_commands


if __name__ == "__main__":
    # Test rapido
    print("🧪 Test modulo rt_commands.py")
    print("=" * 60)
    
    print("\n📋 /rt help")
    print(cmd_rt_help())
    
    print("\n📋 /rt list")
    print(cmd_rt_list())
    
    print("\n✅ Test completato")
