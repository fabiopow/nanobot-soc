# -*- coding: utf-8 -*-
"""
Gestione report investigativi
Costruisce e salva report in formato testo
"""
import os
from datetime import datetime
from pathlib import Path
from typing import Dict

from .config import REPORT_DIR, TIMESTAMP_FORMAT


def _format_sections(target: str, results: dict, trigger_info: dict, title: str, labels: dict) -> str:
    """Helper comune per costruire report"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = []
    report.append(f"🔍 **{title}**")
    report.append("━" * 40)
    report.append(f"🎯 **Target**: `{target}`")
    report.append(f"📅 **Data**: {timestamp}")
    
    if trigger_info:
        report.append(f"⚡ **Trigger**: {trigger_info.get('source', 'N/A')}")
        report.append(f"🔴 **Severity**: {trigger_info.get('severity', 'N/A')}")
    
    report.append("")
    
    for key, result in results.items():
        label = labels.get(key, key.upper())
        report.append(f"**{label}**")
        report.append(result if result else "⚠️ Nessun risultato")
        report.append("")
    
    report.append("━" * 40)
    footer = title.replace("AUTO-INVESTIGAZIONE ", "Investigazione ").lower()
    report.append(f"✅ **{footer.capitalize()} completata**")
    
    return "\n".join(report)


def build_report(target_ip: str, results: dict, trigger_info: dict = None) -> str:
    """Report per investigazione IP"""
    labels = {cmd: cmd.replace("/", "").upper() for cmd in results.keys()}
    return _format_sections(target_ip, results, trigger_info, "AUTO-INVESTIGAZIONE", labels)


def build_host_report(target: str, results: dict, trigger_info: dict = None) -> str:
    """Report per investigazione host"""
    labels = {cmd: cmd.replace("/", "").upper() for cmd in results.keys()}
    return _format_sections(target, results, trigger_info, "AUTO-INVESTIGAZIONE HOST", labels)


def build_user_report(username: str, results: dict, trigger_info: dict = None) -> str:
    """Report per investigazione user"""
    labels = {
        "user_info": "👤 PROFILO UTENTE",
        "user_alerts": "🚨 ALERT UBA",
        "user_commands": "💻 STORICO COMANDI",
        "host_users": "📊 ATTIVITÀ UTENTI",
    }
    return _format_sections(username, results, trigger_info, "AUTO-INVESTIGAZIONE USER", labels)


def build_campaign_report(target: str, results: dict, trigger_info: dict = None) -> str:
    """Report per investigazione campaign"""
    labels = {
        "/campaigns": "🏴‍☠️ CAMPAGNE RILEVATE",
        "/campaignstory": "🎭 NARRATIVA CAMPAGNA",
        "/campaigngraph": "📊 GRAFICO CAMPAGNA",
        "/campaignheatmap": "🧱 HEATMAP TARGET",
    }
    return _format_sections(target, results, trigger_info, "AUTO-INVESTIGAZIONE CAMPAGNA", labels)


def build_baseline_report(target: str, results: dict, trigger_info: dict = None) -> str:
    """Report per investigazione baseline"""
    labels = {
        "baseline_analysis": "📊 ANALISI BASELINE",
    }
    return _format_sections(target, results, trigger_info, "AUTO-INVESTIGAZIONE BASELINE", labels)


def build_full_report(target: str, results: dict, trigger_info: dict = None) -> str:
    """Report per investigazione completa multi-target"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = []
    report.append("🔥 **AUTO-INVESTIGAZIONE COMPLETA**")
    report.append("━" * 40)
    report.append(f"🎯 **Target**: `{target}`")
    report.append(f"📅 **Data**: {timestamp}")
    report.append(f"🏷️ **Tipo rilevato**: `{results.get('target_type', 'unknown').upper()}`")
    
    if trigger_info:
        report.append(f"⚡ **Trigger**: {trigger_info.get('source', 'N/A')}")
        report.append(f"🔴 **Severity**: {trigger_info.get('severity', 'N/A')}")
    
    report.append("")
    
    # Sezioni pipeline
    pipelines = results.get("pipelines", {})
    for pipeline_name, pipeline_result in pipelines.items():
        status = pipeline_result.get("status", "unknown")
        
        if status == "success":
            report.append(f"**✅ PIPELINE {pipeline_name.upper()}**")
            data = pipeline_result.get("data", {})
            
            # Se è un dizionario, formatta ogni step
            if isinstance(data, dict):
                for step_name, step_result in data.items():
                    label = step_name.replace("/", "").upper()
                    report.append(f"**{label}**")
                    report.append(step_result if step_result else "⚠️ Nessun risultato")
                    report.append("")
            else:
                report.append(str(data))
                report.append("")
        
        else:
            error = pipeline_result.get("error", "Unknown error")
            report.append(f"**❌ PIPELINE {pipeline_name.upper()}**")
            report.append(f"Errore: `{error[:100]}`")
            report.append("")
    
    # Correlazioni
    correlations = results.get("correlations", {})
    if correlations:
        report.append("**🔗 CORRELAZIONI RILEVATE**")
        
        related_ips = correlations.get("related_ips", [])
        if related_ips:
            report.append(f"• **IP correlati**: {', '.join(related_ips[:10])}")
        
        related_users = correlations.get("related_users", [])
        if related_users:
            report.append(f"• **Utenti correlati**: {', '.join(related_users[:10])}")
        
        related_hosts = correlations.get("related_hosts", [])
        if related_hosts:
            report.append(f"• **Host correlati**: {', '.join(related_hosts[:10])}")
        
        report.append("")
    
    # Narrative AI finale
    narrative = results.get("narrative")
    if narrative:
        report.append("**🤖 NARRATIVE AI FINALE**")
        report.append(narrative)
        report.append("")
    
    report.append("━" * 40)
    report.append("✅ **Investigazione completa completata**")
    
    return "\n".join(report)


def save_report(report_text: str, target_ip: str, report_type: str = "investigation") -> str:
    """
    Salva il report su filesystem.
    Ritorna il path del file salvato.
    """
    try:
        Path(REPORT_DIR).mkdir(parents=True, exist_ok=True)
        
        timestamp = datetime.now().strftime(TIMESTAMP_FORMAT)
        filename = f"{report_type}_{target_ip}_{timestamp}.txt"
        filepath = os.path.join(REPORT_DIR, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(report_text)
        
        from logger import log_info
        log_info(f"[Report] Salvato: {filepath}")
        return filepath
    
    except Exception as e:
        from logger import log_error
        log_error(f"[Report] Errore salvataggio: {e}")
        return None
