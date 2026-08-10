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
