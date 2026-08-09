"""
Report Builder: genera report finale e salva su filesystem
"""
import os
import logging
from datetime import datetime
from pathlib import Path
from .config import REPORT_DIR, TIMESTAMP_FORMAT

logger = logging.getLogger(__name__)


def build_report(target_ip: str, results: dict, trigger_info: dict = None) -> str:
    """
    Costruisce report testuale dai risultati della pipeline.
    Ritorna il testo del report.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = []
    report.append("🔍 **AUTO-INVESTIGAZIONE**")
    report.append("━" * 40)
    report.append(f"🎯 **Target**: `{target_ip}`")
    report.append(f"📅 **Data**: {timestamp}")
    
    if trigger_info:
        report.append(f"⚡ **Trigger**: {trigger_info.get('source', 'N/A')}")
        report.append(f"🔴 **Severity**: {trigger_info.get('severity', 'N/A')}")
    
    report.append("")
    
    # Aggiungi ogni risultato della pipeline
    for cmd, result in results.items():
        cmd_name = cmd.replace("/", "").upper()
        report.append(f"**{cmd_name}**")
        report.append(result if result else "⚠️ Nessun risultato")
        report.append("")
    
    report.append("━" * 40)
    report.append("✅ **Investigazione completata**")
    
    return "\n".join(report)


def save_report(report_text: str, target_ip: str) -> str:
    """
    Salva il report su filesystem.
    Ritorna il path del file salvato.
    """
    try:
        # Crea directory se non esiste
        Path(REPORT_DIR).mkdir(parents=True, exist_ok=True)
        
        # Genera filename
        timestamp = datetime.now().strftime(TIMESTAMP_FORMAT)
        filename = f"investigation_{target_ip}_{timestamp}.txt"
        filepath = os.path.join(REPORT_DIR, filename)
        
        # Salva file
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(report_text)
        
        logger.info(f"[Report] Salvato: {filepath}")
        return filepath
    
    except Exception as e:
        logger.error(f"[Report] Errore salvataggio: {e}")
        return None
