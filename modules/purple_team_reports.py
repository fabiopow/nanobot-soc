#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 33+ — Purple Team Weekly Report Generator
=================================================
Genera report settimanali automatici e li invia via Telegram.

Autore: Nanobot SOC Team
"""

import json
import logging
from datetime import datetime, timedelta
from typing import Dict, Optional

logger = logging.getLogger("nanobot.purple_team_reports")


def generate_weekly_report() -> Dict:
    """
    Genera report settimanale Purple Team.
    
    Returns:
        Dict con statistiche settimanali
    """
    try:
        from modules.purple_team_engine import get_purple_team_engine
        from modules.mitre_coverage import get_mitre_coverage_engine
        
        pt_engine = get_purple_team_engine()
        mitre_engine = get_mitre_coverage_engine()
        
        # Statistiche generali
        stats = pt_engine.get_stats()
        
        # Storico ultimi 7 giorni
        history = pt_engine.get_execution_history(limit=100)
        
        # Filtra ultime 7 giorni
        now = datetime.now()
        week_ago = now - timedelta(days=7)
        
        week_executions = []
        for exec_data in history:
            try:
                exec_time = datetime.fromisoformat(exec_data['started_at'])
                if exec_time >= week_ago:
                    week_executions.append(exec_data)
            except:
                continue
        
        # Coverage MITRE
        coverage = mitre_engine.generate_coverage_matrix()
        gaps = mitre_engine.get_gap_analysis()
        
        # Calcolo metriche settimanali
        detected = sum(1 for e in week_executions if e['detection_result'] == 'detected')
        partial = sum(1 for e in week_executions if e['detection_result'] == 'partial')
        not_detected = sum(1 for e in week_executions if e['detection_result'] == 'not_detected')
        
        total_week = len(week_executions)
        detection_rate = (detected / total_week * 100) if total_week > 0 else 0
        
        # Report completo
        report = {
            "generated_at": now.isoformat(),
            "period": {
                "start": week_ago.isoformat(),
                "end": now.isoformat()
            },
            "summary": {
                "total_executions": total_week,
                "detected": detected,
                "partial": partial,
                "not_detected": not_detected,
                "detection_rate_pct": round(detection_rate, 1)
            },
            "mitre_coverage": {
                "overall_pct": coverage['overall_coverage_pct'],
                "total_techniques": coverage['total_techniques'],
                "covered_techniques": coverage['total_covered'],
                "critical_gaps": gaps['total_gaps'],
                "partial_coverage": gaps['total_partial']
            },
            "executions": week_executions[:20]  # Ultime 20
        }
        
        return report
        
    except Exception as e:
        logger.error(f"[PT Report] Errore: {e}", exc_info=True)
        return {"error": str(e)}


def format_report_telegram(report: Dict) -> str:
    """Formatta report per Telegram"""
    if "error" in report:
        return f"❌ Errore generazione report: {report['error']}"
    
    summary = report['summary']
    coverage = report['mitre_coverage']
    
    # Emoji detection rate
    if summary['detection_rate_pct'] >= 80:
        rate_emoji = "🟢"
    elif summary['detection_rate_pct'] >= 50:
        rate_emoji = "🟡"
    else:
        rate_emoji = "🔴"
    
    msg = f"🎯 *Purple Team Weekly Report*\n"
    msg += f"_Settimana: {datetime.fromisoformat(report['period']['start']).strftime('%d/%m')} - {datetime.fromisoformat(report['period']['end']).strftime('%d/%m')}_\n\n"
    
    msg += f"*📊 Esecuzioni (7 giorni):*\n"
    msg += f"• Totale: {summary['total_executions']}\n"
    msg += f"• ✅ Detectate: {summary['detected']}\n"
    msg += f"• ⚠️ Parziali: {summary['partial']}\n"
    msg += f"• ❌ Non detectate: {summary['not_detected']}\n"
    msg += f"• {rate_emoji} Detection Rate: *{summary['detection_rate_pct']}%*\n\n"
    
    msg += f"*📈 MITRE Coverage:*\n"
    msg += f"• Overall: {coverage['overall_pct']}% ({coverage['covered_techniques']}/{coverage['total_techniques']})\n"
    msg += f"• Critical gaps: {coverage['critical_gaps']}\n"
    msg += f"• Partial coverage: {coverage['partial_coverage']}\n"
    
    if summary['total_executions'] > 0:
        msg += f"\n*📜 Ultime esecuzioni:*\n"
        for exec_data in report['executions'][:5]:
            emoji = "✅" if exec_data['detection_result'] == 'detected' else "❌"
            msg += f"• {emoji} `{exec_data['scenario_id']}` — {exec_data['detection_result']}\n"
    
    msg += f"\n🔗 [Dashboard](http://localhost:8000/purple-team)"
    
    return msg


def send_weekly_report_via_telegram() -> bool:
    """Invia report settimanale via Telegram"""
    try:
        report = generate_weekly_report()
        message = format_report_telegram(report)
        
        # Invia via Telegram
        try:
            from modules.telegram_sender import send_telegram_message
            send_telegram_message(message, parse_mode="Markdown")
            logger.info("[PT Report] Report settimanale inviato")
            return True
        except ImportError:
            # Fallback: salva su file
            path = Path("data/purple_team_weekly_report.md")
            path.parent.mkdir(exist_ok=True)
            path.write_text(message)
            logger.info(f"[PT Report] Report salvato in {path}")
            return True
            
    except Exception as e:
        logger.error(f"[PT Report] Errore invio: {e}")
        return False


def export_report_json() -> str:
    """Esporta report in JSON"""
    report = generate_weekly_report()
    return json.dumps(report, indent=2)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    print("🧪 Test Weekly Report")
    print("=" * 60)
    
    report = generate_weekly_report()
    
    if "error" in report:
        print(f"❌ Errore: {report['error']}")
    else:
        print(f"\n📊 Report generato:")
        print(f"   Periodo: {report['period']['start']} - {report['period']['end']}")
        print(f"   Esecuzioni: {report['summary']['total_executions']}")
        print(f"   Detection rate: {report['summary']['detection_rate_pct']}%")
        print(f"   MITRE coverage: {report['mitre_coverage']['overall_pct']}%")
        
        print("\n📱 Preview Telegram:")
        print(format_report_telegram(report))
