#!/usr/bin/env python3
"""
Cron Job per Autopilot Weekly Report
Genera statistiche settimanali delle decisioni AI e invia via Telegram.
"""
import sys
import os

sys.path.append('/opt/nanobot')
os.chdir('/opt/nanobot')

from pathlib import Path
from datetime import datetime, timedelta
import sqlite3
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger("autopilot_cron")

DB_PATH = "/opt/nanobot/data/autopilot.db"


def get_table_columns(cursor, table):
    """Ottiene lista colonne di una tabella"""
    cursor.execute(f"PRAGMA table_info({table})")
    return [col[1] for col in cursor.fetchall()]


def get_weekly_stats():
    """Estrae statistiche settimanali dal DB autopilot (schema-aware)"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cutoff = (datetime.now() - timedelta(days=7)).isoformat()
        
        # Ispeziona schema dinamico
        decision_cols = get_table_columns(cursor, 'autopilot_decisions')
        
        # Trova colonna timestamp
        time_col = next((c for c in decision_cols 
                        if c.lower() in ['created_at', 'timestamp', 'created', 'time']), None)
        
        # Trova colonna azione/tipo
        action_col = next((c for c in decision_cols 
                          if c.lower() in ['action', 'action_type', 'decision_type', 'type', 'decision']), None)
        
        # Trova colonna confidence
        conf_col = next((c for c in decision_cols 
                        if 'confidence' in c.lower() or 'conf' in c.lower()), None)
        
        logger.info(f"Schema detected: time={time_col}, action={action_col}, conf={conf_col}")
        
        if not time_col:
            logger.error("Nessuna colonna timestamp trovata")
            conn.close()
            return None
        
        # Query totale
        total_query = f"SELECT COUNT(*)"
        if conf_col:
            total_query += f", AVG({conf_col})"
        total_query += f" FROM autopilot_decisions WHERE {time_col} >= ?"
        
        cursor.execute(total_query, (cutoff,))
        total_row = cursor.fetchone()
        total_decisions = total_row[0] if total_row else 0
        avg_confidence = round(total_row[1], 1) if total_row and len(total_row) > 1 and total_row[1] else 0
        
        # Query per azione (se colonna esiste)
        by_action = []
        if action_col:
            group_query = f"""
                SELECT {action_col}, COUNT(*)
                FROM autopilot_decisions
                WHERE {time_col} >= ?
                GROUP BY {action_col}
                ORDER BY COUNT(*) DESC
                LIMIT 5
            """
            cursor.execute(group_query, (cutoff,))
            by_action = cursor.fetchall()
        
        # Esecuzioni playbook (se tabella esiste)
        total_executions = 0
        try:
            exec_cols = get_table_columns(cursor, 'autopilot_execution_reports')
            exec_time_col = next((c for c in exec_cols 
                                 if c.lower() in ['executed_at', 'created_at', 'timestamp']), None)
            if exec_time_col:
                cursor.execute(f"""
                    SELECT COUNT(*) FROM autopilot_execution_reports
                    WHERE {exec_time_col} >= ?
                """, (cutoff,))
                total_executions = cursor.fetchone()[0]
        except Exception as e:
            logger.debug(f"Esecuzioni non disponibili: {e}")
        
        conn.close()
        
        return {
            'total_decisions': total_decisions,
            'avg_confidence': avg_confidence,
            'by_action': by_action,
            'total_executions': total_executions,
            'action_col': action_col
        }
        
    except Exception as e:
        logger.error(f"Errore stats: {e}")
        import traceback
        traceback.print_exc()
        return None


def format_telegram_message(stats):
    """Formatta messaggio Telegram"""
    now = datetime.now()
    week_start = (now - timedelta(days=7)).strftime('%d/%m')
    week_end = now.strftime('%d/%m')
    
    msg = f"🤖 *AUTOPILOT Weekly Report*\n"
    msg += f"_Settimana: {week_start} - {week_end}_\n\n"
    
    msg += f"*📊 Decisioni AI (7 giorni):*\n"
    msg += f"└ Totale: *{stats['total_decisions']}*\n"
    msg += f"└ Confidence media: *{stats['avg_confidence']}%*\n"
    msg += f"└ Esecuzioni playbook: *{stats['total_executions']}*\n\n"
    
    if stats['by_action']:
        col_name = stats.get('action_col', 'action')
        msg += f"*🎯 Decisioni per {col_name}:*\n"
        for row in stats['by_action']:
            action_val = row[0] if row[0] else 'N/A'
            count = row[1]
            msg += f"└ {action_val}: {count}\n"
    
    msg += f"\n🔗 Dashboard: http://192.168.1.155:8000/autopilot"
    
    return msg


def main():
    logger.info("═══ AUTOPILOT WEEKLY REPORT ═══")
    
    try:
        stats = get_weekly_stats()
        
        if not stats:
            logger.error("❌ Nessuna statistica disponibile")
            sys.exit(1)
        
        logger.info(f"✅ Stats: {stats['total_decisions']} decisioni, "
                   f"{stats['total_executions']} esecuzioni")
        
        msg = format_telegram_message(stats)
        
        from modules.telegram_alert import send_alert
        success = send_alert(msg, silent=False)
        
        if success:
            logger.info("✅ Autopilot weekly report inviato")
            sys.exit(0)
        else:
            logger.error("❌ Fallito invio Telegram")
            sys.exit(1)
            
    except Exception as e:
        logger.error(f"❌ Errore critico: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
