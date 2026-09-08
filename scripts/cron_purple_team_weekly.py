#!/usr/bin/env python3
"""
Cron Job per Purple Team Weekly Report
Invia report via Telegram ogni lunedì.
"""
import sys
import os

sys.path.append('/opt/nanobot')
os.chdir('/opt/nanobot')

from datetime import datetime
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger("purple_team_cron")


def main():
    logger.info("═══ PURPLE TEAM WEEKLY REPORT ═══")
    
    try:
        from modules.purple_team_reports import send_weekly_report_via_telegram
        
        success = send_weekly_report_via_telegram()
        
        if success:
            logger.info("✅ Purple Team weekly report inviato")
            sys.exit(0)
        else:
            logger.error("❌ Fallito invio report")
            sys.exit(1)
            
    except Exception as e:
        logger.error(f"❌ Errore critico: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
