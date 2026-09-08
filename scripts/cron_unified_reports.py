#!/usr/bin/env python3
"""
Cron Job per Unified Reports PDF (FASE 39 STEP 7)
Genera e invia report PDF via Telegram.

Usage:
    python3 cron_unified_reports.py daily
    python3 cron_unified_reports.py weekly
    python3 cron_unified_reports.py monthly
"""
import sys
import os

sys.path.append('/opt/nanobot')
os.chdir('/opt/nanobot')

from pathlib import Path
from datetime import datetime
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger("unified_reports_cron")

ARCHIVE_DIR = Path("/opt/nanobot/data/reports/archive")


def send_pdf_telegram(pdf_path, period):
    """Invia PDF via Telegram con caption"""
    try:
        from modules.telegram_alert import send_document
        
        now = datetime.now()
        caption = f"🛡️ NANOBOT SOC - {period.upper()} REPORT\n"
        caption += f"📅 {now.strftime('%Y-%m-%d %H:%M')}\n"
        caption += f"📊 Anomaly + Adaptive + Beaconing + MITRE + Compliance\n"
        caption += f"🔗 Dashboard: http://192.168.1.155:8000/reports/unified"
        
        success = send_document(pdf_path, caption=caption)
        if success:
            logger.info(f"✅ PDF inviato via Telegram: {pdf_path}")
        else:
            logger.error(f"❌ Fallito invio Telegram: {pdf_path}")
        return success
    except Exception as e:
        logger.error(f"❌ Errore invio Telegram: {e}")
        return False


def generate_and_send(period):
    """Genera PDF, archivia, e invia via Telegram"""
    try:
        from modules.unified_pdf_generator import UnifiedPDFGenerator
        
        logger.info(f"[INFO] Generazione {period} report PDF...")
        
        gen = UnifiedPDFGenerator()
        pdf_bytes = gen.generate(period)
        
        if not pdf_bytes:
            logger.error(f"❌ Generazione PDF fallita per {period}")
            return False
        
        # Crea directory archivio per anno/mese
        now = datetime.now()
        archive_subdir = ARCHIVE_DIR / now.strftime("%Y") / now.strftime("%m")
        archive_subdir.mkdir(parents=True, exist_ok=True)
        
        # Salva PDF
        timestamp = now.strftime("%Y%m%d_%H%M%S")
        pdf_path = archive_subdir / f"unified_{period}_{timestamp}.pdf"
        pdf_path.write_bytes(pdf_bytes)
        
        logger.info(f"✅ PDF generato: {pdf_path} ({len(pdf_bytes)} bytes)")
        
        # Invia via Telegram
        sent = send_pdf_telegram(pdf_path, period)
        
        return sent
        
    except Exception as e:
        logger.error(f"❌ Errore critico: {e}")
        import traceback
        traceback.print_exc()
        return False


def cleanup_old_reports(days=365):
    """Rimuovi report più vecchi di X giorni"""
    try:
        from datetime import timedelta
        cutoff = datetime.now() - timedelta(days=days)
        removed = 0
        
        for year_dir in ARCHIVE_DIR.iterdir():
            if not year_dir.is_dir():
                continue
            for month_dir in year_dir.iterdir():
                if not month_dir.is_dir():
                    continue
                for pdf_file in month_dir.glob("*.pdf"):
                    try:
                        file_date = datetime.fromtimestamp(pdf_file.stat().st_mtime)
                        if file_date < cutoff:
                            pdf_file.unlink()
                            removed += 1
                    except:
                        pass
        
        if removed > 0:
            logger.info(f"🧹 Rimossi {removed} report vecchi (> {days} giorni)")
        return removed
    except Exception as e:
        logger.error(f"Errore cleanup: {e}")
        return 0


def main():
    period = sys.argv[1] if len(sys.argv) > 1 else "daily"
    
    if period not in ["daily", "weekly", "monthly"]:
        logger.error(f"❌ Periodo non valido: {period}")
        sys.exit(1)
    
    logger.info(f"═══ UNIFIED REPORT CRON: {period.upper()} ═══")
    
    # Genera e invia
    success = generate_and_send(period)
    
    # Cleanup periodico (solo per monthly)
    if period == "monthly":
        cleanup_old_reports(days=365)
    
    if success:
        logger.info(f"✅ {period.upper()} report completato con successo")
        sys.exit(0)
    else:
        logger.error(f"❌ {period.upper()} report fallito")
        # Invia notifica errore
        try:
            from modules.telegram_alert import send_alert
            send_alert(
                f"⚠️ *Errore Unified Report*\n"
                f"Periodo: {period}\n"
                f"Ora: {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
                f"Verifica logs: /opt/nanobot/logs/unified_reports.log",
                silent=False
            )
        except:
            pass
        sys.exit(1)


if __name__ == "__main__":
    main()
