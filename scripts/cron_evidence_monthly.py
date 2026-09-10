#!/usr/bin/env python3
"""
Cron job mensile per raccolta automatica evidence pack
Da eseguire il 1° giorno del mese alle 02:00
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from datetime import datetime
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('cron_evidence_monthly')


def main():
    """Esegue raccolta mensile evidence"""
    logger.info("=" * 70)
    logger.info("🗓️  CRON EVIDENCE MONTHLY - Inizio raccolta")
    logger.info("=" * 70)
    
    try:
        from modules.evidence_collector import collect_evidence_pack
        
        # Raccogli ultimi 30 giorni (720 ore)
        pack_id = f"monthly_{datetime.now().strftime('%Y%m')}"
        result = collect_evidence_pack(period_hours=720, pack_id=pack_id)
        
        if result.get('status') == 'SUCCESS':
            logger.info(f"✅ Evidence pack mensile creato: {result.get('pack_id')}")
            logger.info(f"📁 File: {result.get('zip_file')}")
            logger.info(f"💾 Size: {result.get('zip_size_bytes', 0)} bytes")
            
            for component, info in result.get('components', {}).items():
                logger.info(f"  • {component}: {info.get('count')} items")
            
            # Notifica Telegram (opzionale)
            try:
                from modules.telegram_alert import send_alert
                message = f"""📦 *Evidence Pack Mensile Creato*

🗓️ Periodo: {result.get('period_start', 'N/A')[:10]} → {result.get('period_end', 'N/A')[:10]}
📁 File: `{pack_id}.zip`
💾 Size: {result.get('zip_size_bytes', 0):,} bytes

📊 Components:
"""
                for component, info in result.get('components', {}).items():
                    status_emoji = "✅" if info.get('status') == 'OK' else "❌"
                    message += f"{status_emoji} {component}: {info.get('count')}\n"
                
                send_alert(message, silent=True)
                logger.info("📱 Notifica Telegram inviata")
                
            except Exception as e:
                logger.warning(f"⚠️  Errore invio Telegram (non critico): {e}")
            
            logger.info("=" * 70)
            logger.info("✅ CRON EVIDENCE MONTHLY - Completato con successo")
            logger.info("=" * 70)
            return 0
            
        else:
            logger.error(f"❌ Errore creazione pack: {result.get('status')}")
            return 1
            
    except Exception as e:
        logger.error(f"❌ Errore critico: {e}", exc_info=True)
        return 1


if __name__ == '__main__':
    sys.exit(main())

