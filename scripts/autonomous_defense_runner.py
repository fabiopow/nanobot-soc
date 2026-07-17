#!/usr/bin/env python3
"""
Autonomous Defense Runner
Esegue periodicamente la difesa autonoma del SOC.
Chiamato da cron ogni 1-5 minuti.
"""

import sys
import os
import logging
from datetime import datetime

# Aggiungi il percorso del progetto
sys.path.insert(0, '/opt/nanobot')

# Configura logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('/opt/nanobot/logs/autonomous_defense.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def main():
    """Esegue il ciclo di difesa autonoma."""
    try:
        logger.info("=" * 60)
        logger.info("🛡️  INIZIO CICLO DIFESA AUTONOMA")
        logger.info("=" * 60)
        
        # Importa il motore di correlazione
        from modules.correlation_engine import enforce_autonomous_defense
        
        # Esegui la difesa autonoma (scansione ultimi 60 minuti)
        enforce_autonomous_defense(hours=1)
        
        logger.info("✅ CICLO COMPLETATO CON SUCCESSO")
        logger.info("=" * 60)
        
    except ImportError as e:
        logger.error(f"❌ ERRORE IMPORT: {e}")
        logger.error("Verifica che modules/correlation_engine.py esista")
        sys.exit(1)
        
    except Exception as e:
        logger.error(f"❌ ERRORE CRITICO: {e}")
        logger.error("Stack trace:", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
