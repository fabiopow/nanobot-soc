#!/usr/bin/env python3
"""
Canary Token Rotation - eseguito ogni ora da cron
Disabilita token scaduti e genera sostituti per auto_rotate=1
"""
import sys
sys.path.insert(0, '/opt/nanobot')

import logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/opt/nanobot/logs/canary_rotation.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def main():
    from modules.canary_tokens import get_canary_engine
    logger.info("[ROTATE] Avvio rotazione token...")
    engine = get_canary_engine()
    result = engine.rotate_expired_tokens()
    logger.info(f"[ROTATE] Risultato: {result}")
    print(f"✅ Rotazione completata: {result}")

if __name__ == "__main__":
    main()
