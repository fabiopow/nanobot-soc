#!/usr/bin/env python3
"""
Threat Tracking Alerts - Scheduler Script
Da eseguire via cron ogni 5 minuti.

Usage:
    python3 /opt/nanobot/scripts/check_threat_tracking_alerts.py

Features:
    - Lock file per evitare esecuzioni concorrenti
    - Logging in /var/log/nanobot/tt_alerts.log
    - Gestione errori robusta
    - Timeout protezione
"""
import os
import sys
import fcntl
import logging
import signal
from datetime import datetime

# Path setup
sys.path.insert(0, '/opt/nanobot')

# Configurazione
LOCK_FILE = "/tmp/tt_alerts_check.lock"
LOG_FILE = "/var/log/nanobot/tt_alerts.log"
TIMEOUT_SECONDS = 60

# Setup logging
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("TT-Alerts-Scheduler")


class TimeoutError(Exception):
    pass


def timeout_handler(signum, frame):
    raise TimeoutError("Script execution timed out")


def main():
    """Funzione principale dello scheduler"""
    # Lock file per evitare esecuzioni concorrenti
    lock_fd = None
    try:
        lock_fd = open(LOCK_FILE, 'w')
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, OSError):
        logger.warning("Altra esecuzione in corso, skip")
        return 0
    
    try:
        # Timeout protection
        signal.signal(signal.SIGALRM, timeout_handler)
        signal.alarm(TIMEOUT_SECONDS)
        
        logger.info("=" * 50)
        logger.info("Inizio check Threat Tracking alerts")
        
        # Import e esecuzione
        from modules.threat_tracking.threat_tracking_alerts import check_and_send_all_alerts
        
        start_time = datetime.now()
        check_and_send_all_alerts()
        elapsed = (datetime.now() - start_time).total_seconds()
        
        logger.info(f"Check completato in {elapsed:.2f}s")
        return 0
        
    except TimeoutError:
        logger.error(f"Timeout dopo {TIMEOUT_SECONDS}s")
        return 1
        
    except Exception as e:
        logger.error(f"Errore durante check: {e}", exc_info=True)
        return 1
        
    finally:
        # Rilascia lock
        signal.alarm(0)
        if lock_fd:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
            lock_fd.close()
            try:
                os.remove(LOCK_FILE)
            except:
                pass


if __name__ == "__main__":
    sys.exit(main())
