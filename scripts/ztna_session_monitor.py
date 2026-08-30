#!/usr/bin/env python3
"""
ZTNA Session Monitor - FASE 28 (Step 6)

Monitoraggio continuo sessioni con:
- Cleanup sessioni scadute
- Re-evaluation periodica
- Alert per idle timeout
- Statistiche periodiche

Crontab suggerito:
    */10 * * * * (ogni 10 minuti)
"""

import sys
import os
import logging
from datetime import datetime, timezone, timedelta

sys.path.insert(0, '/opt/nanobot')

from modules.zero_trust_engine import get_zt_engine

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('/opt/nanobot/logs/ztna_session_monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


def cleanup_expired_sessions(zt_engine, idle_hours: int = 8):
    """Termina sessioni scadute o inattive"""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=idle_hours)
    cutoff_str = cutoff.isoformat()
    
    sessions = zt_engine.get_active_sessions(limit=1000)
    expired_count = 0
    
    for session in sessions:
        last_activity = session.get('last_activity')
        
        if not last_activity:
            continue
        
        try:
            last_dt = datetime.fromisoformat(last_activity.replace('Z', '+00:00'))
            
            if last_dt < cutoff:
                # Sessione inattiva da troppo tempo
                zt_engine.terminate_session(
                    session['id'],
                    reason=f"Idle timeout: inattiva da {idle_hours}h"
                )
                expired_count += 1
                logger.info(f"[ZTNA_MONITOR] Terminata sessione inattiva: {session['username']} ({session['ip_address']})")
        
        except Exception as e:
            logger.error(f"[ZTNA_MONITOR] Errore parsing timestamp: {e}")
    
    return expired_count


def generate_periodic_report(zt_engine):
    """Genera report periodico statistiche"""
    stats = zt_engine.get_statistics(hours=24)
    
    report = {
        'timestamp': datetime.now().isoformat(),
        'active_sessions': stats['active_sessions'],
        'terminated_24h': stats['terminated_sessions'],
        'avg_risk': stats['avg_risk_score'],
        'alerts_24h': stats['alert_count'],
        'blocked_users': stats['blocked_identities']
    }
    
    # Salva report in JSON (per dashboard history)
    import json
    report_file = '/opt/nanobot/data/ztna_periodic_report.json'
    
    try:
        # Leggi history esistente
        history = []
        if os.path.exists(report_file):
            with open(report_file, 'r') as f:
                history = json.load(f)
        
        # Aggiungi nuovo report
        history.append(report)
        
        # Limita history a 1000 entry
        history = history[-1000:]
        
        # Salva
        with open(report_file, 'w') as f:
            json.dump(history, f, indent=2)
        
        logger.info(f"[ZTNA_MONITOR] Report salvato: {len(history)} entries totali")
    
    except Exception as e:
        logger.error(f"[ZTNA_MONITOR] Errore salvataggio report: {e}")
    
    return report


def main():
    """Monitoring periodico sessioni"""
    logger.info("[ZTNA_MONITOR] Avvio session monitor")
    
    zt_engine = get_zt_engine()
    
    # Cleanup sessioni scadute
    expired = cleanup_expired_sessions(zt_engine, idle_hours=8)
    
    # Genera report periodico
    report = generate_periodic_report(zt_engine)
    
    # Log summary
    logger.info(f"[ZTNA_MONITOR] Monitoraggio completato:")
    logger.info(f"  • Sessioni scadute terminate: {expired}")
    logger.info(f"  • Sessioni attive: {report['active_sessions']}")
    logger.info(f"  • Avg risk: {report['avg_risk']}")
    logger.info(f"  • Alert 24h: {report['alerts_24h']}")
    
    logger.info("[ZTNA_MONITOR] Session monitor terminato")


if __name__ == "__main__":
    main()
