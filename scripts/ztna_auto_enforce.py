#!/usr/bin/env python3
"""
ZTNA Auto-Enforcement - FASE 28 (Step 5)

Cron job che esegue enforcement automatico periodico:
- Rivaluta tutte le sessioni attive
- Termina sessioni CRITICAL (risk > 90)
- Blocca IP ad alto rischio
- Invia alert Telegram per anomalie

Crontab suggerito:
    */5 * * * * (ogni 5 minuti)
"""

import sys
import os
import logging
from datetime import datetime

# Aggiungi path per import moduli
sys.path.insert(0, '/opt/nanobot')

from modules.zero_trust_engine import get_zt_engine
from modules.ztna_policy_engine import get_ztna_policy_engine

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('/opt/nanobot/logs/ztna_auto_enforce.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


def send_telegram_alert(message: str):
    """Invia alert Telegram (placeholder - da implementare con send_message_to_admin)"""
    try:
        # Per ora logga solo
        logger.warning(f"[ZTNA_ALERT] {message}")
        
        # In futuro: import da nanobot.py o modulo telegram dedicato
        # from nanobot import send_message_to_admin
        # send_message_to_admin(message)
        
    except Exception as e:
        logger.error(f"[ZTNA_ALERT] Errore invio Telegram: {e}")


def main():
    """Enforcement automatico periodico"""
    logger.info("[ZTNA_AUTO] Avvio auto-enforcement")
    
    zt_engine = get_zt_engine()
    policy_engine = get_ztna_policy_engine()
    
    # Recupera sessioni attive
    sessions = zt_engine.get_active_sessions(limit=1000)
    
    if not sessions:
        logger.info("[ZTNA_AUTO] Nessuna sessione attiva, skip")
        return
    
    logger.info(f"[ZTNA_AUTO] Analisi {len(sessions)} sessioni attive")
    
    # Statistiche
    stats = {
        'total': len(sessions),
        'evaluated': 0,
        'terminated': 0,
        'blocked': 0,
        'critical': 0,
        'high': 0
    }
    
    # Rivaluta ogni sessione
    for session in sessions:
        session_id = session['id']
        username = session['username']
        ip_address = session['ip_address']
        
        try:
            # Rivaluta risk score
            result = policy_engine.reevaluate_session(session_id)
            stats['evaluated'] += 1
            
            risk_score = result.get('risk_score', 0)
            policies_matched = result.get('policies_matched', 0)
            actions_executed = result.get('actions_executed', [])
            
            # Conta azioni eseguite
            for action in actions_executed:
                if action.get('action') == 'terminate':
                    stats['terminated'] += 1
                elif action.get('action') == 'block_ip':
                    stats['blocked'] += 1
            
            # Alert per sessioni CRITICAL
            if risk_score >= 90:
                stats['critical'] += 1
                
                # Invia alert Telegram (solo prima volta o se score aumenta molto)
                if policies_matched > 0:
                    alert_msg = (
                        f"🚨 **ZTNA CRITICAL ALERT**\n\n"
                        f"👤 User: {username}\n"
                        f"🌐 IP: `{ip_address}`\n"
                        f"⚠️ Risk Score: {risk_score:.0f}\n"
                        f"📜 Policies matched: {policies_matched}\n"
                        f"⚡ Actions: {', '.join([a['action'] for a in actions_executed])}\n\n"
                        f"🎯 Recommendation: {result.get('recommendation', 'N/A')}"
                    )
                    send_telegram_alert(alert_msg)
            
            # Alert per sessioni HIGH (solo se nuove)
            elif risk_score >= 70:
                stats['high'] += 1
            
        except Exception as e:
            logger.error(f"[ZTNA_AUTO] Errore sessione {session_id}: {e}")
            continue
    
    # Log statistiche
    logger.info(f"[ZTNA_AUTO] Enforcement completato:")
    logger.info(f"  • Sessioni analizzate: {stats['evaluated']}/{stats['total']}")
    logger.info(f"  • Sessioni CRITICAL (>90): {stats['critical']}")
    logger.info(f"  • Sessioni HIGH (70-90): {stats['high']}")
    logger.info(f"  • Sessioni terminate: {stats['terminated']}")
    logger.info(f"  • IP bloccati: {stats['blocked']}")
    
    logger.info("[ZTNA_AUTO] Auto-enforcement terminato")


if __name__ == "__main__":
    main()
