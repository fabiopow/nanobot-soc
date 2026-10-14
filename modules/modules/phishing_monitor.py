#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
📡 PHISHING MONITOR - Alert Telegram automatico (FIXED)
═══════════════════════════════════════════════════════════════
Invia alert Telegram quando viene rilevato phishing.
Usa send_alert() da telegram_alert.py.

Trigger:
• Score >= 61 (PHISHING) → alert immediato
• Score >= 40 + brand impersonation → alert opzionale
• TI correlation match → alert prioritario
═══════════════════════════════════════════════════════════════
"""

import logging
from datetime import datetime
from typing import Dict, Optional

logger = logging.getLogger("phishing_monitor")


class PhishingMonitor:
    """Monitor phishing con alert Telegram"""
    
    def __init__(self, alert_threshold: int = 61, suspicious_with_brand_threshold: int = 40):
        self.alert_threshold = alert_threshold
        self.suspicious_with_brand_threshold = suspicious_with_brand_threshold
    
    def should_alert(self, analysis: Dict) -> bool:
        """
        Determina se inviare alert Telegram.
        
        Returns:
            True se deve inviare alert
        """
        scoring = analysis.get('scoring', {})
        score = scoring.get('score', 0)
        verdict = scoring.get('verdict', '')
        
        # PHISHING (score >= 61) → sempre alert
        if verdict == 'PHISHING' or score >= self.alert_threshold:
            return True
        
        # SOSPETTO con brand impersonation → alert
        if verdict == 'SUSPICIOUS' and score >= self.suspicious_with_brand_threshold:
            brand_check = analysis.get('brand_check', {})
            if brand_check.get('impersonation_detected'):
                return True
        
        # TI correlation → alert prioritario
        enrichment = analysis.get('enrichment', {})
        if enrichment.get('ti_hits', 0) > 0 or enrichment.get('campaign_matches'):
            return True
        
        return False
    
    def send_alert(self, analysis: Dict, url: str = None) -> bool:
        """
        Invia alert Telegram per analisi phishing.
        Usa send_alert() da telegram_alert.py.
        
        Returns:
            True se alert inviato con successo
        """
        try:
            from modules.telegram_alert import send_alert
            
            # Estrai URL se non fornito
            if not url:
                url = analysis.get('input', {}).get('url', 'N/A')
            
            scoring = analysis.get('scoring', {})
            enrichment = analysis.get('enrichment', {})
            brand_check = analysis.get('brand_check', {})
            
            # Costruisci messaggio (HTML pulito per Telegram)
            score = scoring.get('score', 0)
            verdict = scoring.get('verdict', 'UNKNOWN')
            verdict_emoji = scoring.get('verdict_emoji', '⚪')
            
            # Header
            message = f"{verdict_emoji} <b>PHISHING ALERT</b>\n"
            message += f"━━━━━━━━━━━━━━━━━━━━\n"
            message += f"🔗 <b>URL:</b> <code>{url}</code>\n"
            message += f"📊 <b>Score:</b> {score}/100\n"
            message += f"🎯 <b>Verdict:</b> {verdict}\n\n"
            
            # Fattori principali (max 3)
            factors = scoring.get('factors', [])
            if factors:
                message += "<b>⚠️ Fattori:</b>\n"
                for factor in factors[:3]:
                    message += f"  • {factor}\n"
                if len(factors) > 3:
                    message += f"  • ... +{len(factors) - 3} altri\n"
                message += "\n"
            
            # Brand impersonation
            if brand_check.get('impersonation_detected'):
                matched_brands = brand_check.get('matched_brands', [])
                brands = list(set(b['brand'] for b in matched_brands))
                message += f"<b>🎭 Brand Impersonation:</b> {', '.join(brands[:3])}\n"
            
            # TI correlation
            ti_hits = enrichment.get('ti_hits', 0)
            if ti_hits > 0:
                ti_sources = enrichment.get('ti_sources', [])
                message += f"<b>🚨 TI Hits:</b> {ti_hits} feed ({', '.join(ti_sources[:2])})\n"
            
            campaigns = enrichment.get('campaign_matches', [])
            if campaigns:
                campaign_names = [c['name'] for c in campaigns[:2]]
                message += f"<b>🎯 Campagne:</b> {', '.join(campaign_names)}\n"
            
            actors = enrichment.get('threat_actors', [])
            if actors:
                actor_names = [a['name'] for a in actors[:2]]
                message += f"<b>👤 Threat Actors:</b> {', '.join(actor_names)}\n"
            
            # Enrichment details
            domain_age = enrichment.get('domain_age_days')
            if domain_age is not None:
                message += f"<b>📅 Domain Age:</b> {domain_age} giorni\n"
            
            tls_valid = enrichment.get('tls_valid')
            if tls_valid is not None:
                tls_emoji = '✅' if tls_valid else '❌'
                message += f"<b>🔒 TLS:</b> {tls_emoji}\n"
            
            # Footer
            message += f"\n━━━━━━━━━━━━━━━━━━━━\n"
            message += f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            
            # Invia messaggio usando send_alert (non send_message!)
            # send_alert ritorna None o solleva eccezione, quindi consideriamo successo se non crasha
            send_alert(message, silent=False)
            
            logger.info(f"[MONITOR] Alert inviato per {url} (score: {score})")
            return True
            
        except ImportError as e:
            logger.error(f"[MONITOR] Import error: {e}")
            return False
        except Exception as e:
            logger.error(f"[MONITOR] Errore invio alert: {e}", exc_info=True)
            return False
    
    def process_analysis(self, analysis: Dict) -> Optional[str]:
        """
        Processa analisi e decide se inviare alert.
        
        Returns:
            Motivo dell'alert se inviato, None altrimenti
        """
        if self.should_alert(analysis):
            url = analysis.get('input', {}).get('url', 'N/A')
            score = analysis.get('scoring', {}).get('score', 0)
            reason = f"Score {score} - Alert inviato"
            
            logger.warning(f"[MONITOR] Valutazione alert per {url}: score {score}")
            
            success = self.send_alert(analysis, url)
            
            if success:
                return reason
        
        return None


# Singleton
_monitor_instance = None

def get_phishing_monitor() -> PhishingMonitor:
    global _monitor_instance
    if _monitor_instance is None:
        _monitor_instance = PhishingMonitor()
    return _monitor_instance
