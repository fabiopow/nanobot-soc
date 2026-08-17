#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🛡️ PHISHING AUTO-RESPONSE - Blocco automatico IP malevoli
═══════════════════════════════════════════════════════════════
Blocca automaticamente IP/domini quando rileva phishing.
Usa queue_autoban() da ban_manager per coerenza con architettura.

Trigger condizioni:
• Score >= 80 (PHISHING critico) → ban immediato (CRITICAL)
• Score >= 70 + TI correlation → ban prioritario (HIGH)
• Campagna nota → ban immediato (CRITICAL)
• Ghost domain + brand impersonation + score >= 60 → ban preventivo (MEDIUM)
═══════════════════════════════════════════════════════════════
"""

import logging
import socket
from datetime import datetime
from typing import Dict, Optional, Tuple

logger = logging.getLogger("phishing_auto_response")


class PhishingAutoResponse:
    """Auto-response per phishing (blocco automatico)"""
    
    def __init__(self, 
                 auto_ban_threshold: int = 80,
                 ti_ban_threshold: int = 70,
                 enabled: bool = True):
        self.auto_ban_threshold = auto_ban_threshold
        self.ti_ban_threshold = ti_ban_threshold
        self.enabled = enabled
    
    def should_ban(self, analysis: Dict) -> Tuple[bool, str, str]:
        """
        Determina se bandire IP/dominio.
        
        Returns:
            (should_ban: bool, reason: str, severity: str)
        """
        if not self.enabled:
            return False, "Auto-response disabilitato", "LOW"
        
        scoring = analysis.get('scoring', {})
        enrichment = analysis.get('enrichment', {})
        brand_check = analysis.get('brand_check', {})
        
        score = scoring.get('score', 0)
        verdict = scoring.get('verdict', '')
        
        # Regola 1: Score molto alto (>= 80) → ban immediato CRITICAL
        if score >= self.auto_ban_threshold and verdict == 'PHISHING':
            return True, f"Score critico ({score}/100) - PHISHING confermato", "CRITICAL"
        
        # Regola 2: TI correlation + score >= 70 → ban prioritario HIGH
        ti_hits = enrichment.get('ti_hits', 0)
        if ti_hits > 0 and score >= self.ti_ban_threshold:
            ti_sources = enrichment.get('ti_sources', [])
            return True, f"TI correlation ({ti_hits} feeds: {', '.join(ti_sources[:2])}) + score {score}", "HIGH"
        
        # Regola 3: Campagna nota → ban immediato CRITICAL
        campaigns = enrichment.get('campaign_matches', [])
        if campaigns:
            campaign_names = [c['name'] for c in campaigns[:2]]
            return True, f"IP usato in campagna nota: {', '.join(campaign_names)}", "CRITICAL"
        
        # Regola 4: Ghost domain + brand impersonation + score >= 60 → ban preventivo MEDIUM
        domain_age = enrichment.get('domain_age_days')
        impersonation = brand_check.get('impersonation_detected', False)
        if domain_age == 0 and impersonation and score >= 60:
            return True, f"Ghost domain + brand impersonation (score {score})", "MEDIUM"
        
        return False, "Nessuna condizione di ban soddisfatta", "LOW"
    
    def execute_ban(self, analysis: Dict, reason: str, severity: str) -> bool:
        """
        Esegue ban automatico tramite ban_manager.queue_autoban().
        
        Returns:
            True se ban accodato con successo
        """
        try:
            from modules.ban_manager import queue_autoban
            
            # Estrai URL/dominio
            url = analysis.get('input', {}).get('url', '')
            if not url:
                logger.warning("[AUTO-RESPONSE] Nessun URL nell'analisi")
                return False
            
            # Estrai dominio
            from modules.anti_phishing import URLParser
            url_info = URLParser.parse(url)
            domain = url_info.get('domain', '')
            
            if not domain:
                logger.warning(f"[AUTO-RESPONSE] Impossibile estrarre dominio da {url}")
                return False
            
            # Prova a risolvere IP
            ip = None
            try:
                ip = socket.gethostbyname(domain)
            except socket.gaierror:
                logger.info(f"[AUTO-RESPONSE] {domain} non risolvibile in IP, uso dominio come target")
                ip = domain
            
            # Costruisci motivo dettagliato
            scoring = analysis.get('scoring', {})
            score = scoring.get('score', 0)
            verdict = scoring.get('verdict', '')
            
            ban_reason = f"[PHISHING AUTO-BAN] {reason} | Score: {score}/100 | Verdict: {verdict}"
            
            # Accoda ban con severity (timing adattivo)
            enrichment = analysis.get('enrichment', {})
            execution_time = queue_autoban(
                ip=ip,
                reason=ban_reason,
                severity=severity,
                source="phishing_auto_response",
                domain=domain,
                ti_hits=enrichment.get('ti_hits', 0),
                campaigns=len(enrichment.get('campaign_matches', []))
            )
            
            if execution_time:
                logger.warning(f"[AUTO-RESPONSE] ✅ BAN accodato: {ip} | Severity: {severity} | Esecuzione prevista: {execution_time}")
                
                # Log dettagliato
                logger.info(f"[AUTO-RESPONSE] Dettagli: score={score}, ti_hits={enrichment.get('ti_hits', 0)}, campaigns={len(enrichment.get('campaign_matches', []))}")
                
                return True
            else:
                logger.info(f"[AUTO-RESPONSE] ℹ️ BAN già in coda per {ip}")
                return False
                
        except ImportError as e:
            logger.error(f"[AUTO-RESPONSE] Import error: {e}")
            return False
        except Exception as e:
            logger.error(f"[AUTO-RESPONSE] Errore durante ban: {e}", exc_info=True)
            return False
    
    def process_analysis(self, analysis: Dict) -> Optional[str]:
        """
        Processa analisi e decide se bannare.
        
        Returns:
            Motivo del ban se eseguito, None altrimenti
        """
        should_ban, reason, severity = self.should_ban(analysis)
        
        if should_ban:
            url = analysis.get('input', {}).get('url', 'N/A')
            logger.warning(f"[AUTO-RESPONSE] Valutazione ban per {url}: {reason} (severity: {severity})")
            
            success = self.execute_ban(analysis, reason, severity)
            
            if success:
                return reason
        
        return None


# Singleton
_auto_response_instance = None

def get_auto_response() -> PhishingAutoResponse:
    global _auto_response_instance
    if _auto_response_instance is None:
        _auto_response_instance = PhishingAutoResponse()
    return _auto_response_instance
