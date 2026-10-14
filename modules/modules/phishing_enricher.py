#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🎣 PHISHING ENRICHER - Orchestratore FASE 3 (FIXED)
═══════════════════════════════════════════════════════════════
Riutilizza moduli esistenti per enrichment avanzato:
• WHOIS (domain age, registrar) → whois_engine.py + DNS fallback
• GeoIP (country mismatch) → correlation_engine.py
• ASN Risk (ISP sospetto) → net_utils.py
• TLS/Certificates → stdlib ssl + cryptography (binary_form=True)
• TI Correlation → ti_cache.db

FIX applicati:
• TLS: usa getpeercert(binary_form=True) + parsing con cryptography
• WHOIS: fallback DNS per TLD non supportati (.tk, etc.)
═══════════════════════════════════════════════════════════════
"""

import socket
import ssl
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger("phishing_enricher")


class PhishingEnricher:
    """Orchestratore enrichment per analisi phishing"""
    
    def __init__(self):
        self.ti_cache_db = Path('/opt/nanobot/data/ti_cache.db')
    
    def enrich(self, domain: str, ip: str = None) -> Dict:
        """
        Esegue enrichment completo su dominio/IP.
        Ritorna dict con tutti i fattori di rischio.
        """
        result = {
            'domain_age_days': None,
            'registrar': None,
            'geo_country': None,
            'asn_risk': None,
            'tls_valid': None,
            'tls_issuer': None,
            'ti_blacklisted': False,
            'factors': [],
            'score_addition': 0
        }
        
        if not domain:
            return result
        
        # 1. WHOIS - Domain age e registrar (con fallback DNS)
        try:
            # Rileva TLD Freenom (.tk, .ml, .ga, .cf, .gq) - WHOIS non standard
            freenom_tlds = ('.tk', '.ml', '.ga', '.cf', '.gq')
            is_freenom = any(domain.lower().endswith(tld) for tld in freenom_tlds)
            
            if is_freenom:
                result['factors'].append('⚠️ TLD Freenom (WHOIS non disponibile)')
                result['score_addition'] += 5
                logger.info(f"[ENRICHMENT] {domain} è TLD Freenom")
            
            whois_data = self._get_whois_data(domain)
            if whois_data:
                # Ghost domain (non registrato) = segnale forte phishing
                if whois_data.get('available') is True:
                    result['domain_age_days'] = 0
                    result['factors'].append(whois_data.get('factor', '👻 Dominio non registrato (ghost domain)'))
                    result['score_addition'] += whois_data.get('score_addition', 8)
                else:
                    result['domain_age_days'] = whois_data.get('age_days')
                    result['registrar'] = whois_data.get('registrar')
                    
                    if whois_data.get('age_days') is not None:
                        if whois_data['age_days'] < 30:
                            result['domain_is_young'] = True
                            result['factors'].append(f"Dominio giovane ({whois_data['age_days']}gg)")
                            result['score_addition'] += 10
                        elif whois_data['age_days'] < 90:
                            result['factors'].append(f"Dominio recente ({whois_data['age_days']}gg)")
                            result['score_addition'] += 5
        except Exception as e:
            logger.debug(f"WHOIS enrichment error: {e}")
        
        # 2. GeoIP - Country e ASN
        if ip:
            try:
                geo_data = self._get_geoip_data(ip)
                if geo_data:
                    result['geo_country'] = geo_data.get('country')
                    result['asn'] = geo_data.get('asn')
            except Exception as e:
                logger.debug(f"GeoIP enrichment error: {e}")
        
        # 3. ASN Risk Classification
        if ip:
            try:
                asn_risk = self._get_asn_risk(ip)
                result['asn_risk'] = asn_risk
                
                if asn_risk == 'high':
                    result['factors'].append('⚠️ ASN ad alto rischio (hosting/VPN)')
                    result['score_addition'] += 10
                elif asn_risk == 'medium':
                    result['factors'].append('ASN a rischio medio (cloud)')
                    result['score_addition'] += 5
            except Exception as e:
                logger.debug(f"ASN enrichment error: {e}")
        
        # 4. TLS Certificate Check (FIX: usa binary_form=True + cryptography)
        try:
            tls_data = self._get_tls_data(domain)
            if tls_data:
                result['tls_valid'] = tls_data.get('valid')
                result['tls_issuer'] = tls_data.get('issuer')
                
                if tls_data.get('expired'):
                    result['factors'].append('⚠️ Certificato TLS scaduto')
                    result['score_addition'] += 5
                elif tls_data.get('valid'):
                    issuer_short = str(tls_data['issuer'])[:30] if tls_data['issuer'] else 'Unknown'
                    result['factors'].append(f"✅ TLS valido (issuer: {issuer_short})")
        except Exception as e:
            logger.debug(f"TLS enrichment error: {e}")
        
        # 5. TI Correlation Avanzata (FASE 5)
        try:
            from modules.phishing_ti_correlator import get_ti_correlator
            correlator = get_ti_correlator()
            ti_correlation = correlator.correlate(domain, ip)
            
            # Aggiungi dati TI al risultato
            result['ti_hits'] = ti_correlation.get('ti_hits', 0)
            result['ti_sources'] = ti_correlation.get('ti_sources', [])
            result['campaign_matches'] = ti_correlation.get('campaign_matches', [])
            result['threat_actors'] = ti_correlation.get('threat_actors', [])
            result['infrastructure'] = ti_correlation.get('infrastructure')
            
            # Aggiungi punteggio TI
            if ti_correlation.get('score_addition', 0) > 0:
                result['score_addition'] += ti_correlation['score_addition']
                result['factors'].extend(ti_correlation.get('factors', []))
                
        except Exception as e:
            logger.debug(f"TI correlation error: {e}")
        
        return result
    
    def _get_whois_data(self, domain: str) -> Optional[Dict]:
        """
        WHOIS lookup con fallback DNS per TLD non supportati.
        
        Strategia:
        1. Prova whois_engine.lookup_whois() (JSON response)
        2. Se fallisce o ritorna None, prova DNS resolution
        3. Se DNS risolve = dominio esiste (ma WHOIS non supportato)
        4. Se DNS non risolve = dominio non esiste (ghost domain)
        """
        try:
            from modules.whois_engine import lookup_whois
            
            whois_result = lookup_whois(domain)
            
            if whois_result:
                # Parse JSON string
                if isinstance(whois_result, str):
                    try:
                        data = json.loads(whois_result)
                    except json.JSONDecodeError:
                        data = None
                elif isinstance(whois_result, dict):
                    data = whois_result
                else:
                    data = None
                
                # Se abbiamo dati WHOIS validi
                if data:
                    # Check if domain is available (not registered) = ghost domain
                    if data.get('available') is True:
                        return {
                            'age_days': 0,
                            'registrar': None,
                            'creation_date': None,
                            'available': True,
                            'score_addition': 8,
                            'factor': '👻 Dominio non registrato (ghost domain)'
                        }
                    
                    # Extract creation_datetime
                    creation_date = data.get('creation_datetime')
                    registrar = data.get('registrar') or data.get('name')
                    
                    if creation_date:
                        try:
                            creation_date = datetime.fromisoformat(creation_date.replace('Z', '+00:00'))
                            age_days = (datetime.now(creation_date.tzinfo) - creation_date).days
                            
                            return {
                                'age_days': age_days,
                                'registrar': registrar,
                                'creation_date': creation_date.isoformat(),
                                'available': False
                            }
                        except Exception:
                            pass
            
            # WHOIS fallito o non supportato - prova DNS fallback
            return self._whois_dns_fallback(domain)
            
        except Exception as e:
            logger.debug(f"WHOIS lookup error: {e}")
            # Fallback DNS anche in caso di errore
            return self._whois_dns_fallback(domain)
    
    def _whois_dns_fallback(self, domain: str) -> Optional[Dict]:
        """
        Fallback DNS per domini con TLD non supportati da WHOIS.
        
        Logica:
        - Se DNS risolve = dominio esiste (non possiamo determinare età)
        - Se DNS non risolve = dominio non esiste (ghost domain)
        """
        try:
            # Prova risoluzione DNS
            ip = socket.gethostbyname(domain)
            
            # DNS ha risolto = dominio esiste
            logger.info(f"WHOIS fallback: {domain} risolto a {ip} (TLD non supportato)")
            return {
                'age_days': None,  # Non possiamo determinare l'età
                'registrar': 'Unknown (TLD non supportato)',
                'creation_date': None,
                'available': False,
                'dns_resolved': True
            }
            
        except socket.gaierror:
            # DNS non risolve = dominio non esiste (ghost domain)
            logger.info(f"WHOIS fallback: {domain} non risolve DNS (ghost domain)")
            return {
                'age_days': 0,
                'registrar': None,
                'creation_date': None,
                'available': True,
                'score_addition': 8,
                'factor': '👻 Dominio non registrato (DNS non risolve)'
            }
        except Exception as e:
            logger.debug(f"DNS fallback error: {e}")
            return None
    
    def _get_geoip_data(self, ip: str) -> Optional[Dict]:
        """GeoIP lookup usando correlation_engine.py esistente"""
        try:
            from modules.correlation_engine import enrich_ip_with_geoip
            return enrich_ip_with_geoip(ip)
        except Exception as e:
            logger.debug(f"GeoIP lookup error: {e}")
            return None
    
    def _get_asn_risk(self, ip: str) -> str:
        """ASN risk classification usando net_utils.py esistente"""
        try:
            from modules.net_utils import classify_ip, get_asn_info
            
            asn_info = get_asn_info(ip)
            asn_org = asn_info.get('org') or asn_info.get('asn_org')
            
            classification = classify_ip(ip, asn_org)
            
            # Mappa classificazione a rischio
            if classification in ['hosting', 'datacenter', 'vpn', 'proxy']:
                return 'high'
            elif classification in ['cloud', 'isp_sospetto']:
                return 'medium'
            else:
                return 'low'
                
        except Exception as e:
            logger.debug(f"ASN risk error: {e}")
            return 'unknown'
    
    def _get_tls_data(self, domain: str) -> Dict:
        """
        TLS/Certificate check usando stdlib ssl + cryptography.
        
        FIX: usa getpeercert(binary_form=True) che funziona anche con CERT_NONE,
        poi parsa il certificato DER con la libreria cryptography.
        """
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    # Usa binary_form=True (funziona anche con CERT_NONE)
                    cert_der = ssock.getpeercert(binary_form=True)
                    
                    if not cert_der:
                        return {'valid': False, 'issuer': None, 'expired': False}
                    
                    # Parse certificato DER con cryptography
                    cert = x509.load_der_x509_certificate(cert_der, default_backend())
                    
                    # Estrai issuer organization
                    issuer_name = None
                    try:
                        issuer_org_attrs = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
                        if issuer_org_attrs:
                            issuer_name = issuer_org_attrs[0].value
                        else:
                            # Fallback a common name
                            issuer_cn_attrs = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
                            if issuer_cn_attrs:
                                issuer_name = issuer_cn_attrs[0].value
                    except Exception:
                        pass
                    
                    # Check scadenza
                    now = datetime.utcnow()
                    expired = cert.not_valid_after < now
                    
                    return {
                        'valid': True,
                        'issuer': issuer_name,
                        'expired': expired,
                        'not_before': cert.not_valid_before.isoformat(),
                        'not_after': cert.not_valid_after.isoformat()
                    }
                    
        except socket.gaierror:
            # Dominio non risolve
            logger.debug(f"TLS check: {domain} non risolve DNS")
            return {'valid': False, 'issuer': None, 'expired': False}
        except socket.timeout:
            logger.debug(f"TLS check: {domain} timeout")
            return {'valid': False, 'issuer': None, 'expired': False}
        except ConnectionRefusedError:
            logger.debug(f"TLS check: {domain} connection refused")
            return {'valid': False, 'issuer': None, 'expired': False}
        except Exception as e:
            logger.debug(f"TLS check error for {domain}: {e}")
            return {'valid': False, 'issuer': None, 'expired': False}
    
    def _get_ti_data(self, domain: str, ip: str = None) -> Dict:
        """TI correlation usando ti_cache.db esistente"""
        try:
            if not self.ti_cache_db.exists():
                return {'blacklisted': False, 'sources': []}
            
            import sqlite3
            conn = sqlite3.connect(self.ti_cache_db)
            c = conn.cursor()
            
            # Check dominio
            c.execute("SELECT COUNT(*) FROM ti_cache WHERE indicator = ? AND type = 'domain'", (domain,))
            domain_hits = c.fetchone()[0]
            
            # Check IP
            ip_hits = 0
            if ip:
                c.execute("SELECT COUNT(*) FROM ti_cache WHERE indicator = ? AND type = 'ip'", (ip,))
                ip_hits = c.fetchone()[0]
            
            conn.close()
            
            sources = []
            if domain_hits > 0:
                sources.append('domain')
            if ip_hits > 0:
                sources.append('ip')
            
            return {
                'blacklisted': (domain_hits + ip_hits) > 0,
                'sources': sources
            }
            
        except Exception as e:
            logger.debug(f"TI correlation error: {e}")
            return {'blacklisted': False, 'sources': []}


# Singleton
_enricher_instance = None

def get_enricher() -> PhishingEnricher:
    """Ritorna istanza singleton"""
    global _enricher_instance
    if _enricher_instance is None:
        _enricher_instance = PhishingEnricher()
    return _enricher_instance
