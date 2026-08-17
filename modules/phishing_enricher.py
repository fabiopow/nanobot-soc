#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🎣 PHISHING ENRICHER - Orchestratore FASE 3
═══════════════════════════════════════════════════════════════
Riutilizza moduli esistenti per enrichment avanzato:
• WHOIS (domain age, registrar) → whois_engine.py
• GeoIP (country mismatch) → correlation_engine.py
• ASN Risk (ISP sospetto) → net_utils.py
• TLS/Certificates → stdlib ssl
• TI Correlation → ti_cache.db

NESSUNA duplicazione di codice. Solo orchestrazione.
═══════════════════════════════════════════════════════════════
"""

import socket
import ssl
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict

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
        
        # 1. WHOIS - Domain age e registrar
        try:
            whois_data = self._get_whois_data(domain)
            if whois_data:
                # Ghost domain (non registrato) = segnale forte phishing
                if whois_data.get('available') is True:
                    result['domain_age_days'] = 0
                    result['factors'].append(whois_data.get('factor', 'Dominio non registrato'))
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
                    
                    # Country mismatch detection (se sappiamo dove dovrebbe essere)
                    # Per ora loggiamo solo il country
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
        
        # 4. TLS Certificate Check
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
                    # TLS valido = segnale positivo (non diamo punti ma lo mostriamo)
                # Non penalizziamo per "no HTTPS" - molti siti legittimi non lo hanno
        except Exception as e:
            logger.debug(f"TLS enrichment error: {e}")
        
        # 5. TI Correlation
        try:
            ti_data = self._get_ti_data(domain, ip)
            if ti_data.get('blacklisted'):
                result['ti_blacklisted'] = True
                result['factors'].append(f"🚨 Presente in {ti_data['sources']} blacklist TI")
                result['score_addition'] += 15
        except Exception as e:
            logger.debug(f"TI enrichment error: {e}")
        
        return result
    
    def _get_whois_data(self, domain: str) -> Dict:
        """WHOIS lookup usando whois_engine.py esistente"""
        try:
            from modules.whois_engine import lookup_whois
            
            whois_result = lookup_whois(domain)
            
            if not whois_result:
                return None
            
            # Parse JSON string (lookup_whois ritorna JSON string)
            if isinstance(whois_result, str):
                try:
                    data = json.loads(whois_result)
                except json.JSONDecodeError:
                    return None
            elif isinstance(whois_result, dict):
                data = whois_result
            else:
                return None
            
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
            
            if not creation_date:
                return None
            
            # Calculate age in days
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
                return None
            
        except Exception as e:
            logger.debug(f"WHOIS lookup error: {e}")
            return None
    
    def _get_geoip_data(self, ip: str) -> Dict:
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
        """TLS/Certificate check usando stdlib ssl + socket"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    
                    if not cert:
                        return {'valid': False, 'issuer': None, 'expired': False}
                    
                    # Estrai issuer
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    issuer_name = issuer.get('organizationName') or issuer.get('commonName')
                    
                    # Check scadenza
                    not_after = cert.get('notAfter')
                    expired = False
                    if not_after:
                        try:
                            exp_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                            expired = exp_date < datetime.now()
                        except:
                            pass
                    
                    return {
                        'valid': True,
                        'issuer': issuer_name,
                        'expired': expired
                    }
                    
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
