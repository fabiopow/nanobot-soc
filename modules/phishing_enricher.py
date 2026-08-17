#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🎣 PHISHING ENRICHER - Orchestratore FASE 3
═══════════════════════════════════════════════════════════════
Riutilizza moduli esistenti per enrichment avanzato:
• WHOIS (domain age, registrar) → whois_engine.py
• GeoIP (country mismatch) → correlation_engine.py
• ASN Risk (ISP sospetto) → net_utils.py
• TLS/Certificates → intel_crtsh.py
• TI Correlation → ti_cache.db

NESSUNA duplicazione di codice. Solo orchestrazione.
═══════════════════════════════════════════════════════════════
"""

import socket
import sqlite3
import logging
import time
from typing import Dict, Optional
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger("phishing_enricher")

# Cache in memoria per evitare query ripetute (5 min TTL)
_ENRICH_CACHE = {}
_CACHE_TTL = 300  # 5 minuti


def _cache_get(key: str) -> Optional[Dict]:
    """Cache get con TTL"""
    if key in _ENRICH_CACHE:
        ts, data = _ENRICH_CACHE[key]
        if time.time() - ts < _CACHE_TTL:
            return data
    return None


def _cache_set(key: str, data: Dict):
    """Cache set"""
    _ENRICH_CACHE[key] = (time.time(), data)


class PhishingEnricher:
    """Orchestratore enrichment per analisi phishing"""
    
    def __init__(self):
        self.ti_cache_db = Path('/opt/nanobot/data/ti_cache.db')
    
    def enrich(self, domain: str, ip: Optional[str] = None) -> Dict:
        """
        Esegue enrichment completo su dominio/IP.
        Ritorna dict con tutti i fattori di rischio.
        """
        if not domain:
            return {}
        
        cache_key = f"{domain}_{ip}"
        cached = _cache_get(cache_key)
        if cached:
            return cached
        
        result = {
            'domain_age_days': None,
            'registrar': None,
            'domain_is_young': False,
            'geo_country': None,
            'geo_asn': None,
            'asn_risk': 'unknown',
            'tls_valid': None,
            'tls_issuer': None,
            'ti_hits': 0,
            'ti_sources': [],
            'factors': [],
            'score_addition': 0
        }
        
        # 1. WHOIS - Domain age e registrar
        try:
            whois_data = self._get_whois_data(domain)
            if whois_data:
                result['domain_age_days'] = whois_data.get('age_days')
                result['registrar'] = whois_data.get('registrar')
                
                # Dominio disponibile (non registrato) = segnale forte phishing
                if whois_data.get('available') is True:
                    result['factors'].append(whois_data.get('factor', 'Dominio non registrato'))
                    result['score_addition'] += whois_data.get('score_addition', 8)
                elif whois_data.get('age_days') is not None:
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
                    result['geo_asn'] = geo_data.get('asn')
            except Exception as e:
                logger.debug(f"GeoIP enrichment error: {e}")
        
        # 3. ASN Risk Classification
        if ip:
            try:
                asn_risk = self._get_asn_risk(ip)
                result['asn_risk'] = asn_risk
                
                if asn_risk == 'high':
                    result['factors'].append('ASN ad alto rischio')
                    result['score_addition'] += 10
                elif asn_risk == 'medium':
                    result['factors'].append('ASN a rischio medio')
                    result['score_addition'] += 5
            except Exception as e:
                logger.debug(f"ASN enrichment error: {e}")
        
        # 4. TLS/Certificate check
        try:
            tls_data = self._get_tls_data(domain)
            if tls_data:
                result['tls_valid'] = tls_data.get('valid')
                result['tls_issuer'] = tls_data.get('issuer')
                
                if tls_data.get('expired'):
                    result['factors'].append('⚠️ Certificato TLS scaduto')
                    result['score_addition'] += 5
                elif not tls_data.get('valid'):
                    result['factors'].append('⚠️ Nessun HTTPS valido (sito non sicuro)')
                    result['score_addition'] += 5
                elif tls_data.get('valid') and tls_data.get('issuer'):
                    result['factors'].append(f"✅ TLS valido (issuer: {tls_data['issuer'][:30]})")
        except Exception as e:
            logger.debug(f"TLS enrichment error: {e}")
        
        # 5. TI Correlation
        try:
            ti_data = self._get_ti_correlation(domain, ip)
            result['ti_hits'] = ti_data.get('hits', 0)
            result['ti_sources'] = ti_data.get('sources', [])
            
            if result['ti_hits'] > 0:
                result['factors'].append(f"Presente in {result['ti_hits']} feed TI")
                result['score_addition'] += min(result['ti_hits'] * 5, 15)
        except Exception as e:
            logger.debug(f"TI enrichment error: {e}")
        
        # Cache result
        _cache_set(cache_key, result)
        
        logger.info(f"[PHISHING-ENRICHER] {domain}: score_addition={result['score_addition']}, factors={len(result['factors'])}")
        
        return result
    
    def _get_whois_data(self, domain: str) -> Dict:
        """WHOIS lookup usando whois_engine.py esistente"""
        try:
            from modules.whois_engine import lookup_whois
            
            whois_result = lookup_whois(domain)
            
            if not whois_result or 'error' in str(whois_result).lower():
                return None
            
            # Estrai data creazione
            creation_date = None
            registrar = None
            
            if isinstance(whois_result, dict):
                creation_date = whois_result.get('creation_date') or whois_result.get('created')
                registrar = whois_result.get('registrar')
            elif isinstance(whois_result, str):
                # Parse testuale
                for line in whois_result.split('\n'):
                    if 'Creation Date:' in line or 'created:' in line:
                        try:
                            date_str = line.split(':', 1)[1].strip()
                            creation_date = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                        except:
                            pass
                    elif 'Registrar:' in line:
                        registrar = line.split(':', 1)[1].strip()
            
            if not creation_date:
                return None
            
            # Calcola età dominio
            if isinstance(creation_date, str):
                try:
                    creation_date = datetime.fromisoformat(creation_date.replace('Z', '+00:00'))
                except:
                    return None
            
            age_days = (datetime.now(creation_date.tzinfo) - creation_date).days
            
            return {
                'age_days': age_days,
                'registrar': registrar,
                'creation_date': creation_date.isoformat()
            }
            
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
            import ssl
            
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((domain, 443), timeout=5) as sock:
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
                        'expired': expired,
                        'not_after': not_after
                    }
                    
        except (socket.timeout, ConnectionRefusedError, OSError):
            return {'valid': False, 'issuer': None, 'expired': False}
        except Exception as e:
            logger.debug(f"TLS check error: {e}")
            return None
    
    def _get_ti_correlation(self, domain: str, ip: Optional[str]) -> Dict:
        """TI correlation usando ti_cache.db esistente"""
        try:
            if not self.ti_cache_db.exists():
                return {'hits': 0, 'sources': []}
            
            conn = sqlite3.connect(self.ti_cache_db)
            c = conn.cursor()
            
            hits = 0
            sources = []
            
            # Check dominio
            c.execute("SELECT COUNT(*) FROM ti_cache WHERE indicator = ? AND type = 'domain'", (domain,))
            domain_hits = c.fetchone()[0]
            if domain_hits > 0:
                hits += domain_hits
                sources.append('domain_blacklist')
            
            # Check IP
            if ip:
                c.execute("SELECT COUNT(*) FROM ti_cache WHERE indicator = ? AND type = 'ip'", (ip,))
                ip_hits = c.fetchone()[0]
                if ip_hits > 0:
                    hits += ip_hits
                    sources.append('ip_blacklist')
            
            conn.close()
            
            return {'hits': hits, 'sources': sources}
            
        except Exception as e:
            logger.debug(f"TI correlation error: {e}")
            return {'hits': 0, 'sources': []}


# Singleton
_enricher_instance = None

def get_enricher() -> PhishingEnricher:
    global _enricher_instance
    if _enricher_instance is None:
        _enricher_instance = PhishingEnricher()
    return _enricher_instance
