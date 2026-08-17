#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🔗 PHISHING TI CORRELATOR - FASE 5
═══════════════════════════════════════════════════════════════
Correla phishing analysis con Threat Intelligence e campagne esistenti.
Riutilizza moduli threat_tracking/ per zero duplicazione.

API usate:
• InfrastructureMapper - mappatura IP/ASN
• CampaignTracker - campagne esistenti
• ti_urlhaus_host() - URLhaus feed
• ti_pulsedive() - Pulsedive feed
• check_virustotal() - VirusTotal (se disponibile)
• ti_cache.db - feed TI cached (emergingthreats, spamhaus)
═══════════════════════════════════════════════════════════════
"""

import json
import sqlite3
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("phishing_ti_correlator")


class PhishingTICorrelator:
    """Correla phishing con TI e campagne esistenti"""
    
    def __init__(self):
        self.ti_cache_db = Path('/opt/nanobot/data/ti_cache.db')
        self.threat_tracking_db = Path('/opt/nanobot/data/threat_tracking.db')
    
    def correlate(self, domain: str, ip: Optional[str] = None) -> Dict:
        """
        Esegue correlazione completa TI per phishing.
        
        Returns:
            Dict con correlazioni trovate:
            - ti_hits: numero feed che segnalano IP/dominio
            - ti_sources: lista fonti TI
            - campaign_matches: campagne correlate
            - threat_actors: attori associati
            - score_addition: punti da aggiungere
            - factors: lista fattori
        """
        result = {
            'ti_hits': 0,
            'ti_sources': [],
            'campaign_matches': [],
            'threat_actors': [],
            'infrastructure': None,
            'score_addition': 0,
            'factors': []
        }
        
        if not domain and not ip:
            return result
        
        # 1. Check TI feeds (ti_cache.db + API esterne)
        ti_data = self._check_ti_feeds(domain, ip)
        if ti_data['hits'] > 0:
            result['ti_hits'] = ti_data['hits']
            result['ti_sources'] = ti_data['sources']
            result['score_addition'] += min(ti_data['hits'] * 5, 20)  # Max +20 punti
            result['factors'].append(f"🚨 Presente in {ti_data['hits']} feed TI: {', '.join(ti_data['sources'][:3])}")
        
        # 2. Correlazione campagne (se IP disponibile)
        if ip:
            campaign_data = self._check_campaign_correlation(ip)
            if campaign_data['campaigns']:
                result['campaign_matches'] = campaign_data['campaigns']
                result['threat_actors'] = campaign_data.get('actors', [])
                result['infrastructure'] = campaign_data.get('infrastructure')
                
                # Punti per correlazione campagna
                result['score_addition'] += 10
                campaign_names = [c['name'] for c in campaign_data['campaigns'][:2]]
                result['factors'].append(f"🎯 IP usato in campagne: {', '.join(campaign_names)}")
                
                if campaign_data.get('actors'):
                    actor_names = [a['name'] for a in campaign_data['actors'][:2]]
                    result['factors'].append(f"👤 Threat actors: {', '.join(actor_names)}")
        
        return result
    
    def _check_ti_feeds(self, domain: str, ip: Optional[str] = None) -> Dict:
        """Check TI feeds (cache + API esterne)"""
        hits = 0
        sources = []
        
        # 1. Check ti_cache.db (feed cached)
        try:
            if self.ti_cache_db.exists():
                conn = sqlite3.connect(self.ti_cache_db)
                c = conn.cursor()
                
                # Check IP in emergingthreats
                if ip:
                    c.execute("SELECT data FROM ti_cache WHERE cache_key = 'emergingthreats'")
                    row = c.fetchone()
                    if row:
                        data = json.loads(row[0])
                        if ip in data.get('ips', []):
                            hits += 1
                            sources.append('emergingthreats')
                    
                    # Check IP in spamhaus_drop
                    c.execute("SELECT data FROM ti_cache WHERE cache_key = 'spamhaus_drop'")
                    row = c.fetchone()
                    if row:
                        data = json.loads(row[0])
                        networks = data.get('networks', [])
                        # Check se IP è in una delle reti CIDR
                        for network in networks:
                            if self._ip_in_network(ip, network):
                                hits += 1
                                sources.append('spamhaus_drop')
                                break
                
                conn.close()
        except Exception as e:
            logger.debug(f"TI cache error: {e}")
        
        # 2. Check URLhaus (API esterna)
        try:
            from modules.intel_urlhaus import ti_urlhaus_host
            urlhaus_data = ti_urlhaus_host(domain)
            if urlhaus_data.get('matches'):
                hits += 1
                sources.append('urlhaus')
        except Exception as e:
            logger.debug(f"URLhaus error: {e}")
        
        # 3. Check Pulsedive (API esterna)
        try:
            from modules.intel_pulsedive import ti_pulsedive
            pulsedive_data = ti_pulsedive(domain)
            if pulsedive_data.get('risk') in ['high', 'critical']:
                hits += 1
                sources.append('pulsedive')
        except Exception as e:
            logger.debug(f"Pulsedive error: {e}")
        
        # 4. Check blocklist.de (se IP disponibile)
        if ip:
            try:
                from modules.intel_advanced import check_blocklist_de
                bl_data = check_blocklist_de(ip)
                if bl_data.get('listed'):
                    hits += 1
                    sources.append('blocklist.de')
            except Exception as e:
                logger.debug(f"Blocklist.de error: {e}")
        
        # 5. Check Tor exit nodes
        if ip:
            try:
                from modules.intel_advanced import check_torproject
                tor_data = check_torproject(ip)
                if tor_data.get('is_exit_node'):
                    hits += 1
                    sources.append('tor_exit_node')
            except Exception as e:
                logger.debug(f"Tor check error: {e}")
        
        return {'hits': hits, 'sources': sources}
    
    def _check_campaign_correlation(self, ip: str) -> Dict:
        """Check se IP è usato in campagne esistenti"""
        try:
            if not self.threat_tracking_db.exists():
                return {'campaigns': [], 'actors': [], 'infrastructure': None}
            
            conn = sqlite3.connect(self.threat_tracking_db)
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            
            # 1. Check campaign_infrastructure
            c.execute("""
                SELECT ci.campaign_id, c.name as campaign_name, c.status
                FROM campaign_infrastructure ci
                JOIN campaigns c ON ci.campaign_id = c.id
                WHERE ci.ip = ?
                LIMIT 5
            """, (ip,))
            
            campaigns = []
            campaign_ids = []
            for row in c.fetchall():
                campaigns.append({
                    'id': row['campaign_id'],
                    'name': row['campaign_name'],
                    'status': row['status']
                })
                campaign_ids.append(row['campaign_id'])
            
            # 2. Get threat actors associati
            actors = []
            if campaign_ids:
                placeholders = ','.join('?' * len(campaign_ids))
                c.execute(f"""
                    SELECT DISTINCT ta.id, ta.name, ta.classification
                    FROM campaign_actor_links cal
                    JOIN threat_actors ta ON cal.actor_id = ta.id
                    WHERE cal.campaign_id IN ({placeholders})
                    LIMIT 5
                """, campaign_ids)
                
                for row in c.fetchall():
                    actors.append({
                        'id': row['id'],
                        'name': row['name'],
                        'classification': row['classification']
                    })
            
            # 3. Get infrastructure details
            infrastructure = None
            c.execute("""
                SELECT asn, provider, country, first_seen, last_seen
                FROM infrastructure
                WHERE ip = ?
            """, (ip,))
            row = c.fetchone()
            if row:
                infrastructure = {
                    'asn': row['asn'],
                    'provider': row['provider'],
                    'country': row['country'],
                    'first_seen': row['first_seen'],
                    'last_seen': row['last_seen']
                }
            
            conn.close()
            
            return {
                'campaigns': campaigns,
                'actors': actors,
                'infrastructure': infrastructure
            }
            
        except Exception as e:
            logger.debug(f"Campaign correlation error: {e}")
            return {'campaigns': [], 'actors': [], 'infrastructure': None}
    
    def _ip_in_network(self, ip: str, network: str) -> bool:
        """Check se IP è in una rete CIDR"""
        try:
            import ipaddress
            return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
        except:
            return False


# Singleton
_correlator_instance = None

def get_ti_correlator() -> PhishingTICorrelator:
    global _correlator_instance
    if _correlator_instance is None:
        _correlator_instance = PhishingTICorrelator()
    return _correlator_instance
