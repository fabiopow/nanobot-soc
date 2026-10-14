"""
Campaign Tracker - Integra Campaign Detection con Threat Tracking
Collega campagne a threat actors, infrastrutture, e sessioni
"""
import sqlite3
import json
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from collections import defaultdict


class CampaignTracker:
    """
    Integra Campaign Detection Engine con Threat Tracking Module:
    - Collega campagne a threat actors
    - Traccia infrastrutture per campagna
    - Rileva "campaign families"
    - Correla campagne attraverso attori e infrastrutture
    """
    
    def __init__(self, db_path="/opt/nanobot/data/threat_tracking.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
    
    def process_campaign(self, campaign_data: Dict) -> str:
        """
        Processa una campagna rilevata da detect_campaigns_v2
        e la collega a threat actors e infrastrutture
        
        Args:
            campaign_data: output da detect_campaigns_v2 con clusters
        
        Returns:
            campaign_id della campagna processata
        """
        # Estrai dati campagna
        campaign_id = self._generate_campaign_id(campaign_data)
        
        # Salva/aggiorna campagna
        self._save_campaign(campaign_id, campaign_data)
        
        # Processa membri (IPs) della campagna
        self._process_campaign_members(campaign_id, campaign_data)
        
        # Processa infrastrutture
        self._process_campaign_infrastructure(campaign_id, campaign_data)
        
        # Collega a threat actors
        self._link_campaign_to_actors(campaign_id, campaign_data)
        
        # ═══ HOOK ALERTING: notifica nuova campagna ═══
        try:
            import logging
            _logger = logging.getLogger(__name__)
            _logger.info(f"[CampaignTracker] Hook alerting chiamato per {campaign_id}")
            
            # Recupera dati salvati dal DB (risk_score già calcolato)
            cur = self.conn.cursor()
            cur.execute("""
                SELECT family, risk_score, cluster_type, ioc_count 
                FROM campaigns WHERE campaign_id = ?
            """, (campaign_id,))
            db_data = cur.fetchone()
            
            if db_data:
                from .threat_tracking_alerts import alert_new_campaign
                alert_data = {
                    "family": db_data["family"],
                    "cluster_type": db_data["cluster_type"],
                    "risk_score": db_data["risk_score"],
                    "ioc_count": db_data["ioc_count"]
                }
                _logger.info(f"[CampaignTracker] Invio alert: risk_score={alert_data['risk_score']}")
                result = alert_new_campaign(campaign_id, alert_data)
                _logger.info(f"[CampaignTracker] Alert result: {result}")
            else:
                _logger.warning(f"[CampaignTracker] Campagna {campaign_id} non trovata nel DB")
                
        except Exception as e:
            import logging
            import traceback
            logging.getLogger(__name__).error(f"[CampaignTracker] Hook alert ERROR: {e}")
            logging.getLogger(__name__).error(traceback.format_exc())

        return campaign_id
    
    def _generate_campaign_id(self, campaign_data: Dict) -> str:
        """Genera ID univoco per campagna basato su family + fingerprint"""
        family = campaign_data.get("family", "unknown")
        members = campaign_data.get("members", [])
        
        # Crea hash basato su family e primi 3 membri
        key_data = f"{family}|{'|'.join(sorted(members[:3]))}"
        hash_val = hashlib.md5(key_data.encode()).hexdigest()[:12]
        
        return f"campaign_{hash_val}"
    
    def _save_campaign(self, campaign_id: str, campaign_data: Dict):
        """Salva/aggiorna campagna in DB"""
        cur = self.conn.cursor()
        
        # Estrai dati
        family = campaign_data.get("family", "Unknown")
        members = campaign_data.get("members", [])
        fingerprints = campaign_data.get("fingerprints", [])
        ips = campaign_data.get("ips", [])
        
        # Calcola metadata
        risk_score = self._calculate_risk_score(campaign_data)
        cluster_type = self._detect_cluster_type(family)
        
        # Estrai infrastrutture da fingerprints (JA3)
        infrastructure_asns = json.dumps(self._extract_asns(campaign_data))
        infrastructure_providers = json.dumps(self._extract_providers(campaign_data))
        
        # Check se esiste
        cur.execute("SELECT campaign_id FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        exists = cur.fetchone()
        
        if exists:
            # Aggiorna
            cur.execute("""
                UPDATE campaigns 
                SET last_seen = CURRENT_TIMESTAMP,
                    ioc_count = ioc_count + ?,
                    risk_score = MAX(risk_score, ?)
                WHERE campaign_id = ?
            """, (len(members), risk_score, campaign_id))
        else:
            # Crea nuova
            cur.execute("""
                INSERT INTO campaigns
                (campaign_id, name, family, description, start_date, end_date, last_seen,
                 status, risk_score, cluster_type, infrastructure_asns, 
                 infrastructure_providers, ioc_count, created_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
                        'ACTIVE', ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """, (
                campaign_id, family, family, 
                f"Campaign with {len(members)} members, {len(fingerprints)} fingerprints",
                risk_score, cluster_type, infrastructure_asns,
                infrastructure_providers, len(ips)
            ))
        
        self.conn.commit()
    
    def _calculate_risk_score(self, campaign_data: Dict) -> float:
        """Calcola risk score basato su family e members"""
        family = campaign_data.get("family", "").lower()
        members_count = len(campaign_data.get("members", []))
        
        score = 50.0  # Base score
        
        # Boost per keywords ad alto rischio
        high_risk_keywords = ["botnet", "malware", "c2", "apt", "scanner", "bruteforce"]
        for keyword in high_risk_keywords:
            if keyword in family:
                score += 15.0
        
        # Boost per volume
        score += min(20.0, members_count * 2.0)
        
        return min(100.0, score)
    
    def _detect_cluster_type(self, family: str) -> str:
        """Determina tipo cluster basato su family"""
        family_lower = family.lower()
        
        if "botnet" in family_lower:
            return "BOTNET"
        elif "scanner" in family_lower or "recon" in family_lower:
            return "SCANNER"
        elif "bruteforce" in family_lower:
            return "BRUTEFORCE"
        elif "c2" in family_lower or "command" in family_lower:
            return "C2"
        elif "apt" in family_lower:
            return "APT"
        else:
            return "UNKNOWN"
    
    def _extract_asns(self, campaign_data: Dict) -> List[str]:
        """Estrai ASN dagli IP della campagna"""
        ips = campaign_data.get("ips", [])
        asns = set()
        
        for ip in ips[:10]:  # Limita a 10 IP per performance
            try:
                from modules.correlation_engine import enrich_ip_with_geoip
                geo = enrich_ip_with_geoip(ip)
                if geo and geo.get("asn"):
                    asns.add(geo["asn"])
            except:
                continue
        
        return list(asns)[:5]  # Max 5 ASN
    
    def _extract_providers(self, campaign_data: Dict) -> List[str]:
        """Estrai provider dagli IP della campagna"""
        ips = campaign_data.get("ips", [])
        providers = set()
        
        for ip in ips[:10]:
            try:
                from modules.correlation_engine import enrich_ip_with_geoip
                geo = enrich_ip_with_geoip(ip)
                if geo and geo.get("isp"):
                    providers.add(geo["isp"])
            except:
                continue
        
        return list(providers)[:5]
    
    def _process_campaign_members(self, campaign_id: str, campaign_data: Dict):
        """Processa membri (IPs) della campagna"""
        ips = campaign_data.get("ips", [])
        cur = self.conn.cursor()
        
        for ip in ips:
            # Salva come IOC
            ioc_id = f"ioc_{campaign_id}_{ip.replace('.', '_')}"
            cur.execute("""
                INSERT OR REPLACE INTO campaign_iocs
                (ioc_id, campaign_id, ioc_type, ioc_value, first_seen, last_seen, confidence, source)
                VALUES (?, ?, 'ip', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0.8, 'detect_campaigns_v2')
            """, (ioc_id, campaign_id, ip))
        
        self.conn.commit()
    
    def _process_campaign_infrastructure(self, campaign_id: str, campaign_data: Dict):
        """Processa infrastrutture della campagna"""
        ips = campaign_data.get("ips", [])
        cur = self.conn.cursor()
        
        for ip in ips:
            try:
                from modules.correlation_engine import enrich_ip_with_geoip
                geo = enrich_ip_with_geoip(ip)
                
                asn = geo.get("asn", "UNKNOWN") if geo else "UNKNOWN"
                provider = geo.get("isp", "Unknown Provider") if geo else "Unknown Provider"
                country = geo.get("country", "Unknown") if geo else "Unknown"
                
                # Check se esiste già
                cur.execute("""
                    SELECT infra_id, occurrence_count 
                    FROM campaign_infrastructure 
                    WHERE campaign_id = ? AND ip = ?
                """, (campaign_id, ip))
                
                result = cur.fetchone()
                
                if result:
                    # Aggiorna count
                    cur.execute("""
                        UPDATE campaign_infrastructure
                        SET occurrence_count = occurrence_count + 1,
                            last_seen = CURRENT_TIMESTAMP
                        WHERE infra_id = ?
                    """, (result["infra_id"],))
                else:
                    # Crea nuovo
                    cur.execute("""
                        INSERT INTO campaign_infrastructure
                        (campaign_id, ip, asn, provider, country, first_seen, last_seen, occurrence_count)
                        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1)
                    """, (campaign_id, ip, asn, provider, country))
                
            except Exception as e:
                # Log error ma continua
                pass
        
        self.conn.commit()
    

        # ═══ HOOK ALERTING: verifica infrastruttura condivisa ═══
        try:
            from .threat_tracking_alerts import alert_shared_infrastructure
            cur = self.conn.cursor()
            cur.execute("""
                SELECT asn, GROUP_CONCAT(DISTINCT campaign_id) as campaigns
                FROM campaign_infrastructure
                WHERE campaign_id = ? AND asn != 'UNKNOWN' AND asn != 'N/A'
                GROUP BY asn
            """, (campaign_id,))
            
            for row in cur.fetchall():
                campaign_ids = row['campaigns'].split(',')
                if len(campaign_ids) >= 2:
                    # Recupera info campagne
                    campaigns_info = []
                    for cid in campaign_ids[:5]:
                        cur.execute("SELECT * FROM campaigns WHERE campaign_id = ?", (cid,))
                        c = cur.fetchone()
                        if c:
                            campaigns_info.append(dict(c))
                    
                    alert_shared_infrastructure(row['asn'], campaign_ids, campaigns_info)
        except Exception as e:
            import logging
            logging.getLogger(__name__).debug(f"[CampaignTracker] Infra hook skipped: {e}")

    def _link_campaign_to_actors(self, campaign_id: str, campaign_data: Dict):
        """Collega campagna a threat actors esistenti"""
        ips = campaign_data.get("ips", [])
        cur = self.conn.cursor()
        
        # Trova threat actors che hanno attaccato questi IP
        for ip in ips:
            cur.execute("""
                SELECT DISTINCT actor_id 
                FROM attack_sessions 
                WHERE source_ip = ?
            """, (ip,))
            
            actors = cur.fetchall()
            
            for actor_row in actors:
                actor_id = actor_row["actor_id"]
                
                # Check se link esiste già
                cur.execute("""
                    SELECT link_id FROM campaign_actor_links 
                    WHERE campaign_id = ? AND actor_id = ?
                """, (campaign_id, actor_id))
                
                if not cur.fetchone():
                    # Crea nuovo link
                    cur.execute("""
                        INSERT INTO campaign_actor_links
                        (campaign_id, actor_id, correlation_score, first_linked, last_linked)
                        VALUES (?, ?, 0.7, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                    """, (campaign_id, actor_id))
                else:
                    # Aggiorna timestamp
                    cur.execute("""
                        UPDATE campaign_actor_links
                        SET last_linked = CURRENT_TIMESTAMP
                        WHERE campaign_id = ? AND actor_id = ?
                    """, (campaign_id, actor_id))
        
        self.conn.commit()
    
    def get_campaign_details(self, campaign_id: str) -> Optional[Dict]:
        """Recupera dettagli completi campagna"""
        cur = self.conn.cursor()
        
        # Dati campagna
        cur.execute("SELECT * FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        campaign = cur.fetchone()
        if not campaign:
            return None
        
        # IOCs
        cur.execute("""
            SELECT * FROM campaign_iocs 
            WHERE campaign_id = ? 
            ORDER BY last_seen DESC
        """, (campaign_id,))
        iocs = [dict(row) for row in cur.fetchall()]
        
        # Infrastrutture
        cur.execute("""
            SELECT * FROM campaign_infrastructure 
            WHERE campaign_id = ? 
            ORDER BY occurrence_count DESC
        """, (campaign_id,))
        infrastructure = [dict(row) for row in cur.fetchall()]
        
        # Attori collegati
        cur.execute("""
            SELECT a.*, cal.correlation_score 
            FROM campaign_actor_links cal
            JOIN threat_actors a ON cal.actor_id = a.actor_id
            WHERE cal.campaign_id = ?
            ORDER BY cal.correlation_score DESC
        """, (campaign_id,))
        actors = [dict(row) for row in cur.fetchall()]
        
        return {
            "campaign": dict(campaign),
            "iocs": iocs,
            "infrastructure": infrastructure,
            "actors": actors
        }
    
    def get_all_campaigns(self, limit: int = 50, status: str = None) -> List[Dict]:
        """Recupera tutte le campagne"""
        cur = self.conn.cursor()
        
        if status:
            cur.execute("""
                SELECT * FROM campaigns 
                WHERE status = ?
                ORDER BY last_seen DESC 
                LIMIT ?
            """, (status, limit))
        else:
            cur.execute("""
                SELECT * FROM campaigns 
                ORDER BY last_seen DESC 
                LIMIT ?
            """, (limit,))
        
        return [dict(row) for row in cur.fetchall()]
    
    def get_campaigns_by_actor(self, actor_id: str) -> List[Dict]:
        """Recupera campagne associate a un attore"""
        cur = self.conn.cursor()
        
        cur.execute("""
            SELECT c.*, cal.correlation_score 
            FROM campaign_actor_links cal
            JOIN campaigns c ON cal.campaign_id = c.campaign_id
            WHERE cal.actor_id = ?
            ORDER BY c.last_seen DESC
        """, (actor_id,))
        
        return [dict(row) for row in cur.fetchall()]
    
    def get_campaigns_by_asn(self, asn: str) -> List[Dict]:
        """Recupera campagne che usano un ASN specifico"""
        cur = self.conn.cursor()
        
        cur.execute("""
            SELECT DISTINCT c.* 
            FROM campaigns c
            JOIN campaign_infrastructure ci ON c.campaign_id = ci.campaign_id
            WHERE ci.asn = ?
            ORDER BY c.last_seen DESC
        """, (asn,))
        
        return [dict(row) for row in cur.fetchall()]
    
    def detect_campaign_families(self) -> List[Dict]:
        """Rileva 'campaign families' (campagne con stessa infrastruttura)"""
        cur = self.conn.cursor()
        
        # Trova ASN usati da multiple campagne
        cur.execute("""
            SELECT asn, COUNT(DISTINCT campaign_id) as campaign_count
            FROM campaign_infrastructure
            WHERE asn != 'UNKNOWN'
            GROUP BY asn
            HAVING campaign_count > 1
            ORDER BY campaign_count DESC
        """)
        
        families = []
        for row in cur.fetchall():
            asn = row["asn"]
            count = row["campaign_count"]
            
            # Recupera campagne per questo ASN
            campaigns = self.get_campaigns_by_asn(asn)
            
            families.append({
                "asn": asn,
                "campaign_count": count,
                "campaigns": campaigns[:5]  # Max 5 campagne
            })
        
        return families
    
    def close(self):
        self.conn.close()