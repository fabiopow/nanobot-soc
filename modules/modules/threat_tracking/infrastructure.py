"""
Infrastructure Mapper - Mappa infrastrutture avversarie (ASN, provider, subnets)
"""
import sqlite3
import json
from datetime import datetime
from typing import Dict, List, Optional


class InfrastructureMapper:
    """
    Mappa e correla infrastrutture di threat actors:
    - ASN grouping
    - Hosting provider tracking
    - Subnet analysis
    - Certificate transparency
    """
    
    def __init__(self, db_path="/opt/nanobot/data/threat_tracking.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
    
    def map_infrastructure(self, ip: str, actor_id: str, geo_data: Dict = None) -> Dict:
        """
        Mappa infrastruttura per un IP
        
        Args:
            ip: indirizzo IP
            actor_id: ID attore associato
            geo_data: dati GeoIP (opzionale, se None cerca in cache)
        
        Returns:
            dict con ASN, provider, country, subnet
        """
        if not geo_data:
            geo_data = self._get_geo_data(ip)
        
        infra_data = {
            "ip": ip,
            "asn": self._sanitize_value(geo_data.get("asn")),
            "asn_name": self._sanitize_value(geo_data.get("org")),
            "country": self._sanitize_value(geo_data.get("country")),
            "provider": self._sanitize_value(self._extract_provider(geo_data)),
            "subnet": self._extract_subnet(ip)
        }
        
        self._save_infrastructure(actor_id, infra_data)
        
        return infra_data
    
    def _get_geo_data(self, ip: str) -> Dict:
        """Recupera GeoIP data dal cache o da OSINT"""
        try:
            from modules.osint import osint_lookup
            result = osint_lookup(ip)
            return result.get("geoip", {}) or result
        except Exception:
            try:
                from modules.correlation_engine import enrich_ip_with_geoip
                return enrich_ip_with_geoip(ip)
            except Exception:
                return {}
    
    def _extract_provider(self, geo_data: Dict) -> str:
        """Estrae provider (cloud, hosting, ISP) da geo data"""
        org = (geo_data.get("org") or "").lower()
        
        cloud_keywords = {
            "aws": "AWS",
            "amazon": "AWS", 
            "azure": "Azure",
            "microsoft": "Azure",
            "google": "Google Cloud",
            "gcp": "Google Cloud",
            "cloudflare": "Cloudflare",
            "akamai": "Akamai",
            "digitalocean": "DigitalOcean",
            "linode": "Linode",
            "vultr": "Vultr",
            "hetzner": "Hetzner",
            "ovh": "OVH"
        }
        
        for keyword, provider in cloud_keywords.items():
            if keyword in org:
                return provider
        
        return geo_data.get("org") or "Unknown Provider"
    
    def _extract_subnet(self, ip: str) -> str:
        """Estrae subnet /24 da IP"""
        try:
            parts = ip.split(".")
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        except Exception:
            pass
        return "unknown"
    
    def _sanitize_value(self, value) -> str:
        """Converte qualsiasi valore in stringa safe per SQLite"""
        if value is None:
            return "UNKNOWN"
        if isinstance(value, dict):
            # Se è un dict, estrai valori principali
            return str(value.get("value") or value.get("name") or value.get("number") or str(value))
        if isinstance(value, (list, tuple)):
            return str(value[0]) if value else "UNKNOWN"
        return str(value)
    
    def _save_infrastructure(self, actor_id: str, infra_data: Dict):
        """Salva infrastruttura in DB"""
        cur = self.conn.cursor()
        
        cur.execute("""
            SELECT infra_id FROM infrastructure 
            WHERE actor_id = ? AND asn = ? AND subnet = ?
        """, (actor_id, infra_data["asn"], infra_data["subnet"]))
        
        result = cur.fetchone()
        
        if result:
            cur.execute("""
                UPDATE infrastructure 
                SET last_seen = CURRENT_TIMESTAMP,
                    ip_count = ip_count + 1
                WHERE infra_id = ?
            """, (result["infra_id"],))
        else:
            infra_id = f"infra_{infra_data['asn']}_{infra_data['subnet'].replace('/', '_').replace('.', '_')}"
            cur.execute("""
                INSERT INTO infrastructure
                (infra_id, actor_id, asn, asn_name, country, provider, subnet, 
                 first_seen, last_seen, ip_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1)
            """, (
                infra_id, actor_id, infra_data["asn"], infra_data["asn_name"],
                infra_data["country"], infra_data["provider"], infra_data["subnet"]
            ))
        
        self.conn.commit()
    
    def get_actor_infrastructure(self, actor_id: str) -> List[Dict]:
        """Recupera tutte le infrastrutture usate da un attore"""
        cur = self.conn.cursor()
        cur.execute("""
            SELECT * FROM infrastructure 
            WHERE actor_id = ?
            ORDER BY last_seen DESC
        """, (actor_id,))
        
        return [dict(row) for row in cur.fetchall()]
    
    def find_same_infrastructure(self, asn: str = None, provider: str = None) -> List[str]:
        """
        Trova altri attori che usano stessa infrastruttura
        
        Returns:
            lista di actor_id
        """
        cur = self.conn.cursor()
        
        if asn:
            cur.execute("""
                SELECT DISTINCT actor_id FROM infrastructure 
                WHERE asn = ?
            """, (asn,))
        elif provider:
            cur.execute("""
                SELECT DISTINCT actor_id FROM infrastructure 
                WHERE provider = ?
            """, (provider,))
        else:
            return []
        
        return [row["actor_id"] for row in cur.fetchall()]
    
    def close(self):
        self.conn.close()
