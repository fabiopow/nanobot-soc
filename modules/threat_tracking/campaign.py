"""
Campaign Detector - Implementazione completa
Integra detect_campaigns_v2 con Threat Tracking
"""
from .campaign_tracker import CampaignTracker


class CampaignDetector:
    """
    Rileva e traccia campagne coordinate:
    - IOC clustering
    - TTP similarity
    - Temporal correlation
    - Infrastructure overlap
    """
    
    def __init__(self, db_path="/opt/nanobot/data/threat_tracking.db"):
        self.db_path = db_path
        self.tracker = CampaignTracker(db_path)
    
    def detect_campaign(self, hours: int = 24) -> list:
        """
        Esegue detect_campaigns_v2 e processa risultati
        
        Returns:
            lista di campaign_id processati
        """
        try:
            # Importa motore campagne esistente
            from modules.threat_hunting import detect_campaigns_v2
            
            # Esegui detection
            result = detect_campaigns_v2()
            
            if not result or not isinstance(result, dict):
                return []
            
            processed_campaigns = []
            
            # Processa cluster logici
            clusters = result.get("clusters", [])
            for cluster in clusters:
                campaign_id = self._process_cluster(cluster)
                if campaign_id:
                    processed_campaigns.append(campaign_id)
            
            # Processa cluster comportamentali
            behavioral = result.get("behavioral", [])
            for cluster in behavioral:
                campaign_id = self._process_cluster(cluster)
                if campaign_id:
                    processed_campaigns.append(campaign_id)
            
            return processed_campaigns
            
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(f"[CampaignDetector] Error: {e}")
            return []
    
    def _process_cluster(self, cluster: dict) -> str:
        """Processa un cluster e lo salva come campagna"""
        try:
            # Estrai dati cluster
            campaign_data = {
                "family": cluster.get("family", "Unknown"),
                "members": cluster.get("members", []),
                "fingerprints": cluster.get("fingerprints", []),
                "ips": cluster.get("ips", [])
            }
            
            # Processa attraverso CampaignTracker
            campaign_id = self.tracker.process_campaign(campaign_data)
            return campaign_id
            
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(f"[CampaignDetector] Error processing cluster: {e}")
            return None
    
    def get_campaign(self, campaign_id: str):
        """Recupera dettagli campagna"""
        return self.tracker.get_campaign_details(campaign_id)
    
    def get_all_campaigns(self, limit: int = 50):
        """Recupera tutte le campagne"""
        return self.tracker.get_all_campaigns(limit)
    
    def get_campaigns_by_actor(self, actor_id: str):
        """Recupera campagne per attore"""
        return self.tracker.get_campaigns_by_actor(actor_id)
    
    def detect_families(self):
        """Rileva campaign families"""
        return self.tracker.detect_campaign_families()
    
    def close(self):
        self.tracker.close()
