"""
MISP API Client - FASE 27 (Step 3b) - Opzione B

Client REST API per istanza MISP esterna.
Disabilitato di default, pronto per futuro utilizzo.

Configurazione (quando disponibile):
    Crea file /opt/nanobot/config/misp.json con:
    {
        "misp_url": "https://your-misp-instance.com",
        "api_key": "your-api-key-here",
        "verify_ssl": true
    }

Utilizzo:
    from modules.intel_misp import MISPClient
    
    client = MISPClient()
    if client.is_configured():
        events = client.search_ioc("8.8.8.8", ioc_type="ip")
        print(events)

Consumo: ZERO RAM (solo richieste HTTP quando chiamato)
"""

import json
import logging
import time
from pathlib import Path
from typing import Dict, List, Optional
import httpx

logger = logging.getLogger(__name__)

CONFIG_PATH = "/opt/nanobot/config/misp.json"
CACHE_PATH = "/opt/nanobot/data/misp_cache.json"
CACHE_TTL = 3600  # 1 ora


class MISPClient:
    """Client per MISP REST API"""
    
    def __init__(self):
        self.config = self._load_config()
        self.session = None
        self._init_session()
    
    def _load_config(self) -> Dict:
        """Carica configurazione MISP"""
        try:
            with open(CONFIG_PATH, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.debug("[MISP] Config non trovato (disabilitato)")
            return {}
        except Exception as e:
            logger.error(f"[MISP] Errore config: {e}")
            return {}
    
    def _init_session(self):
        """Inizializza sessione HTTP"""
        if not self.is_configured():
            return
        
        self.session = httpx.Client(
            timeout=30.0,
            verify=self.config.get("verify_ssl", True),
            headers={
                "Authorization": self.config["api_key"],
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
        )
    
    def is_configured(self) -> bool:
        """Verifica se MISP è configurato"""
        return bool(self.config.get("misp_url") and self.config.get("api_key"))
    
    def _get_cache(self) -> Dict:
        """Carica cache da disco"""
        try:
            if Path(CACHE_PATH).exists():
                with open(CACHE_PATH, 'r') as f:
                    return json.load(f)
        except Exception:
            pass
        return {}
    
    def _set_cache(self, cache: Dict):
        """Salva cache su disco"""
        try:
            Path(CACHE_PATH).parent.mkdir(parents=True, exist_ok=True)
            with open(CACHE_PATH, 'w') as f:
                json.dump(cache, f, indent=2)
        except Exception as e:
            logger.warning(f"[MISP] Errore salvataggio cache: {e}")
    
    def _cached_get(self, cache_key: str) -> Optional[Dict]:
        """Recupera dato da cache se valido"""
        cache = self._get_cache()
        entry = cache.get(cache_key)
        
        if not entry:
            return None
        
        if time.time() - entry.get("ts", 0) > CACHE_TTL:
            return None
        
        return entry.get("data")
    
    def _cache_set(self, cache_key: str, data: Dict):
        """Salva dato in cache"""
        cache = self._get_cache()
        
        # Limita dimensione cache
        if len(cache) > 500:
            # Rimuovi voci più vecchie
            sorted_keys = sorted(cache.keys(), key=lambda k: cache[k].get("ts", 0))
            for old_key in sorted_keys[:100]:
                del cache[old_key]
        
        cache[cache_key] = {
            "ts": time.time(),
            "data": data
        }
        self._set_cache(cache)
    
    def search_ioc(self, value: str, ioc_type: str = None) -> List[Dict]:
        """
        Cerca IOC in MISP.
        
        Args:
            value: valore IOC (IP, domain, hash, URL)
            ioc_type: tipo IOC opzionale (ip, domain, url, hash_*)
        
        Returns:
            Lista eventi MISP contenenti l'IOC
        """
        if not self.is_configured():
            logger.debug("[MISP] Client non configurato, skip ricerca")
            return []
        
        # Cache key
        cache_key = f"search:{ioc_type}:{value}"
        cached = self._cached_get(cache_key)
        if cached:
            return cached
        
        try:
            # MISP REST API: /attributes/restSearch
            payload = {
                "returnFormat": "json",
                "value": value
            }
            
            if ioc_type:
                # Mappa nostri tipi -> MISP types
                type_map = {
                    "ip": ["ip-src", "ip-dst", "ip"],
                    "domain": ["domain", "hostname"],
                    "url": ["url"],
                    "hash_md5": ["md5"],
                    "hash_sha1": ["sha1"],
                    "hash_sha256": ["sha256"]
                }
                misp_types = type_map.get(ioc_type, [ioc_type])
                payload["type"] = misp_types
            
            response = self.session.post(
                f"{self.config['misp_url']}/attributes/restSearch",
                json=payload
            )
            response.raise_for_status()
            
            data = response.json()
            attributes = data.get("Attribute", [])
            
            # Raggruppa per evento
            events = {}
            for attr in attributes:
                event_id = attr.get("event_id")
                if event_id not in events:
                    events[event_id] = {
                        "event_id": event_id,
                        "event_info": attr.get("Event", {}).get("info", ""),
                        "attributes": []
                    }
                events[event_id]["attributes"].append({
                    "type": attr.get("type"),
                    "value": attr.get("value"),
                    "category": attr.get("category"),
                    "comment": attr.get("comment", "")
                })
            
            result = list(events.values())
            self._cache_set(cache_key, result)
            
            logger.info(f"[MISP] Ricerca {value}: {len(result)} eventi trovati")
            return result
        
        except httpx.HTTPStatusError as e:
            logger.error(f"[MISP] HTTP errore {e.response.status_code}: {e}")
            return []
        except Exception as e:
            logger.error(f"[MISP] Errore ricerca: {e}")
            return []
    
    def get_event(self, event_id: str) -> Optional[Dict]:
        """
        Recupera evento MISP completo.
        
        Args:
            event_id: ID evento MISP
        
        Returns:
            Evento completo o None
        """
        if not self.is_configured():
            return None
        
        cache_key = f"event:{event_id}"
        cached = self._cached_get(cache_key)
        if cached:
            return cached
        
        try:
            response = self.session.get(
                f"{self.config['misp_url']}/events/view/{event_id}"
            )
            response.raise_for_status()
            
            data = response.json()
            self._cache_set(cache_key, data)
            
            return data
        
        except Exception as e:
            logger.error(f"[MISP] Errore get_event {event_id}: {e}")
            return None
    
    def get_statistics(self) -> Dict:
        """
        Ritorna statistiche istanza MISP.
        
        Returns:
            Dict con stats (totale eventi, attributi, ecc.)
        """
        if not self.is_configured():
            return {"configured": False}
        
        try:
            response = self.session.get(
                f"{self.config['misp_url']}/servers/getVersion"
            )
            response.raise_for_status()
            
            version_data = response.json()
            
            return {
                "configured": True,
                "misp_url": self.config["misp_url"],
                "version": version_data.get("version", "unknown"),
                "cache_entries": len(self._get_cache())
            }
        
        except Exception as e:
            logger.error(f"[MISP] Errore statistics: {e}")
            return {
                "configured": True,
                "error": str(e)
            }


# Singleton
_misp_client = None

def get_misp_client() -> MISPClient:
    """Ritorna istanza singleton MISP client"""
    global _misp_client
    if _misp_client is None:
        _misp_client = MISPClient()
    return _misp_client


if __name__ == "__main__":
    # Test CLI
    print("🔐 MISP API Client - Test")
    print("=" * 60)
    
    client = get_misp_client()
    
    if client.is_configured():
        print("✅ MISP configurato")
        stats = client.get_statistics()
        print(f"   URL: {stats.get('misp_url')}")
        print(f"   Version: {stats.get('version')}")
        print(f"   Cache entries: {stats.get('cache_entries')}")
        
        # Test ricerca
        print("\n🔍 Test ricerca (8.8.8.8)...")
        results = client.search_ioc("8.8.8.8", "ip")
        print(f"   Eventi trovati: {len(results)}")
        if results:
            print(f"   Primo evento: {results[0]['event_info'][:60]}")
    else:
        print("ℹ️  MISP non configurato (disabilitato)")
        print("   Per abilitare crea /opt/nanobot/config/misp.json:")
        print("   {")
        print('     "misp_url": "https://your-misp.com",')
        print('     "api_key": "your-api-key",')
        print('     "verify_ssl": true')
        print("   }")
