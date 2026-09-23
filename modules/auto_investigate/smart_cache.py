"""
Smart Cache: evita esecuzioni duplicate di comandi sullo stesso target
"""
import time
import logging
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)


class SmartCache:
    """
    Cache in memoria per risultati comandi.
    Evita esecuzioni duplicate entro finestra temporale.
    """
    
    def __init__(self, ttl_minutes: int = 5):
        self.ttl_seconds = ttl_minutes * 60
        self.cache: Dict[str, Tuple[any, float]] = {}  # key -> (result, timestamp)
        
    def _make_key(self, cmd: str, target: str) -> str:
        """Genera chiave cache univoca"""
        return f"{cmd}:{target}"
        
    def get(self, cmd: str, target: str) -> Optional[str]:
        """
        Ritorna risultato cached se esiste e non è scaduto.
        Altrimenti ritorna None.
        """
        key = self._make_key(cmd, target)
        
        if key not in self.cache:
            return None
            
        result, timestamp = self.cache[key]
        
        # Verifica se è scaduto
        if time.time() - timestamp > self.ttl_seconds:
            del self.cache[key]
            return None
            
        logger.info(f"[SmartCache] HIT: {cmd} su {target} (cached)")
        return result
        
    def set(self, cmd: str, target: str, result: str):
        """Salva risultato in cache"""
        key = self._make_key(cmd, target)
        self.cache[key] = (result, time.time())
        
    def clear(self):
        """Pulisci tutta la cache"""
        self.cache.clear()
        logger.info("[SmartCache] Cache pulita")
        
    def stats(self) -> Dict:
        """Ritorna statistiche cache"""
        return {
            'entries': len(self.cache),
            'ttl_minutes': self.ttl_seconds / 60
        }


# Singleton globale
_smart_cache = None

def get_smart_cache() -> SmartCache:
    global _smart_cache
    if _smart_cache is None:
        _smart_cache = SmartCache(ttl_minutes=5)
    return _smart_cache
