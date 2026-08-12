"""
Adaptive Timeout: calcola timeout dinamici basati sul carico del sistema
"""
import asyncio
import logging
import psutil
from typing import Optional

logger = logging.getLogger(__name__)


class AdaptiveTimeoutManager:
    """
    Gestisce timeout adattivi basati su:
    - Carico CPU
    - Memoria disponibile
    - Numero di task paralleli attivi
    """
    
    def __init__(self):
        self.active_tasks = 0
        self.history = []  # Storico per debug
        
    def _get_system_load(self) -> float:
        """Ritorna carico sistema 0.0-1.0"""
        try:
            cpu_percent = psutil.cpu_percent(interval=0.1)
            memory = psutil.virtual_memory().percent
            # Peso: 60% CPU, 40% memoria
            load = (cpu_percent / 100) * 0.6 + (memory / 100) * 0.4
            return min(load, 1.0)
        except Exception as e:
            logger.warning(f"[AdaptiveTimeout] Errore lettura carico: {e}")
            return 0.5  # Default: carico medio
            
    def _get_concurrency_factor(self) -> float:
        """Moltiplicatore basato su task paralleli attivi"""
        if self.active_tasks <= 2:
            return 1.0
        elif self.active_tasks <= 4:
            return 1.3
        else:
            return 1.5  # +50% timeout se molti task paralleli
            
    def calculate_timeout(self, base_timeout: int) -> int:
        """
        Calcola timeout adattivo.
        
        Args:
            base_timeout: timeout base configurato
            
        Returns:
            timeout adattivo (secondi)
        """
        from .config import (
            ENABLE_ADAPTIVE_TIMEOUT,
            TIMEOUT_MIN,
            TIMEOUT_MAX,
            TIMEOUT_BASE_MULTIPLIER
        )
        
        if not ENABLE_ADAPTIVE_TIMEOUT:
            return base_timeout
        
        try:
            # Carico sistema
            system_load = self._get_system_load()
            concurrency_factor = self._get_concurrency_factor()
            
            # Moltiplicatore adattivo
            # Se carico alto (>0.7), aumenta timeout fino a 2x
            # Se carico basso (<0.3), riduci timeout fino a 0.7x
            if system_load > 0.7:
                load_multiplier = 1.0 + (system_load - 0.7) * 3.3  # fino a 2x
            elif system_load < 0.3:
                load_multiplier = 0.7 + system_load  # 0.7x-1x
            else:
                load_multiplier = 1.0
            
            # Timeout finale
            adaptive_timeout = int(
                base_timeout * 
                TIMEOUT_BASE_MULTIPLIER * 
                load_multiplier * 
                concurrency_factor
            )
            
            # Limita a min/max
            adaptive_timeout = max(TIMEOUT_MIN, min(TIMEOUT_MAX, adaptive_timeout))
            
            # Log per debug
            logger.debug(
                f"[AdaptiveTimeout] {base_timeout}s → {adaptive_timeout}s "
                f"(load={system_load:.2f}, concurrency={self.active_tasks}, "
                f"multiplier={load_multiplier:.2f}x{concurrency_factor:.2f})"
            )
            
            # Salva in storico
            self.history.append({
                'base': base_timeout,
                'adaptive': adaptive_timeout,
                'load': system_load,
                'tasks': self.active_tasks
            })
            
            return adaptive_timeout
            
        except Exception as e:
            logger.warning(f"[AdaptiveTimeout] Errore calcolo: {e}, uso base")
            return base_timeout
            
    def register_task_start(self):
        """Registra avvio task"""
        self.active_tasks += 1
        
    def register_task_end(self):
        """Registra fine task"""
        self.active_tasks = max(0, self.active_tasks - 1)


# Singleton globale
_timeout_manager = None

def get_timeout_manager() -> AdaptiveTimeoutManager:
    global _timeout_manager
    if _timeout_manager is None:
        _timeout_manager = AdaptiveTimeoutManager()
    return _timeout_manager
