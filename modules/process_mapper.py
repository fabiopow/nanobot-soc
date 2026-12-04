# modules/process_mapper.py

import logging
import time
from modules.wazuh_api import WazuhAPI

class ProcessMapper:
    """
    Process ↔ Socket Mapping (V13.0)
    --------------------------------
    Correla i flussi di rete rilevati da Suricata ai processi reali dell'endpoint
    interrogando il database Syscollector di Wazuh.
    """

    def __init__(self, cache_ttl=10):
        self.wazuh = WazuhAPI()
        self.cache = {}
        self.cache_ttl = cache_ttl
        logging.info("ProcessMapper inizializzato (TTL: %ds)", cache_ttl)

    # ---------------------------------------------------------
    # CACHE MANAGEMENT
    # ---------------------------------------------------------
    def _cache_get(self, key):
        """Recupera un valore dalla cache se non è scaduto."""
        entry = self.cache.get(key)
        if not entry:
            return None
        ts, value = entry
        if time.time() - ts > self.cache_ttl:
            del self.cache[key]
            return None
        return value

    def _cache_set(self, key, value):
        """Salva un valore nella cache con timestamp corrente."""
        self.cache[key] = (time.time(), value)

    # ---------------------------------------------------------
    # PROCESS MAPPING CORE
    # ---------------------------------------------------------
    def get_process_for_connection(self, agent_id, local_port, protocol="tcp"):
        """
        Dato un agent_id e una porta locale, identifica il processo responsabile.
        
        Args:
            agent_id (str): ID dell'agente Wazuh (es. '003')
            local_port (int/str): Porta locale dell'host (sorgente per client, dest per server)
            protocol (str): 'tcp' o 'udp'
            
        Returns:
            dict: Dettagli del processo o None se non trovato.
        """
        if not agent_id or agent_id == "000":
            return None

        protocol = protocol.lower()
        cache_key = f"{agent_id}:{protocol}:{local_port}"
        
        # 0. Check Cache
        cached = self._cache_get(cache_key)
        if cached:
            return cached

        try:
            # ---------------------------------------------------------
            # 1. Query Syscollector → Netstats (Socket Lookup)
            # ---------------------------------------------------------
            query = f"local_port={local_port} and protocol={protocol}"
            net_data = self.wazuh.get_agent_netstats(agent_id, query=query)

            items = net_data.get("items", []) if net_data else []
            if not items:
                return None

            # ---------------------------------------------------------
            # 2. Estrazione PID dal socket
            # ---------------------------------------------------------
            socket_info = items[0]
            pid = socket_info.get("pid")
            
            if not pid or pid <= 0:
                return None

            # ---------------------------------------------------------
            # 3. Query Syscollector → Processes (Process Identity Lookup)
            # ---------------------------------------------------------
            proc_data = self.wazuh.get_agent_processes(agent_id, query=f"pid={pid}")
            proc_items = proc_data.get("items", []) if proc_data else []

            if not proc_items:
                return None

            # ---------------------------------------------------------
            # 4. Consolidamento Dati
            # ---------------------------------------------------------
            proc = proc_items[0]
            result = {
                "pid": pid,
                "name": proc.get("name"),
                "path": proc.get("path"),
                "user": proc.get("user"),
                "cmd": proc.get("command", ""),
                "state": proc.get("state", "unknown"),
                "agent_id": agent_id
            }

            # ---------------------------------------------------------
            # 5. Update Cache e ritorno
            # ---------------------------------------------------------
            self._cache_set(cache_key, result)
            logging.debug(f"Process Mapped: Port {local_port} -> {result['name']} (PID {pid})")
            return result

        except Exception as e:
            logging.error(f"ProcessMapper Fatal Error [Agent {agent_id}]: {e}")
            return None

    # ---------------------------------------------------------
    # UTILITY
    # ---------------------------------------------------------
    def clear_cache(self):
        """Svuota manualmente la cache."""
        self.cache = {}
