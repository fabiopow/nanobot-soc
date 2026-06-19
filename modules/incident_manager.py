import time
from collections import defaultdict
from typing import List, Dict, Any

class IncidentManager:
    def __init__(self, window_seconds=30):
        # window_seconds: tempo di attesa dopo l'ultimo log prima di chiudere l'incidente
        self.window = window_seconds
        # Struttura buffer: raggruppa gli eventi per IP sorgente
        self.buffer = defaultdict(lambda: {
            "first_seen": time.time(),
            "logs": [],
            "last_update": time.time(),
            "score": 0
        })

    def calculate_event_score(self, event: Dict[str, Any]) -> int:
        """Calcola il rischio del singolo evento basandosi su Wazuh e MITRE."""
        score = 0

        # 1. Base score dal livello regola Wazuh (0-15)
        wazuh_level = int(event.get("rule", {}).get("level", 0))
        score += (wazuh_level * 50) 

        # 2. Bonus basato sulla categoria MITRE assegnata dall'engine
        # Cerchiamo nei metadati iniettati o impostiamo General come fallback
        category = event.get("metadata", {}).get("mitre") or event.get("category", "General")

        mitre_weights = {
            "Credential Access": 500,  # Brute Force SSH/PAM
            "Initial Access": 1000,    # Exploit RCE/SQLi
            "Execution": 800,          # Script malevoli
            "Discovery": 200,          # Port Scanning
            "General": 50
        }
        score += mitre_weights.get(category, 50)

        return score

    def add_event(self, src_ip: str, event_data: Dict[str, Any]):
        """Aggiunge un evento al secchiello dell'IP e aggiorna lo score totale."""
        now = time.time()
        
        # Calcolo impatto dell'evento
        event_impact = self.calculate_event_score(event_data)

        # Aggiornamento record
        self.buffer[src_ip]["logs"].append(event_data)
        self.buffer[src_ip]["last_update"] = now
        self.buffer[src_ip]["score"] += event_impact

    def get_incident(self, src_ip: str) -> Dict[str, Any]:
        """Ritorna i dati attuali di un IP (usato per i test)."""
        return self.buffer.get(src_ip)

    def get_ready_incidents(self) -> List[tuple]:
        """Ritorna gli incidenti pronti per l'invio (Timeout o Criticità)."""
        now = time.time()
        ready_ips = []

        for ip, data in list(self.buffer.items()):
            # SOGLIA SENSIBILE: 2500 punti (circa 3-4 fallimenti SSH)
            is_critical = data["score"] >= 2500
            is_timeout = (now - data["last_update"]) > self.window

            if is_timeout or is_critical:
                ready_ips.append((ip, data))
                # Rimuoviamo dal buffer dopo l'estrazione per evitare duplicati
                del self.buffer[ip]

        return ready_ips

# Istanza globale utilizzata dall'engine
incident_state = IncidentManager(window_seconds=30)
