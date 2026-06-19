import time
import hashlib

class RateLimiter:
    def __init__(self, alerting_config):
        self.config = alerting_config
        self.last_alert_time = {}      # categoria → timestamp
        self.last_alert_hash = {}      # categoria → hash contenuto

    def _hash_event(self, event):
        """Crea un hash dell'evento per evitare duplicati identici."""
        raw = str(event).encode("utf-8")
        return hashlib.md5(raw).hexdigest()

    def allow(self, category, severity, event):
        """
        Decide se un alert può essere inviato.
        Ritorna True/False.
        """
        now = time.time()

        # Bypass totale per i critical
        if severity == "critical":
            return True

        # Rate limit per severità
        limit = self.config.get_rate_limit(severity)

        # Ultimo alert per categoria
        last_time = self.last_alert_time.get(category, 0)

        # Se troppo presto → blocca
        if now - last_time < limit:
            return False

        # Evita duplicati identici
        event_hash = self._hash_event(event)
        last_hash = self.last_alert_hash.get(category)

        if last_hash == event_hash:
            return False

        # Aggiorna stato
        self.last_alert_time[category] = now
        self.last_alert_hash[category] = event_hash

        return True
