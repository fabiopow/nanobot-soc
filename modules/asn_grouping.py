import time
import logging

class ASNGroupingEngine:
    """
    Rilevamento campagne coordinate basate su ASN (v3.4)
    """

    def __init__(self, config):
        self.config = config.get("asn_grouping", {})
        self.enabled = self.config.get("enabled", True)
        self.threshold = self.config.get("threshold", 3)
        self.penalty = self.config.get("penalty_score", 25)
        self.time_window = self.config.get("time_window", 3600)  # 1 ora
        self.asn_cache = {} # { "ASN": {"ips": {ip: ts}, "last_seen": ts} }
        self.logger = logging.getLogger("nanobot")

    def _cleanup_old(self, asn, now):
        """Rimuove IP vecchi oltre la finestra temporale."""
        if asn in self.asn_cache:
            self.asn_cache[asn]["ips"] = {
                ip: ts for ip, ts in self.asn_cache[asn]["ips"].items()
                if now - ts < self.time_window
            }

    def analyze_and_score(self, event, current_score):
        if not self.enabled:
            return 0, False

        # Estrazione ASN e IP
        asn = event.get("asn") or event.get("src_asn") or event.get("dest_asn")
        src_ip = event.get("src_ip")

        if not asn or not src_ip or asn == "N/A":
            return 0, False

        now = time.time()

        # Inizializza/Aggiorna struttura
        if asn not in self.asn_cache:
            self.asn_cache[asn] = {"ips": {}, "last_seen": now}

        self._cleanup_old(asn, now)
        self.asn_cache[asn]["ips"][src_ip] = now
        self.asn_cache[asn]["last_seen"] = now

        # Controllo soglia
        ip_count = len(self.asn_cache[asn]["ips"])

        if ip_count >= self.threshold:
            self.logger.warning(f"[ASN-GROUP] Soglia superata per ASN {asn}: {ip_count} IP unici rilevati.")
            return self.penalty, True

        return 0, False
