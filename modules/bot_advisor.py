# /opt/nanobot/modules/bot_advisor.py

import os
import json
import logging
from datetime import datetime

# ---------------------------------------------------------
# LOGGER CONFIGURATION
# ---------------------------------------------------------
# Utilizziamo il logger centrale di Nanobot per tracciare le analisi strategiche
logger = logging.getLogger("nanobot")

class SOCAdvisor:
    def __init__(self, ip, stats=None, asn_info=None):
        """
        Inizializza il Mentore con i dati provenienti dal DB e dall'Intelligence.
        stats: dizionario restituito da get_ip_stats (contiene ports, alerts, bytes)
        asn_info: dizionario con i dati OSINT/ASN
        """
        self.ip = ip
        self.stats = stats or {}
        self.asn = asn_info or {}
        
        # Estrazione metadati dalle statistiche
        self.ports = self.stats.get('ports', [])
        self.alerts = self.stats.get('alerts', [])
        self.total_bytes = self.stats.get('total_bytes', 0)
        
        # Identificazione natura IP
        self.is_local = ip.startswith(("192.168.", "10.", "172.16.", "127.", "172.17.", "172.18."))

    def get_strategy(self):
        """Analizza il contesto tecnico e restituisce la strategia operativa."""
        recommendations = []
        findings = []

        # --- LOGICA 1: DATABASE & CREDENTIAL LEAK (Wazuh/Elastic/DB) ---
        if any(p in self.ports for p in [9200, 9300, 5601, 3306, 5432]):
            # Controllo se tra gli alert c'è qualcosa legato all'autenticazione
            alert_str = str(self.alerts).lower()
            if "auth" in alert_str or "login" in alert_str or "cleartext" in alert_str:
                findings.append("⚠️ **LEAK CREDENZIALI**: Rilevata potenziale autenticazione in chiaro su porta Database.")
                recommendations.append({
                    "cmd": f"/huntdeep {self.ip}",
                    "desc": "Ispezione payload per estrarre User-Agent e credenziali passate."
                })
            else:
                findings.append(f"🔍 **ESPOSIZIONE DB**: Rilevata attività su porta critica ({self.ports}).")
                recommendations.append({
                    "cmd": f"/huntport {self.ports[0]}",
                    "desc": "Mappa tutti gli host interni che comunicano con questo DB."
                })

        # --- LOGICA 2: REPUTAZIONE ESTERNA (C2/Malware/Proxy) ---
        if not self.is_local:
            org = self.asn.get("org", "").lower()
            if any(x in org for x in ["hosting", "cloud", "vps", "digitalocean", "aws", "google"]):
                findings.append("🌐 **INFRASTRUTTURA CLOUD**: IP ospitato su VPS/Hosting (potenziale C2 o Proxy).")
                recommendations.append({
                    "cmd": f"/intel {self.ip}",
                    "desc": "Analisi OSINT completa e reputazione AbuseIPDB/GreyNoise."
                })
            else:
                findings.append(f"🌍 **IP ESTERNO**: Host appartenente a `{self.asn.get('org', 'Unknown ASN')}`.")
                recommendations.append({
                    "cmd": f"/whois {self.ip}",
                    "desc": "Verifica i dettagli di registrazione del dominio/rete."
                })

        # --- LOGICA 3: ANOMALIE DI PROTOCOLLO (Tunneling/DNS) ---
        if 53 in self.ports:
            findings.append("🧪 **PROTOCOLLO CRITICO**: Rilevato traffico DNS (Porta 53).")
            recommendations.append({
                "cmd": f"/pcapdns {self.ip}",
                "desc": "Analisi delle query DNS per identificare Tunneling o DGA."
            })

        # --- LOGICA 4: VOLUMI E ESFILTRAZIONE ---
        if self.total_bytes > 10 * 1024 * 1024:  # > 10MB
            findings.append("📈 **TRAFFICO ANOMALO**: Scambio dati significativo (>10MB).")
            recommendations.append({
                "cmd": f"/pcapflows {self.ip}",
                "desc": "Analisi dei flussi TCP/UDP per identificare esfiltrazione."
            })

        # --- FALLBACK: ANALISI GENERICA ---
        if not recommendations:
            findings.append("🧐 **ANALISI STANDARD**: Nessun pattern critico immediato rilevato.")
            recommendations.append({
                "cmd": f"/profile {self.ip} clean",
                "desc": "Profilazione comportamentale profonda dell'host (Deep Profile)."
            })
            recommendations.append({
                "cmd": f"/story {self.ip}",
                "desc": "Genera una narrazione SOC-grade degli eventi recenti."
            })

        return self._format_output(findings, recommendations)

    def _format_output(self, findings, recs):
        """Formatta la risposta per Telegram con Markdown."""
        # Rimuove duplicati mantenendo l'ordine
        unique_recs = {r['cmd']: r for r in recs}.values()
        
        lines = [f"🎓 **SOC Mentor — Advisor per `{self.ip}`**"]
        
        if findings:
            lines.extend(findings)
        
        lines.append("\n🚀 **Strategia Consigliata:**")
        for i, r in enumerate(unique_recs, 1):
            lines.append(f"{i}. `{r['cmd']}`")
            lines.append(f"   └─ *{r['desc']}*")

        lines.append("\n💡 *Consiglio: Clicca sul comando per copiarlo o lanciarlo.*")
        
        # Log dell'evento nel sistema
        logger.info(f"Strategia generata per {self.ip} con {len(unique_recs)} raccomandazioni.")
        
        return "\n".join(lines)
