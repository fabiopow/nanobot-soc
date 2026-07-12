import json
import subprocess
import shlex
import os
from modules.cache import CACHE

class IntelCore:
    def __init__(self):
        # Percorso unificato nella cartella data
        self.trust_file = "/opt/nanobot/data/whitelist.json"
        self.narratives = {
            "APT-Style": "Attore sponsorizzato o altamente specializzato. Mira a persistenza a lungo termine.",
            "Cybercrime": "Gruppo orientato al profitto (Malware, Ransomware).",
            "Botnet": "Infrastruttura automatizzata per attacchi di massa.",
            "Scanner": "Ricognizione opportunistica su larga scala."
        }

    def is_trusted(self, target_ip, events=None):
        """
        Verifica se l'IP è fidato o se sta interagendo con domini in whitelist.
        Supporta sia il vecchio formato (lista) che il nuovo (dizionario).
        """
        if not os.path.exists(self.trust_file): 
            return False
        
        try:
            with open(self.trust_file, 'r') as f:
                wl = json.load(f)
                
                # Gestione flessibile del formato JSON
                trusted_ips = wl if isinstance(wl, list) else wl.get("ips", [])
                trusted_domains = [] if isinstance(wl, list) else wl.get("domains", [])

                # 1. Controllo IP Diretto
                if target_ip in trusted_ips:
                    return True

                # 2. Controllo Domini (Analisi SNI e DNS)
                if events and trusted_domains:
                    for ev in events:
                        # Estrazione SNI (TLS) o RRNAME (DNS)
                        sni = ev.get("tls", {}).get("sni")
                        dns_query = ev.get("dns", {}).get("rrname")
                        
                        for td in trusted_domains:
                            # Controllo case-insensitive
                            td_l = td.lower()
                            if (sni and td_l in sni.lower()) or (dns_query and td_l in dns_query.lower()):
                                return True
                return False
        except Exception:
            return False

    def get_reverse_dns(self, target_ip):
        try:
            safe_ip = shlex.quote(target_ip)
            cmd = f"host {safe_ip} | awk '{{print $NF}}' | sed 's/\\.$//'"
            res = subprocess.check_output(cmd, shell=True).decode().strip()
            if "reached" in res or "pointer" not in res.lower() and not res.endswith((".com", ".net", ".org", ".it", ".local")):
                return "Non risolto"
            return res
        except: return "N/D"

    def get_geo_stats(self, target_ip):
        """
        Versione ottimizzata: interroga la cache RAM.
        Nota: Assicurati che la cache 'ip_index' includa la geo se necessaria,
        altrimenti estraiamo i dati dal contesto dell'host.
        """
        try:
            # Se la cache non ha geo diretta, usiamo il modulo geoip.py esistente
            from modules.geoip import get_country # Assumi che esista questo helper
            country = get_country(target_ip)
            return country if country else "Locale / Sconosciuta"
        except Exception:
            return "N/D"

    def get_historical_context(self, target_ip):
        """
        Versione ottimizzata: usa la cache 'ip_index' per contare gli eventi totali.
        """
        try:
            ip_data = CACHE.get("ip_index", {}).get(target_ip)
            return ip_data.get("total", 0) if ip_data else 0
        except Exception:
            return 0

    def get_target_services(self, target_ip):
        """
        Versione ottimizzata: interroga il counter delle porte dalla cache RAM.
        """
        try:
            ip_data = CACHE.get("ip_index", {}).get(target_ip)
            if not ip_data:
                return "N/D"
            
            ports = ip_data.get("ports", {})
            if not ports:
                return "Variabile"
            
            # most_common(1) ritorna [(porta, conteggio)]
            top_port = ports.most_common(1)
            return str(top_port[0][0]) if top_port else "Variabile"
        except Exception:
            return "N/D"

    def get_top_signature(self, target_ip):
        """
        Versione ottimizzata: interroga la cache RAM invece di grep/jq.
        """
        try:
            ip_data = CACHE.get("ip_index", {}).get(target_ip)
            if not ip_data:
                return "Nessuna"
            
            sigs = ip_data.get("signatures", {})
            if not sigs:
                return "Generica"
            
            # most_common(1) ritorna una lista di tuple [(signature, count)]
            top = sigs.most_common(1)
            return top[0][0] if top else "Generica"
        except Exception:
            return "N/D"

    def generate_story(self, actor_info, history_count=0, target_port="N/D", top_sig="N/D", events=None):
        target_ip = actor_info.get('ip', 'IP')
        # Passiamo anche gli eventi per il controllo domini
        trusted = self.is_trusted(target_ip, events=events)

        geo = self.get_geo_stats(target_ip)
        rdns = self.get_reverse_dns(target_ip)

        actor_name = actor_info.get('actor', 'Sconosciuto')
        category = "Scanner"
        if any(x in actor_name for x in ["APT", "Water"]): category = "APT-Style"
        elif any(x in actor_name for x in ["Malware", "Cobalt"]): category = "Cybercrime"
        elif any(x in actor_name for x in ["Botnet", "Automation"]): category = "Botnet"

        narrative = self.narratives.get(category, "Attività rilevata.")
        brief = f"{narrative}\n"
        brief += f"🎯 **TARGET SERVICE**: Porta {target_port}\n"
        brief += f"💥 **MAIN THREAT**: {top_sig}\n"
        brief += f"🌍 **GEO**: {geo} | 🏷️ **RDNS**: `{rdns}`"

        if history_count > 0:
            brief += f"\n\n⚠️ **MEMORIA STORICA**: {history_count} eventi recenti."

        investigation_cmd = f"/hunt {target_ip}"
        if "tls" in top_sig.lower() or "quic" in top_sig.lower():
            investigation_cmd = f"grep '{target_ip}' /var/log/suricata/eve.json | jq 'select(.event_type==\"tls\" or .event_type==\"quic\")'"

        if trusted:
            soc_advice = "\n\n✅ **HOST VERIFICATO (TRUSTED)**\nAttività monitorata e approvata."
        else:
            soc_advice = "\n\n🕵️‍♂️ **CONSIGLIO SOC:**"
            if history_count > 1000: soc_advice += f"\nSoglia critica! Suggerito `/ban {target_ip}`"
            soc_advice += f"\n🔍 **INVESTIGA:** `{investigation_cmd}`"

        original_score = actor_info.get('risk_score', 0)
        if trusted:
            final_score = 0.0
            confidence_level = "✅ HIGH (Verified)"
        else:
            final_score = original_score
            confidence_level = actor_info.get('confidence', 'LOW')

        return {
            "category": "Trusted" if trusted else category,
            "brie": brief + soc_advice,
            "ttps": actor_info.get('ttp', []),
            "confidence": confidence_level,
            "risk_score": final_score
        }
