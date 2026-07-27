import logging
import ipaddress
import time
import json
import os
from datetime import datetime

# Percorsi persistenti
DATA_DIR = "/opt/nanobot/data"
HITS_FILE = os.path.join(DATA_DIR, "honey_hits.json")
CONFIG_FILE = "/opt/nanobot/config.json"

class DeceptionEngine:
    """
    Honey-Port Detection Engine v2.0 (SOC-Grade)
    - Porta trappola → alert immediato con enrichment
    - Whitelist IP + subnet
    - Persistenza degli hit su disco
    - Integrazione con GeoIP per contesto immediato
    - Suggerimenti di Active Defense (/ban)
    """

    def __init__(self, config):
        self.config = config.get("deception", {})
        self.enabled = self.config.get("enabled", False)
        self.honey_ports = set(self.config.get("honey_ports", [22, 23, 3389, 5900, 8080]))
        self.whitelist = self._prepare_whitelist(self.config.get("whitelist_ips", ["192.168.0.0/16", "10.0.0.0/8", "127.0.0.1"]))
        self.alert_tag = self.config.get("alert_tag", "HONEYPOT_HIT")
        self.ban_enabled = self.config.get("auto_ban", True)
        self.logger = logging.getLogger("nanobot")
        
        # Carica hit persistenti
        self.hits = self._load_hits()

    def _prepare_whitelist(self, entries):
        wl = []
        for item in entries:
            try:
                wl.append(ipaddress.ip_network(item.strip(), strict=False))
            except Exception:
                pass
        return wl

    def _is_whitelisted(self, ip):
        try:
            ip_obj = ipaddress.ip_address(ip)
            return any(ip_obj in net for net in self.whitelist)
        except Exception:
            return False

    def _load_hits(self):
        """Carica gli hit dal file persistente"""
        if os.path.exists(HITS_FILE):
            try:
                with open(HITS_FILE, 'r') as f:
                    return json.load(f)
            except Exception as e:
                self.logger.error(f"Errore caricamento honey hits: {e}")
        return {}

    def _save_hits(self):
        """Salva gli hit su file persistente"""
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(HITS_FILE, 'w') as f:
                json.dump(self.hits, f, indent=2)
        except Exception as e:
            self.logger.error(f"Errore salvataggio honey hits: {e}")

    def validate_event(self, event):
        """
        Valuta se un evento Suricata ha attivato una trappola.
        Ritorna un dict con i dettagli per l'alert.
        """
        if not self.enabled:
            return {"trigger": False}

        dest_port = event.get("dest_port") or event.get("alert", {}).get("dest_port")
        src_ip = event.get("src_ip")

        if not dest_port or not src_ip:
            return {"trigger": False}

        try:
            dest_port = int(dest_port)
        except ValueError:
            return {"trigger": False}

        # 1. È una porta trappola?
        if dest_port not in self.honey_ports:
            return {"trigger": False}

        # 2. È in whitelist?
        if self._is_whitelisted(src_ip):
            return {"trigger": False}

        # 3. TRAPPOLA SCATTATA!
        now = time.time()
        now_str = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
        
        # Registra l'hit
        if src_ip not in self.hits:
            self.hits[src_ip] = []
        
        self.hits[src_ip].append({
            "timestamp": now_str,
            "port": dest_port,
            "epoch": now
        })
        
        # Pulizia hit più vecchi di 30 giorni per evitare file enormi
        cutoff = now - (30 * 86400)
        self.hits[src_ip] = [h for h in self.hits[src_ip] if h.get("epoch", 0) > cutoff]
        self._save_hits()

        self.logger.warning(f"[{self.alert_tag}] TRAPPOLA SCATTATA → IP {src_ip} ha tentato accesso alla porta {dest_port}")

        # Calcola hit nelle ultime 24h per questo IP
        hits_24h = len([h for h in self.hits[src_ip] if now - h.get("epoch", 0) < 86400])

        return {
            "trigger": True,
            "src_ip": src_ip,
            "dest_port": dest_port,
            "tag": self.alert_tag,
            "score": 5000,
            "hits_24h": hits_24h,
            "timestamp": now_str
        }

    def get_status(self):
        """Restituisce lo stato attuale del motore deception"""
        if not self.enabled:
            return "🔴 **Motore Deception**: DISATTIVATO\n\nUsa `/honey_add <porta>` per configurare una trappola."

        ports_str = ", ".join(map(str, sorted(list(self.honey_ports))))
        wl_count = len(self.whitelist)
        total_unique_attackers = len(self.hits)

        return (
            "🍯 **Stato Deception Engine**\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            "🟢 Stato: **ATTIVO**\n"
            f"🚪 Porte Trappola: `{ports_str}`\n"
            f"🛡️ IP/Subnet in Whitelist: **{wl_count}**\n"
            f"💾 Auto-Ban Suggerito: **{'Sì' if self.ban_enabled else 'No'}**\n"
            f"🎯 Attaccanti unici rilevati (totale): **{total_unique_attackers}**"
        )

    def get_stats(self):
        """Restituisce le statistiche degli hit recenti con enrichment"""
        if not self.hits:
            return "🍯 **Deception Stats**\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n📭 Nessuna trappola scattata."

        # Import geoip qui per evitare circular dependency se non necessario
        try:
            from modules.geoip import geoip_lookup
        except Exception:
            geoip_lookup = None

        now = time.time()
        active_attackers = []

        for ip, hit_list in self.hits.items():
            # Filtra solo gli hit delle ultime 24 ore
            recent_hits = [h for h in hit_list if now - h.get("epoch", 0) < 86400]
            if recent_hits:
                last_hit = max(recent_hits, key=lambda x: x.get("epoch", 0))
                ports_hit = list(set(h.get("port") for h in recent_hits))
                
                # GeoIP Enrichment
                country = "Unknown"
                flag = "🏳️"
                if geoip_lookup:
                    try:
                        geo = geoip_lookup(ip)
                        if geo:
                            country = geo.get('country', 'Unknown')
                            flag = geo.get('flag', '🏳️')
                    except Exception:
                        pass

                active_attackers.append({
                    "ip": ip,
                    "count": len(recent_hits),
                    "last_time": last_hit.get("timestamp", "N/A"),
                    "ports": ports_hit,
                    "country": country,
                    "flag": flag
                })

        # Ordina per numero di hit decrescente
        active_attackers.sort(key=lambda x: x["count"], reverse=True)

        msg = "🍯 **Deception Stats (Ultime 24h)**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        msg += f"🎯 Totale IP che hanno abboccato: **{len(active_attackers)}**\n\n"

        for att in active_attackers[:15]:  # Top 15
            ports_str = ", ".join(map(str, att["ports"]))
            msg += f"• `{att['ip']:<15}` | {att['count']}x hit | Porte: `{ports_str}`\n"
            msg += f"  └ {att['flag']} `{att['country']}` | Ultimo: `{att['last_time']}`\n"
            msg += f"  └ 💡 Azione: `/ban {att['ip']}` o `/intel {att['ip']}`\n\n"

        return msg

    def add_port(self, port):
        """Aggiunge una porta alla trappola e salva su config"""
        try:
            port = int(port)
            if port in self.honey_ports:
                return f"⚠️ La porta `{port}` è già una trappola attiva."

            self.honey_ports.add(port)
            self._save_config()
            return f"✅ Porta `{port}` aggiunta alle trappole con successo!\n💡 Ricorda: il motore deve essere abilitato nel config per essere attivo."
        except ValueError:
            return "❌ Errore: la porta deve essere un numero intero."

    def remove_port(self, port):
        """Rimuove una porta dalla trappola e salva su config"""
        try:
            port = int(port)
            if port not in self.honey_ports:
                return f"⚠️ La porta `{port}` non è una trappola attiva."

            self.honey_ports.remove(port)
            self._save_config()
            return f"✅ Porta `{port}` rimossa dalle trappole con successo!"
        except ValueError:
            return "❌ Errore: la porta deve essere un numero intero."

    def _save_config(self):
        """Salva le modifiche nel file config.json"""
        try:
            with open(CONFIG_FILE, 'r') as f:
                config = json.load(f)

            if "deception" not in config:
                config["deception"] = {}
            
            config["deception"]["honey_ports"] = list(self.honey_ports)

            with open(CONFIG_FILE, 'w') as f:
                json.dump(config, f, indent=4)
            
            self.logger.info(f"Configurazione deception aggiornata: porte {list(self.honey_ports)}")
        except Exception as e:
            self.logger.error(f"Errore nel salvataggio config deception: {e}")
            return f"❌ Errore interno nel salvataggio: {e}"
