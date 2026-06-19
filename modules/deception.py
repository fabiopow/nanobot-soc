import logging
import ipaddress
import time
import json
import os
from datetime import datetime

class DeceptionEngine:
    """
    Honey-Port Detection Engine (SOC-Grade)
    - Porta trappola → alert immediato
    - Whitelist IP + subnet
    - Tag [TRAPPED]
    - Score boost
    - Ban opzionale (CrowdSec)
    """

    def __init__(self, config):
        self.config = config.get("deception", {})
        self.enabled = self.config.get("enabled", False)
        self.honey_ports = set(self.config.get("honey_ports", []))
        self.whitelist = self._prepare_whitelist(self.config.get("whitelist_ips", []))
        self.alert_tag = self.config.get("alert_tag", "HONEYPOT_HIT")
        self.ban_enabled = self.config.get("auto_ban", True)
        self.logger = logging.getLogger("nanobot")

        # Buffer per correlazione (IP → ultimi hit)
        self.hit_buffer = {}

    def _prepare_whitelist(self, entries):
        wl = []
        for item in entries:
            try:
                wl.append(ipaddress.ip_network(item, strict=False))
            except:
                pass
        return wl

    def _is_whitelisted(self, ip):
        try:
            ip_obj = ipaddress.ip_address(ip)
            return any(ip_obj in net for net in self.whitelist)
        except:
            return False

    def validate_event(self, event):
        """
        Ritorna un dict con:
        {
            "trigger": True/False,
            "src_ip": "...",
            "dest_port": 3389,
            "tag": "HONEYPOT_HIT",
            "score": 5000
        }
        """
        if not self.enabled:
            return {"trigger": False}

        dest_port = event.get("dest_port") or event.get("alert", {}).get("dest_port")
        src_ip = event.get("src_ip")

        if not dest_port or not src_ip:
            return {"trigger": False}

        # Porta trappola?
        if int(dest_port) not in self.honey_ports:
            return {"trigger": False}

        # Whitelist?
        if self._is_whitelisted(src_ip):
            return {"trigger": False}

        # Logging
        self.logger.warning(
            f"[{self.alert_tag}] TRAPPOLA SCATTATA → IP {src_ip} ha tentato accesso alla porta {dest_port}"
        )

        # Aggiorna buffer
        now = time.time()
        self.hit_buffer.setdefault(src_ip, []).append(now)

        return {
            "trigger": True,
            "src_ip": src_ip,
            "dest_port": int(dest_port),
            "tag": self.alert_tag,
            "score": 5000,
            "hits_last_10min": len([t for t in self.hit_buffer[src_ip] if now - t < 600])
        }

    def get_status(self):
        """Restituisce lo stato attuale del motore deception"""
        if not self.enabled:
            return "🔴 Motore Deception: DISATTIVATO"
        
        ports_str = ", ".join(map(str, sorted(list(self.honey_ports))))
        wl_count = len(self.whitelist)
        
        return (
            "🍯 **Stato Deception Engine**\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            "🟢 Stato: **ATTIVO**\n"
            f"🚪 Porte Trappola: `{ports_str}`\n"
            f"🛡️ IP/Subnet in Whitelist: **{wl_count}**\n"
            f"💾 Auto-Ban CrowdSec: **{'Sì' if self.ban_enabled else 'No'}**"
        )

    def get_stats(self):
        """Restituisce le statistiche degli hit recenti"""
        if not self.hit_buffer:
            return "🍯 **Deception Stats**\n━━━━━━━━━━━━━━━━━━━━\n📭 Nessuna trappola scattata nelle ultime 24h."
        
        now = time.time()
        hits_last_24h = []
        
        for ip, timestamps in self.hit_buffer.items():
            # Filtra solo gli hit delle ultime 24 ore
            recent_hits = [t for t in timestamps if now - t < 86400]
            if recent_hits:
                last_hit_time = datetime.fromtimestamp(max(recent_hits)).strftime("%H:%M:%S")
                hits_last_24h.append((ip, len(recent_hits), last_hit_time))
        
        # Ordina per numero di hit decrescente
        hits_last_24h.sort(key=lambda x: x[1], reverse=True)
        
        msg = "🍯 **Deception Stats (Ultime 24h)**\n━━━━━━━━━━━━━━━━━━━━\n"
        msg += f"🎯 Totale IP che hanno abboccato: **{len(hits_last_24h)}**\n\n"
        
        for ip, count, last_time in hits_last_24h[:10]:  # Top 10
            # Controlla se è stato bannato o è in whitelist
            is_wl = "🟢 (Whitelisted)" if self._is_whitelisted(ip) else "🔴 (Bannato)"
            msg += f"• `{ip:<15}` | {count}x tentativi | Ultimo: {last_time} {is_wl}\n"
            
        return msg

    def add_port(self, port):
        """Aggiunge una porta alla trappola e salva su config"""
        try:
            port = int(port)
            if port in self.honey_ports:
                return f"⚠️ La porta `{port}` è già una trappola."
            
            self.honey_ports.add(port)
            self._save_config()
            return f"✅ Porta `{port}` aggiunta alle trappole con successo!"
        except ValueError:
            return "❌ Errore: la porta deve essere un numero."

    def remove_port(self, port):
        """Rimuove una porta dalla trappola e salva su config"""
        try:
            port = int(port)
            if port not in self.honey_ports:
                return f"⚠️ La porta `{port}` non è una trappola."
            
            self.honey_ports.remove(port)
            self._save_config()
            return f"✅ Porta `{port}` rimossa dalle trappole con successo!"
        except ValueError:
            return "❌ Errore: la porta deve essere un numero."

    def _save_config(self):
        """Salva le modifiche nel file config.json"""
        config_path = "/opt/nanobot/config.json"
        try:
            with open(config_path, 'r') as f:
                config = json.load(f)
            
            config['deception']['honey_ports'] = list(self.honey_ports)
            
            with open(config_path, 'w') as f:
                json.dump(config, f, indent=4)
        except Exception as e:
            self.logger.error(f"Errore nel salvataggio config deception: {e}")
