import logging
import sqlite3
import socket
import threading
import ipaddress
import time
import json
import os
from datetime import datetime, timedelta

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
        self.db_path = "/opt/nanobot/data/canary_tokens.db"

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


    # ============================================================
    # HONEYPOT LISTENERS (FASE 1 - Protocol Deception)
    # ============================================================
    
    def start_honeyport_listeners(self):
        """Avvia listener TCP su tutte le honey_ports configurate"""
        if not hasattr(self, '_listener_threads'):
            self._listener_threads = {}
            self._listeners_running = False
        

        if not hasattr(self, '_listener_stop_flags'):
            self._listener_stop_flags = {}

        self._listeners_running = True
        
        # Avvia listener per ogni porta configurata
        for port in self.honey_ports:
            if port in self._listener_threads:
                continue  # Già in ascolto
            
            thread = threading.Thread(
                target=self._run_listener,
                args=(port,),
                daemon=True,
                name=f"HoneyportListener-{port}"
            )
            thread.start()
            self._listener_threads[port] = thread
            self.logger.info(f"🍯 Honeyport listener avviato su porta {port}")
        
        return len(self._listener_threads)
    
    def _run_listener(self, port: int):
        """Listener thread per porta specifica"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('0.0.0.0', port))
            sock.listen(5)
            sock.settimeout(2.0)  # Permette check periodico di _listeners_running
            
            self.logger.debug(f"🍯 Listener porta {port} avviato")
            while self._listeners_running and not self._listener_stop_flags.get(port, False):
                try:
                    client_sock, addr = sock.accept()
                    # Gestisci connessione in thread separato
                    handler = threading.Thread(
                        target=self._handle_honeyport_connection,
                        args=(client_sock, addr, port),
                        daemon=True
                    )
                    handler.start()
                except socket.timeout:
                    continue
                except Exception as e:
                    self.logger.error(f"Errore listener porta {port}: {e}")
            
            self.logger.info(f"🍯 Listener porta {port} sta terminando (flag ricevuto)")
            # Shutdown e close socket
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except:
                pass
            sock.close()
            self.logger.info(f"🍯 Socket porta {port} chiuso e liberato")
        except OSError as e:
            if e.errno == 98:  # Address already in use
                self.logger.warning(f"⚠️ Porta {port} già in uso - skip listener")
            else:
                self.logger.error(f"Errore bind porta {port}: {e}")
    
    def _handle_honeyport_connection(self, client_sock, addr, port: int):
        """Gestisce singola connessione honeyport"""
        try:
            client_sock.settimeout(5.0)
            
            # Invia banner fake
            banner = self._get_fake_banner(port)
            client_sock.send(banner.encode() if isinstance(banner, str) else banner)
            
            # Ricevi dati (max 1KB)
            data = b''
            try:
                data = client_sock.recv(1024)
            except socket.timeout:
                pass
            
            client_sock.close()
            
            # Log hit
            self._log_honeyport_hit(
                source_ip=addr[0],
                source_port=addr[1],
                dest_port=port,
                protocol=self._get_protocol_name(port),
                banner=str(banner)[:100] if isinstance(banner, str) else str(banner)[:100],
                bytes_received=len(data)
            )
            
        except Exception as e:
            self.logger.error(f"Errore gestione connessione honeyport: {e}")
    
    def _get_fake_banner(self, port: int) -> str:
        """Ritorna banner fake realistico per porta"""
        banners = {
            22: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
            23: "Welcome to Microsoft Telnet Service\r\n",
            3306: "J\x00\x00\x00\n8.0.32\x00\x01\x00\x00\x00AAAAAAAA\x00\xff\xf7\x21\x02\x00\xff\x81\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00BBBBBBBBBBBB\x00mysql_native_password\x00",
            5432: "E\x00\x00\x00\x87SFATAL\x00C53300\x00Mthe database system is starting up\x00Fpostmaster.c\x00L1234\x00RPostmasterMain\x00\x00",
            6379: "+PONG\r\n",
            8080: "HTTP/1.1 403 Forbidden\r\nServer: Apache/2.4.52\r\nContent-Type: text/html\r\n\r\n<!DOCTYPE HTML><html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1></body></html>\r\n",
            8443: "HTTP/1.1 403 Forbidden\r\nServer: Apache/2.4.52\r\n\r\nForbidden\r\n",
            1433: "\x12\x01\x00\x34\x00\x00\x00\x00",  # MSSQL TDS
            3389: "\x03\x00\x00\x13\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",  # RDP
        }
        return banners.get(port, "Service Unavailable\r\n")
    
    def _get_protocol_name(self, port: int) -> str:
        """Ritorna nome protocollo per porta"""
        protocols = {
            22: "SSH", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL",
            6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 1433: "MSSQL",
            3389: "RDP", 445: "SMB", 5900: "VNC"
        }
        return protocols.get(port, "Unknown")
    
    def _get_mitre_for_port(self, port: int) -> str:
        """Mappa porta a MITRE technique"""
        mitre_map = {
            22: "T1021.004",    # SSH
            23: "T1021",        # Telnet
            3306: "T1505.003",  # MySQL
            5432: "T1505.003",  # PostgreSQL
            6379: "T1505.003",  # Redis
            8080: "T1190",      # HTTP
            8443: "T1190",      # HTTPS
            1433: "T1505.003",  # MSSQL
            3389: "T1021.001",  # RDP
            445: "T1021.002",   # SMB
            5900: "T1021.005",  # VNC
        }
        return mitre_map.get(port, "T1046")  # Network Service Scanning
    
    def _log_honeyport_hit(self, source_ip: str, source_port: int, dest_port: int,
                            protocol: str, banner: str, bytes_received: int):
        """Log hit honeyport nel database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            mitre = self._get_mitre_for_port(dest_port)
            
            cursor.execute("""
                INSERT INTO honeyport_hits 
                (timestamp, source_ip, source_port, dest_port, protocol, 
                 banner_sent, bytes_received, mitre_technique)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                datetime.now().isoformat(),
                source_ip, source_port, dest_port, protocol,
                banner, bytes_received, mitre
            ))
            
            conn.commit()
            conn.close()
            
            # --- FIX: IGNORA TRAFFICO LOOPBACK INTERNO ---
            if source_ip in ['127.0.0.1', '::1', 'localhost']:
                        return
            # ----------------------------------------------
            self.logger.info(f"🍯 Honeyport hit: {source_ip} → :{dest_port} ({protocol})")
        except Exception as e:
            self.logger.error(f"Errore logging honeyport hit: {e}")
    
    def stop_honeyport_listeners(self):
        """Ferma tutti i listener honeyport"""
        self._listeners_running = False
        if hasattr(self, '_listener_threads'):
            for port, thread in self._listener_threads.items():
                self.logger.info(f"Fermato listener porta {port}")
            self._listener_threads.clear()



    # ============================================================
    # AUTO-PIVOT DETECTION (FASE 1 - Killer Feature)
    # ============================================================
    
    def start_single_listener(self, port: int) -> bool:
        """Avvia listener su singola porta"""
        if not hasattr(self, '_listener_threads'):
            self._listener_threads = {}
            self._listeners_running = False
        
        if port in self._listener_threads:
            return False  # Già in ascolto
        

        # Inizializza stop flags se necessario
        if not hasattr(self, '_listener_stop_flags'):
            self._listener_stop_flags = {}

        # Resetta flag per permettere avvio
        self._listener_stop_flags[port] = False

        self._listeners_running = True
        thread = threading.Thread(
            target=self._run_listener,
            args=(port,),
            daemon=True,
            name=f"HoneyportListener-{port}"
        )
        thread.start()
        self._listener_threads[port] = thread
        self.logger.info(f"🍯 Honeyport listener avviato su porta {port}")
        return True
    
    def stop_single_listener(self, port: int) -> bool:
        """Ferma listener su singola porta (release reale della porta)"""
        if not hasattr(self, '_listener_threads'):
            return False

        if port not in self._listener_threads:
            return False  # Non in ascolto

        # Inizializza stop flags se necessario
        if not hasattr(self, '_listener_stop_flags'):
            self._listener_stop_flags = {}

        # Imposta flag per far uscire il thread dal ciclo
        self._listener_stop_flags[port] = True

        # Attendi terminazione del thread (max 5 secondi)
        thread = self._listener_threads[port]
        if thread.is_alive():
            thread.join(timeout=5)
            if thread.is_alive():
                self.logger.warning(f"⚠️ Thread porta {port} non terminato entro 5s (forzato)")

        # Rimuovi dal dizionario
        del self._listener_threads[port]

        # Reset flag
        self._listener_stop_flags[port] = False

        self.logger.info(f"🍯 Honeyport listener fermato su porta {port} (porta liberata)")
        return True
    def save_listener_state(self):
        """Salva stato listener su file JSON per condivisione tra processi"""
        import json
        state_file = '/opt/nanobot/data/listener_state.json'
        
        state = {
            "timestamp": datetime.now().isoformat(),
            "configured_ports": list(self.honey_ports),
            "active_ports": list(self._listener_threads.keys()) if hasattr(self, '_listener_threads') else []
        }
        
        try:
            with open(state_file, 'w') as f:
                json.dump(state, f, indent=2)
            self.logger.debug(f"Stato listener salvato: {len(state['active_ports'])} attivi")
        except Exception as e:
            self.logger.error(f"Errore salvataggio stato: {e}")
    
    def process_listener_commands(self):
        """Processa comandi pending da file JSON"""
        import json
        cmd_file = '/opt/nanobot/data/listener_commands.json'
        
        try:
            if not os.path.exists(cmd_file):
                return
            
            with open(cmd_file, 'r') as f:
                commands = json.load(f)
            
            if not commands:
                return
            
            # Processa ogni comando
            for cmd in commands:
                port = cmd.get('port')
                action = cmd.get('action')
                
                if action == 'start':
                    self.start_single_listener(port)
                elif action == 'stop':
                    self.stop_single_listener(port)
                
                self.logger.info(f"Comando eseguito: {action} porta {port}")
            
            # Svuota il file dopo aver processato
            with open(cmd_file, 'w') as f:
                json.dump([], f)
            
            # Aggiorna lo stato
            self.save_listener_state()
            
        except Exception as e:
            self.logger.error(f"Errore processamento comandi: {e}")

    def check_auto_pivot(self, source_ip: str) -> dict:
        """
        Verifica se IP ha toccato SIA honeyports SIA canary tokens
        entro ultime 24h → AUTO-PIVOT CRITICAL
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cutoff = (datetime.now() - timedelta(hours=24)).isoformat()
            
            # Honeyport hits
            cursor.execute("""
                SELECT COUNT(*), GROUP_CONCAT(DISTINCT dest_port)
                FROM honeyport_hits
                WHERE source_ip = ? AND timestamp > ?
            """, (source_ip, cutoff))
            hp_row = cursor.fetchone()
            hp_count = hp_row[0] if hp_row else 0
            hp_ports = hp_row[1] if hp_row and hp_row[1] else ""
            
            # Canary hits
            cursor.execute("""
                SELECT COUNT(*), GROUP_CONCAT(DISTINCT mitre_technique)
                FROM canary_hits
                WHERE src_ip = ? AND timestamp > ?
            """, (source_ip, cutoff))
            cn_row = cursor.fetchone()
            cn_count = cn_row[0] if cn_row else 0
            cn_mitre = cn_row[1] if cn_row and cn_row[1] else ""
            
            conn.close()
            
            pivot_detected = hp_count > 0 and cn_count > 0
            
            result = {
                "ip": source_ip,
                "pivot_detected": pivot_detected,
                "honeyport_hits": hp_count,
                "honeyport_ports": hp_ports.split(",") if hp_ports else [],
                "canary_hits": cn_count,
                "canary_mitre": cn_mitre.split(",") if cn_mitre else [],
                "severity": "CRITICAL" if pivot_detected else ("HIGH" if hp_count > 0 else "LOW"),
                "timestamp": datetime.now().isoformat()
            }
            
            if pivot_detected:
                self.logger.critical(f"🚨 AUTO-PIVOT: {source_ip} → honeyport({hp_count}) + canary({cn_count})")
            
            return result
        except Exception as e:
            self.logger.error(f"Errore check pivot: {e}")
            return {"ip": source_ip, "pivot_detected": False, "error": str(e)}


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
