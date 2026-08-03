"""
Nanobot SOC - Service Manager Module
Gestione completa servizi SOC via Telegram e Dashboard
"""
import subprocess
import os
import json
import tarfile
from datetime import datetime
import logging
import sys
import urllib.request
import urllib.error
import base64
import ssl
import requests
from requests.auth import HTTPBasicAuth

sys.path.insert(0, '/opt/nanobot')

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MANAGED_SERVICES = {
    'nanobot': 'nanobot.service',
    'dashboard': 'nanobot-dashboard.service',
    'soc': 'nanobot-soc.service',
    'xdr': 'nanobot-xdr.service',
    'webhook': 'nanobot-webhook.service',
    'wazuh': 'wazuh-manager.service',
    'elastic': 'elasticsearch.service',
    'redis': 'redis-server.service'
}

NANOBOT_ROOT = '/opt/nanobot'
BACKUP_DIR = '/opt/nanobot/backups'
AUDIT_DIR = '/opt/nanobot/audit_system/service_logs'
LOG_DIR = '/var/log'
WAZUH_API_URL = "https://192.168.1.52:55000"

os.makedirs(BACKUP_DIR, exist_ok=True)
os.makedirs(AUDIT_DIR, exist_ok=True)


class ServiceManager:
    def __init__(self):
        self.audit_log_file = os.path.join(AUDIT_DIR, f"service_audit_{datetime.now().strftime('%Y%m%d')}.json")
    
    @property
    def service_list(self):
        return list(MANAGED_SERVICES.keys())

    def _log_action(self, action, service, status, details=""):
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'action': action,
            'service': service,
            'status': status,
            'details': details
        }
        
        if os.path.exists(self.audit_log_file):
            with open(self.audit_log_file, 'r') as f:
                audit_log = json.load(f)
        else:
            audit_log = []
        
        audit_log.append(log_entry)
        
        with open(self.audit_log_file, 'w') as f:
            json.dump(audit_log, f, indent=2)
        
        logger.info(f"Azione registrata: {action} su {service} - {status}")
    
    def _get_wazuh_token(self):
        try:
            from modules.secret_loader import get_wazuh_user, get_wazuh_password
            user = get_wazuh_user()
            password = get_wazuh_password()
            
            url = f"{WAZUH_API_URL}/security/user/authenticate?raw=true"
            res = requests.post(url, auth=HTTPBasicAuth(user, password), verify=False, timeout=5)
            
            if res.status_code in [200, 202]:
                return res.text
            else:
                logger.error(f"Wazuh auth failed: {res.status_code}")
                return None
        except Exception as e:
            logger.error(f"Wazuh token error: {e}")
            return None
    
    def _restart_wazuh_api(self):
        try:
            token = self._get_wazuh_token()
            if not token:
                return {'status': 'error', 'error': 'Impossibile autenticarsi con Wazuh API'}
            
            headers = {"Authorization": f"Bearer {token}"}
            url = f"{WAZUH_API_URL}/manager/restart"
            
            res = requests.put(url, headers=headers, verify=False, timeout=30)
            
            if res.status_code in [200, 202]:
                self._log_action('restart', 'wazuh', 'success', 'Restart via API remoto')
                return {
                    'status': 'success',
                    'message': '✅ Wazuh Manager riavviato (remoto 192.168.1.52)',
                    'service': 'wazuh',
                    'remote': True
                }
            else:
                return {'status': 'error', 'error': f'Wazuh API error: {res.status_code}'}
        except Exception as e:
            return {'status': 'error', 'error': f'Wazuh API exception: {str(e)}'}
    
    def _get_wazuh_logs_api(self, lines=40):
        try:
            token = self._get_wazuh_token()
            if not token:
                return None
            
            headers = {"Authorization": f"Bearer {token}"}
            url = f"{WAZUH_API_URL}/manager/logs?limit={lines}&sort=-timestamp"
            
            res = requests.get(url, headers=headers, verify=False, timeout=10)
            
            if res.status_code in [200, 202]:
                data = res.json()
                logs = data.get('data', {}).get('affected_items', [])
                
                formatted_logs = []
                for log in logs:
                    timestamp = log.get('timestamp', '')
                    level = log.get('level', '')
                    message = log.get('description', '')
                    tag = log.get('tag', '')
                    formatted_logs.append(f"{timestamp} [{level}] [{tag}] {message.strip()}")
                
                return "\n".join(formatted_logs)
            else:
                return None
        except Exception as e:
            logger.error(f"Wazuh logs API error: {e}")
            return None
    
    def get_service_logs(self, service_name, lines=40):
        # Normalizza il nome del servizio in minuscolo per evitare errori dal frontend
        service_name = service_name.lower()
        if service_name not in MANAGED_SERVICES:
            return {
                'status': 'error',
                'error': f'Servizio {service_name} non trovato. Servizi disponibili: {", ".join(MANAGED_SERVICES.keys())}'
            }
        
        if service_name == 'wazuh':
            logs = self._get_wazuh_logs_api(lines)
            if logs:
                self._log_action('get_logs', 'wazuh', 'success', f'{lines} righe via API remoto')
                return {
                    'status': 'success',
                    'service': 'wazuh',
                    'logs': logs,
                    'lines': lines,
                    'remote': True
                }
            else:
                return {
                    'status': 'error',
                    'error': 'Impossibile ottenere log Wazuh via API'
                }
        
        systemd_service = MANAGED_SERVICES[service_name]
        
        try:
            # Docker-aware: leggi direttamente i file di log (case-insensitive)
            if os.path.exists('/.dockerenv'):
                log_map = {
                    'nanobot': 'nanobot.log',
                    'dashboard': 'web_app.log',
                    'soc': 'sync.log',
                    'xdr': 'xdr_audit.log',
                    'webhook': 'webhook_deploy.log',
                    'sniffer': 'ja3_raw_sniff.log',
                    'cron': 'cron_autonomous.log'
                }
                # Usa .lower() per gestire 'NANOBOT', 'DASHBOARD', ecc.
                log_file = log_map.get(service_name.lower(), 'nanobot.log')
                log_path = f'/opt/nanobot/logs/{log_file}'
                try:
                    with open(log_path, 'r') as lf:
                        all_lines = lf.readlines()
                        logs = ''.join(all_lines[-lines:])
                    self._log_action('get_logs', service_name, 'success', f'{lines} righe da file')
                    return {
                        'status': 'success',
                        'service': service_name,
                        'logs': logs,
                        'lines': lines
                    }
                except Exception as e:
                    return {'status': 'error', 'error': f'Errore lettura file log {log_file}: {str(e)}'}
            else:
                cmd = ['journalctl', '-u', systemd_service, '-n', str(lines), '--no-pager']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                logs = result.stdout
                self._log_action('get_logs', service_name, 'success', f'{lines} righe')
                return {
                    'status': 'success',
                    'service': service_name,
                    'logs': logs,
                    'lines': lines
                }
            else:
                return {
                    'status': 'error',
                    'error': f'Errore lettura log: {result.stderr}'
                }
        
        except subprocess.TimeoutExpired:
            return {'status': 'error', 'error': 'Timeout lettura log'}
        except Exception as e:
            return {'status': 'error', 'error': str(e)}
    
    def get_logs(self, service_name, lines=40):
        """
        Wrapper compatibile per il dispatcher.
        Chiama get_service_logs() e restituisce solo il testo dei log.
        """

        result = self.get_service_logs(service_name, lines)

        # Errore
        if result.get("status") != "success":
            return f"❌ Errore lettura log {service_name}: {result.get('error', 'errore sconosciuto')}"

        # Log Wazuh (API remota)
        if result.get("remote"):
            return result.get("logs", "Nessun log disponibile")

        # Log systemd
        return result.get("logs", "Nessun log disponibile")

    def restart_service(self, service_name):
        if service_name not in MANAGED_SERVICES:
            return {
                'status': 'error',
                'error': f'Servizio {service_name} non trovato'
            }
        
        if service_name == 'wazuh':
            return self._restart_wazuh_api()
        
        systemd_service = MANAGED_SERVICES[service_name]

        # Caso speciale: il servizio dashboard non può attendere in modo
        # sincrono il proprio riavvio, perché il processo che dovrebbe
        # rispondere è quello che viene terminato a metà. Lo lanciamo in
        # background e rispondiamo subito, senza attendere l'esito.
        if systemd_service == 'nanobot-dashboard.service':
            try:
                subprocess.Popen(
                    ['bash', '-c', 'sleep 1 && systemctl restart nanobot-dashboard.service'],
                    start_new_session=True
                )
                self._log_action('restart', service_name, 'success', 'Riavvio dashboard avviato in background')
                return {
                    'status': 'success',
                    'message': '✅ Riavvio dashboard avviato (la connessione potrebbe interrompersi per qualche secondo)',
                    'service': service_name
                }
            except Exception as e:
                self._log_action('restart', service_name, 'error', str(e))
                return {'status': 'error', 'error': f'Errore avvio riavvio dashboard: {e}'}
        
        try:
            cmd = ['systemctl', 'restart', systemd_service]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                status_cmd = ['systemctl', 'is-active', systemd_service]
                status_result = subprocess.run(status_cmd, capture_output=True, text=True)
                
                if status_result.stdout.strip() == 'active':
                    self._log_action('restart', service_name, 'success', 'Servizio riavviato correttamente')
                    return {
                        'status': 'success',
                        'message': f'✅ Servizio {service_name} riavviato correttamente',
                        'service': service_name
                    }
                else:
                    self._log_action('restart', service_name, 'warning', 'Riavviato ma status non attivo')
                    return {
                        'status': 'warning',
                        'message': f'⚠️ Servizio {service_name} riavviato ma status: {status_result.stdout.strip()}',
                        'service': service_name
                    }
            else:
                self._log_action('restart', service_name, 'error', result.stderr)
                return {
                    'status': 'error',
                    'error': f'Errore riavvio: {result.stderr}'
                }
        
        except subprocess.TimeoutExpired:
            self._log_action('restart', service_name, 'error', 'Timeout')
            return {'status': 'error', 'error': 'Timeout riavvio servizio'}
        except Exception as e:
            self._log_action('restart', service_name, 'error', str(e))
            return {'status': 'error', 'error': str(e)}
    
    def create_backup(self):
        """
        Backup leggero del progetto Nanobot SOC.
        Esclude backup, log, cache, venv, git e file pesanti.
        Compatibile con tutte le versioni di Python (no exclude=).
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_filename = f'nanobot_project_{timestamp}.tar.gz'
        backup_path = os.path.join(BACKUP_DIR, backup_filename)

        EXCLUDE_DIRS = {
            'backups',
            'logs',
            'cache',
            'venv',
            '.git'
        }

        EXCLUDE_EXT = (
            '.tar.gz',
            '.bak',
            '.db',
            '.db-wal',
            '.db-shm'
        )

        try:
            with tarfile.open(backup_path, 'w:gz') as tar:
                for root, dirs, files in os.walk(NANOBOT_ROOT):

                    # Escludi directory
                    dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]

                    for file in files:
                        # Escludi estensioni
                        if file.endswith(EXCLUDE_EXT):
                            continue

                        full_path = os.path.join(root, file)

                        # Percorso interno nel tar
                        arcname = os.path.relpath(full_path, NANOBOT_ROOT)
                        arcname = f"nanobot/{arcname}"

                        tar.add(full_path, arcname=arcname)

            size_bytes = os.path.getsize(backup_path)
            size_mb = size_bytes / (1024 * 1024)

            self._log_action('backup', 'project', 'success', f'{backup_filename} ({size_mb:.1f}MB)')

            return {
                'status': 'success',
                'message': f'Backup progetto creato: {backup_filename}',
                'backup_path': backup_path,
                'backup_filename': backup_filename,
                'size_mb': round(size_mb, 2),
                'timestamp': timestamp
            }

        except Exception as e:
            self._log_action('backup', 'project', 'error', str(e))
            return {'status': 'error', 'error': str(e)}
    
    def create_backup_full(self):
        """
        Backup completo del SOC.
        Include progetto, data, logs e cache.
        Esclude solo venv, .git e la cartella dei backup.
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_filename = f'nanobot_full_{timestamp}.tar.gz'
        backup_path = os.path.join(BACKUP_DIR, backup_filename)

        EXCLUDE_DIRS = {
            'backups',
            'venv',
            '.git'
        }

        EXCLUDE_EXT = (
            '.tar.gz',
            '.bak'
        )

        try:
            with tarfile.open(backup_path, 'w:gz') as tar:

                # 🔥 INCLUSIONE FORZATA DELLE CARTELLE CRITICHE
                INCLUDE_FORCE = [
                    os.path.join(NANOBOT_ROOT, 'data'),
                    os.path.join(NANOBOT_ROOT, 'logs'),
                    os.path.join(NANOBOT_ROOT, 'cache')
                ]

                for force_path in INCLUDE_FORCE:
                    if os.path.exists(force_path):
                        tar.add(force_path, arcname=f"nanobot/{os.path.basename(force_path)}")

                # 🔥 CAMMINA TUTTO IL RESTO DEL PROGETTO
                for root, dirs, files in os.walk(NANOBOT_ROOT):

                    dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]

                    for file in files:
                        if file.endswith(EXCLUDE_EXT):
                            continue

                        full_path = os.path.join(root, file)
                        arcname = os.path.relpath(full_path, NANOBOT_ROOT)
                        arcname = f"nanobot/{arcname}"

                        tar.add(full_path, arcname=arcname)

            size_bytes = os.path.getsize(backup_path)
            size_mb = size_bytes / (1024 * 1024)

            self._log_action('backup', 'full', 'success', f'{backup_filename} ({size_mb:.1f}MB)')

            return {
                'status': 'success',
                'message': f'Backup FULL creato: {backup_filename}',
                'backup_path': backup_path,
                'backup_filename': backup_filename,
                'size_mb': round(size_mb, 2),
                'timestamp': timestamp
            }

        except Exception as e:
            self._log_action('backup', 'full', 'error', str(e))
            return {'status': 'error', 'error': str(e)}

    def update_from_git(self):
        try:
            pull_cmd = ['git', '-C', NANOBOT_ROOT, 'pull', 'origin', 'master']
            pull_result = subprocess.run(pull_cmd, capture_output=True, text=True, timeout=60)
            
            if pull_result.returncode != 0:
                self._log_action('update', 'git', 'error', pull_result.stderr)
                return {'status': 'error', 'error': f'Git pull fallito: {pull_result.stderr}'}
            
            if 'Already up to date' in pull_result.stdout:
                return {
                    'status': 'success',
                    'message': '✅ Codice già aggiornato, nessun cambiamento'
                }
            
            services_to_restart = ['nanobot', 'dashboard', 'soc', 'xdr']
            restart_results = []
            
            for service in services_to_restart:
                restart_result = self.restart_service(service)
                restart_results.append({
                    'service': service,
                    'status': restart_result['status']
                })
            
            self._log_action('update', 'all', 'success', pull_result.stdout)
            
            return {
                'status': 'success',
                'message': '✅ Aggiornamento completato e servizi riavviati',
                'git_output': pull_result.stdout,
                'services_restarted': restart_results
            }
        
        except subprocess.TimeoutExpired:
            self._log_action('update', 'git', 'error', 'Timeout')
            return {'status': 'error', 'error': 'Timeout aggiornamento'}
        except Exception as e:
            self._log_action('update', 'all', 'error', str(e))
            return {'status': 'error', 'error': str(e)}
    
    def get_config(self):
        config = {
            'version': self._get_version(),
            'paths': self._get_paths(),
            'services_status': self._get_services_status(),
            'services_uptime': self._get_services_uptime(),
            'disk_usage': self._get_disk_usage(),
            'elastic': self._get_elastic_config(),
            'wazuh': self._get_wazuh_config(),
            'redis': self._get_redis_config(),
            'dashboard': self._get_dashboard_config(),
            'backups': self._get_backups_info()
        }

        # LOG
        self._log_action('get_config', 'all', 'success')

        # FORMATTAZIONE PER TELEGRAM
        out = []
        out.append("📦 **CONFIGURAZIONE SISTEMA**\n")

        out.append(f"🔖 Versione: {config['version']}\n")

        out.append("📁 **Percorsi**:")
        for k, v in config['paths'].items():
            out.append(f" - {k}: {v}")

        out.append("\n🧩 **Stato Servizi**:")
        for k, v in config['services_status'].items():
            out.append(f" - {k}: {v}")

        out.append("\n⏱️ **Uptime Servizi**:")
        for k, v in config['services_uptime'].items():
            out.append(f" - {k}: {v}")

        du = config['disk_usage']
        out.append("\n💽 **Disk Usage**:")
        out.append(f" - Progetto: {du['total_project']}")
        out.append(f" - Backups: {du['backups']}")
        out.append(f" - Free: {du['disk_free']}")
        out.append(f" - Uso: {du['disk_use_percent']}")

        el = config['elastic']
        out.append("\n🔍 **Elastic**:")
        out.append(f" - Stato: {el['status']}")
        out.append(f" - Cluster: {el.get('cluster_name', 'n/a')}")
        out.append(f" - Versione: {el.get('cluster_version', 'n/a')}")
        out.append(f" - Nodo: {el.get('node_name', 'n/a')}")
        out.append(f" - Health: {el.get('health_status', 'n/a')} {el.get('health_icon', '')}")

        wz = config['wazuh']
        out.append("\n🛡️ **Wazuh**:")
        out.append(f" - Stato: {wz['status']}")
        out.append(f" - Versione: {wz['version']}")
        out.append(f" - Messaggio: {wz['message']}")

        rd = config['redis']
        out.append("\n🧱 **Redis**:")
        out.append(f" - Stato: {rd['status']}")
        out.append(f" - Messaggio: {rd['message']}")

        db = config['dashboard']
        out.append("\n📊 **Dashboard**:")
        out.append(f" - Porta: {db['port']}")
        out.append(f" - Auth: {db['auth']}")
        out.append(f" - Stato: {db['status']}")

        bk = config['backups']
        out.append("\n💾 **Backups**:")
        out.append(f" - Count: {bk['count']}")
        out.append(f" - Ultimo: {bk['last_backup']}")
        out.append(f" - Tempo: {bk['last_backup_time']}")
        out.append(f" - Size: {bk['last_backup_size_mb']} MB")

        return "\n".join(out)
    
    def _get_version(self):
        try:
            result = subprocess.run(['git', '-C', NANOBOT_ROOT, 'describe', '--tags', '--always'], 
                                  capture_output=True, text=True)
            return result.stdout.strip() if result.returncode == 0 else 'unknown'
        except:
            return 'unknown'
    
    def _get_paths(self):
        return {
            'nanobot_root': NANOBOT_ROOT,
            'backup_dir': BACKUP_DIR,
            'audit_dir': AUDIT_DIR,
            'log_dir': LOG_DIR,
            'config_dir': os.path.join(NANOBOT_ROOT, 'config'),
            'data_dir': os.path.join(NANOBOT_ROOT, 'data')
        }
    
    def _get_services_status(self):
        status = {}
        for name, systemd_name in MANAGED_SERVICES.items():
            try:
                if name == 'wazuh':
                    token = self._get_wazuh_token()
                    if token:
                        headers = {"Authorization": f"Bearer {token}"}
                        res = requests.get(f"{WAZUH_API_URL}/manager/status", 
                                         headers=headers, verify=False, timeout=5)
                        if res.status_code in [200, 202]:
                            status[name] = 'active'
                        else:
                            status[name] = 'error'
                    else:
                        status[name] = 'unreachable'
                else:
                    result = subprocess.run(['systemctl', 'is-active', systemd_name], 
                                          capture_output=True, text=True)
                    status[name] = result.stdout.strip()
            except:
                status[name] = 'unknown'
        return status
    
    def _get_services_uptime(self):
        uptime = {}
        for name, systemd_name in MANAGED_SERVICES.items():
            try:
                if name == 'wazuh':
                    uptime[name] = 'remote'
                    continue
                
                status_cmd = ['systemctl', 'is-active', systemd_name]
                status_result = subprocess.run(status_cmd, capture_output=True, text=True)
                
                if status_result.stdout.strip() == 'active':
                    cmd = ['systemctl', 'show', systemd_name, '--property=ActiveEnterTimestamp']
                    result = subprocess.run(cmd, capture_output=True, text=True)
                    
                    if result.returncode == 0 and '=' in result.stdout:
                        timestamp_str = result.stdout.strip().split('=')[1]
                        if timestamp_str and timestamp_str != 'n/a':
                            try:
                                start_time = datetime.strptime(timestamp_str, '%a %Y-%m-%d %H:%M:%S %Z')
                                uptime_delta = datetime.now() - start_time
                                days = uptime_delta.days
                                hours, remainder = divmod(uptime_delta.seconds, 3600)
                                minutes, _ = divmod(remainder, 60)
                                uptime[name] = f"{days}d {hours}h {minutes}m"
                            except:
                                uptime[name] = 'unknown'
                        else:
                            uptime[name] = 'unknown'
                    else:
                        uptime[name] = 'unknown'
                else:
                    uptime[name] = 'inactive'
            except:
                uptime[name] = 'unknown'
        return uptime
    
    def _get_disk_usage(self):
        try:
            result = subprocess.run(['du', '-sh', NANOBOT_ROOT], 
                                  capture_output=True, text=True)
            total_size = result.stdout.split()[0] if result.returncode == 0 else 'unknown'
            
            result = subprocess.run(['du', '-sh', BACKUP_DIR], 
                                  capture_output=True, text=True)
            backup_size = result.stdout.split()[0] if result.returncode == 0 else 'unknown'
            
            result = subprocess.run(['df', '-h', NANOBOT_ROOT], 
                                  capture_output=True, text=True)
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                if len(lines) > 1:
                    parts = lines[1].split()
                    if len(parts) >= 5:
                        free_space = parts[3]
                        use_percent = parts[4]
                    else:
                        free_space = 'unknown'
                        use_percent = 'unknown'
                else:
                    free_space = 'unknown'
                    use_percent = 'unknown'
            else:
                free_space = 'unknown'
                use_percent = 'unknown'
            
            return {
                'total_project': total_size,
                'backups': backup_size,
                'disk_free': free_space,
                'disk_use_percent': use_percent
            }
        except:
            return {
                'total_project': 'unknown',
                'backups': 'unknown',
                'disk_free': 'unknown',
                'disk_use_percent': 'unknown'
            }
    
    def _get_elastic_config(self):
        try:
            try:
                import config
                from modules.secret_loader import get_elastic_pass
                
                elastic_host_full = getattr(config, 'ES_HOST', 'https://localhost:9200')
                elastic_user = getattr(config, 'ES_USER', 'elastic')
                elastic_pass = get_elastic_pass()
                
                if not elastic_pass:
                    return {
                        'status': 'error',
                        'message': '❌ Password Elastic non configurata'
                    }
                
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
                
                req = urllib.request.Request(elastic_host_full)
                credentials = base64.b64encode(f"{elastic_user}:{elastic_pass}".encode()).decode()
                req.add_header('Authorization', f'Basic {credentials}')
                req.add_header('Accept', 'application/json')
                
                with urllib.request.urlopen(req, timeout=5, context=ssl_context) as response:
                    if response.status == 200:
                        response_data = response.read().decode('utf-8')
                        try:
                            json_data = json.loads(response_data)
                            
                            cluster_name = json_data.get('cluster_name', 'unknown')
                            version_info = json_data.get('version', {})
                            version_number = version_info.get('number', 'unknown')
                            node_name = json_data.get('name', 'unknown')
                            
                            health_url = f"{elastic_host_full}/_cluster/health"
                            health_req = urllib.request.Request(health_url)
                            health_req.add_header('Authorization', f'Basic {credentials}')
                            health_req.add_header('Accept', 'application/json')
                            
                            with urllib.request.urlopen(health_req, timeout=5, context=ssl_context) as health_response:
                                health_data = json.loads(health_response.read().decode('utf-8'))
                                health_status = health_data.get('status', 'unknown')
                                number_of_nodes = health_data.get('number_of_nodes', 0)
                                number_of_data_nodes = health_data.get('number_of_data_nodes', 0)
                                active_shards = health_data.get('active_shards', 0)
                                
                                if health_status == 'green':
                                    status_icon = '✅'
                                elif health_status == 'yellow':
                                    status_icon = '⚠️'
                                else:
                                    status_icon = '❌'
                                
                                return {
                                    'status': 'connected',
                                    'endpoint': elastic_host_full,
                                    'cluster_name': cluster_name,
                                    'cluster_version': version_number,
                                    'node_name': node_name,
                                    'health_status': health_status,
                                    'health_icon': status_icon,
                                    'number_of_nodes': number_of_nodes,
                                    'number_of_data_nodes': number_of_data_nodes,
                                    'active_shards': active_shards,
                                    'message': f'{status_icon} Cluster: {cluster_name} v{version_number} ({health_status})'
                                }
                        except json.JSONDecodeError:
                            return {
                                'status': 'partial',
                                'endpoint': elastic_host_full,
                                'message': '⚠️ Connesso ma risposta JSON non valida'
                            }
            except urllib.error.URLError as e:
                return {
                    'status': 'disconnected',
                    'endpoint': elastic_host_full if 'elastic_host_full' in locals() else 'unknown',
                    'message': f'❌ Non raggiungibile: {str(e.reason)}'
                }
            except Exception as e:
                return {
                    'status': 'error',
                    'endpoint': elastic_host_full if 'elastic_host_full' in locals() else 'unknown',
                    'message': f'❌ Errore: {str(e)}'
                }
        
        except Exception as e:
            return {'status': 'error', 'message': f'❌ Errore configurazione: {str(e)}'}
    
    def _get_wazuh_config(self):
        try:
            token = self._get_wazuh_token()
            if token:
                headers = {"Authorization": f"Bearer {token}"}
                res = requests.get(f"{WAZUH_API_URL}/manager/status", 
                                 headers=headers, verify=False, timeout=5)
                if res.status_code in [200, 202]:
                    return {
                        'status': 'running',
                        'version': 'remote',
                        'message': '✅ Wazuh Manager attivo (remoto 192.168.1.52)'
                    }
                else:
                    return {
                        'status': 'error',
                        'version': 'remote',
                        'message': '❌ Wazuh API non risponde'
                    }
            else:
                return {
                    'status': 'unreachable',
                    'version': 'remote',
                    'message': '❌ Impossibile connettersi a Wazuh API'
                }
        except:
            return {'status': 'error', 'version': 'remote', 'message': '❌ Errore connessione Wazuh'}
    
    def _get_redis_config(self):
        try:
            result = subprocess.run(['which', 'redis-server'], capture_output=True, text=True)
            if result.returncode != 0:
                return {
                    'status': 'not_installed',
                    'message': '❌ Redis non installato'
                }
            
            result = subprocess.run(['which', 'redis-cli'], capture_output=True, text=True)
            if result.returncode != 0:
                return {
                    'status': 'cli_missing',
                    'message': '⚠️ Redis installato ma redis-cli mancante'
                }
            
            result = subprocess.run(['systemctl', 'is-active', 'redis-server.service'], 
                                  capture_output=True, text=True)
            service_status = result.stdout.strip()
            
            if service_status == 'inactive':
                return {
                    'status': 'stopped',
                    'message': '⚠️ Installato ma servizio fermo'
                }
            
            result = subprocess.run(['redis-cli', 'ping'], capture_output=True, text=True, timeout=3)
            if 'PONG' in result.stdout:
                try:
                    info_result = subprocess.run(['redis-cli', 'info', 'server'], 
                                               capture_output=True, text=True, timeout=3)
                    info_lines = info_result.stdout.split('\n')
                    
                    redis_version = 'unknown'
                    uptime_seconds = 0
                    
                    for line in info_lines:
                        if line.startswith('redis_version:'):
                            redis_version = line.split(':')[1].strip()
                        elif line.startswith('uptime_in_seconds:'):
                            uptime_seconds = int(line.split(':')[1].strip())
                    
                    if uptime_seconds > 0:
                        days = uptime_seconds // 86400
                        hours = (uptime_seconds % 86400) // 3600
                        minutes = (uptime_seconds % 3600) // 60
                        uptime_str = f"{days}d {hours}h {minutes}m"
                    else:
                        uptime_str = 'unknown'
                    
                    return {
                        'status': 'connected',
                        'version': redis_version,
                        'uptime': uptime_str,
                        'message': f'✅ Redis v{redis_version} connesso'
                    }
                except:
                    return {
                        'status': 'connected',
                        'version': 'unknown',
                        'uptime': 'unknown',
                        'message': '✅ Connesso e rispondente'
                    }
            else:
                return {
                    'status': 'disconnected',
                    'message': '❌ Installato ma non risponde'
                }
        except Exception as e:
            return {'status': 'error', 'message': f'❌ Errore: {str(e)}'}
    
    def _get_dashboard_config(self):
        try:
            return {
                'port': 8000,
                'auth': 'basic',
                'status': 'configured',
                'message': '✅ Dashboard web attiva'
            }
        except:
            return {'status': 'error', 'message': '❌ Errore configurazione'}
    
    def _get_backups_info(self):
        try:
            backup_files = [f for f in os.listdir(BACKUP_DIR) if f.endswith('.tar.gz')]
            backup_count = len(backup_files)
            
            if backup_files:
                backup_files.sort(reverse=True)
                last_backup = backup_files[0]
                last_backup_path = os.path.join(BACKUP_DIR, last_backup)
                last_backup_time = datetime.fromtimestamp(os.path.getmtime(last_backup_path))
                last_backup_size = os.path.getsize(last_backup_path) / (1024 * 1024)
                
                return {
                    'count': backup_count,
                    'last_backup': last_backup,
                    'last_backup_time': last_backup_time.strftime('%Y-%m-%d %H:%M'),
                    'last_backup_size_mb': round(last_backup_size, 2)
                }
            else:
                return {
                    'count': 0,
                    'last_backup': 'none',
                    'last_backup_time': 'never',
                    'last_backup_size_mb': 0
                }
        except:
            return {
                'count': 'unknown',
                'last_backup': 'unknown',
                'last_backup_time': 'unknown',
                'last_backup_size_mb': 'unknown'
            }


service_manager = ServiceManager()


# ============================================================================
# Funzioni sciolte (compatibilità con import diretti in web/app.py)
# Recuperate dalla versione più recente del modulo, prima del merge.
# ============================================================================
SERVICES = {
    "nanobot": "nanobot.service",
    "dashboard": "nanobot-dashboard.service",
    "soc": "nanobot-soc.service",
    "xdr": "nanobot-xdr.service",
    "webhook": "nanobot-webhook.service"
}

def service_status(name):
    try:
        svc = SERVICES.get(name)
        if not svc:
            return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = "active" if os.path.exists("/.dockerenv") else subprocess.check_output(["systemctl", "is-active", svc], stderr=subprocess.STDOUT).decode().strip()
        if out == "active": return {"status": "OK", "detail": "Attivo"}
        elif out == "inactive": return {"status": "WARN", "detail": "Inattivo"}
        else: return {"status": "CRIT", "detail": out}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_uptime(name):
    try:
        svc = SERVICES.get(name)
        if not svc: return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = "ActiveEnterTimestamp=n/a (Docker)" if os.path.exists("/.dockerenv") else subprocess.check_output(["systemctl", "show", svc, "--property=ActiveEnterTimestamp"], stderr=subprocess.STDOUT).decode().strip()
        ts = out.split("=", 1)[1] if "=" in out else "N/A"
        return {"status": "OK", "detail": ts}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_usage(name):
    try:
        svc = SERVICES.get(name)
        if not svc: return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = "CPU: 0% | RAM: 0% (Docker)" if os.path.exists("/.dockerenv") else subprocess.check_output(["systemctl", "status", svc], stderr=subprocess.STDOUT).decode()
        import re as _re
        cpu = _re.search(r"CPU:\s+([0-9\.]+)s", out)
        mem = _re.search(r"Memory:\s+([0-9\.]+)([GMK]?)", out)
        mem_val = mem.group(1) if mem else "N/A"
        mem_unit = mem.group(2) if mem else ""
        return {"status": "OK", "cpu": cpu.group(1) if cpu else "N/A", "mem": f"{mem_val}{mem_unit}"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_logs(name, lines=30):
    try:
        # Delega alla logica Docker-aware già testata in ServiceManager
        sm = ServiceManager()
        result = sm.get_service_logs(name, lines)
        if result.get('status') == 'success':
            return {"status": "OK", "detail": result.get('logs', '')}
        else:
            return {"status": "CRIT", "detail": result.get('error', 'Errore sconosciuto')}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def restart_pipeline():
    try:
        subprocess.check_output(["sudo", "systemctl", "restart", "suricata"])
        subprocess.check_output(["sudo", "systemctl", "restart", "elasticsearch"])
        subprocess.check_output(["sudo", "systemctl", "restart", "nanobot-dashboard.service"])
        return {"status": "OK", "detail": "Pipeline Suricata -> Elastic -> Dashboard riavviata"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def get_global_health():
    from modules.healthcheck import run_healthcheck
    hc = run_healthcheck()
    return {
        "nanobot": hc["bot"]["status"],
        "dashboard": hc["dashboard"]["status"],
        "soc": hc["suricata"]["status"],
        "xdr": hc["elastic"]["status"],
        "webhook": "OK"
    }

def service_restart(name):
    try:
        svc = SERVICES.get(name)
        if not svc:
            return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        subprocess.check_output(["sudo", "systemctl", "restart", svc])
        return {"status": "OK", "detail": "Riavviato con successo"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

# Alias di compatibilità: nanobot.py chiama service_manager.perform_update(),
# la classe storica lo chiama update_from_git()
ServiceManager.perform_update = ServiceManager.update_from_git

def service_overview():
    """Restituisce stato, uptime e usage di tutti i servizi in un'unica chiamata"""
    result = {}
    for short_name in SERVICES.keys():
        status_data = service_status(short_name)
        uptime_data = service_uptime(short_name)
        usage_data = service_usage(short_name)
        
        result[short_name] = {
            "status": status_data.get("status", "CRIT"),
            "detail": status_data.get("detail", "N/A"),
            "uptime": uptime_data.get("detail", "N/A"),
            "cpu": usage_data.get("cpu", "N/A"),
            "mem": usage_data.get("mem", "N/A")
        }
    return result
