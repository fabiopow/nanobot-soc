"""
Nanobot SOC - Service Manager Module
Gestione completa servizi SOC via Telegram e Dashboard
"""
import subprocess
import os
import json
import tarfile
import socket
from datetime import datetime
from pathlib import Path
import logging
import sys
import urllib.request
import requests
from requests.auth import HTTPBasicAuth
import urllib.error
import base64
import ssl

# Aggiungi /opt/nanobot al path per importare config
sys.path.insert(0, '/opt/nanobot')

# Configurazione logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Servizi gestibili
MANAGED_SERVICES = {
    'nanobot': 'nanobot.service',
    'dashboard': 'nanobot-dashboard.service',
    'soc': 'nanobot-soc.service',
    'xdr': 'nanobot-xdr.service',
    'wazuh': 'wazuh-manager.service',
    'elastic': 'elasticsearch.service',
    'redis': 'redis-server.service'
}

# Directory paths
NANOBOT_ROOT = '/opt/nanobot'
BACKUP_DIR = '/opt/nanobot/backups'
AUDIT_DIR = '/opt/nanobot/audit_system/service_logs'
LOG_DIR = '/var/log'


# Wazuh API configuration (remote server 192.168.1.52)
WAZUH_API_URL = "https://192.168.1.52:55000"

# Crea directory se non esistono
os.makedirs(BACKUP_DIR, exist_ok=True)
os.makedirs(AUDIT_DIR, exist_ok=True)


class ServiceManager:
    """Gestione completa servizi SOC"""
    
    def __init__(self):
        self.audit_log_file = os.path.join(AUDIT_DIR, f"service_audit_{datetime.now().strftime('%Y%m%d')}.json")
    
    def _log_action(self, action: str, service: str, status: str, details: str = ""):
        """Registra azione nel log audit"""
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
        """Ottieni token JWT per Wazuh API"""
        try:
            from modules.secret_loader import get_wazuh_user, get_wazuh_password
            user = get_wazuh_user()
            password = get_wazuh_password()
            
            url = f"{WAZUH_API_URL}/security/user/authenticate?raw=true"
            res = requests.post(url, auth=HTTPBasicAuth(user, password), verify=False, timeout=5)
            
            if res.status_code == 200:
                return res.text
            else:
                logger.error(f"Wazuh auth failed: {res.status_code}")
                return None
        except Exception as e:
            logger.error(f"Wazuh token error: {e}")
            return None
    
    def _restart_wazuh_api(self):
        """Riavvia Wazuh Manager via API (remoto 192.168.1.52)"""
        try:
            token = self._get_wazuh_token()
            if not token:
                return {
                    'status': 'error',
                    'error': 'Impossibile autenticarsi con Wazuh API'
                }
            
            headers = {"Authorization": f"Bearer {token}"}
            url = f"{WAZUH_API_URL}/manager/restart"
            
            res = requests.put(url, headers=headers, verify=False, timeout=30)
            
            if res.status_code == 200:
                data = res.json()
                if data.get('data', {}).get('affected_items', [{}])[0].get('status') == 'restarting':
                    self._log_action('restart', 'wazuh', 'success', 'Restart via API remoto')
                    return {
                        'status': 'success',
                        'message': '✅ Wazuh Manager riavviato (remoto 192.168.1.52)',
                        'service': 'wazuh',
                        'remote': True
                    }
                else:
                    return {
                        'status': 'warning',
                        'message': '⚠️ Wazuh restart inviato ma status sconosciuto',
                        'service': 'wazuh',
                        'remote': True
                    }
            else:
                return {
                    'status': 'error',
                    'error': f'Wazuh API error: {res.status_code}'
                }
        except Exception as e:
            return {
                'status': 'error',
                'error': f'Wazuh API exception: {str(e)}'
            }
    
    def _get_wazuh_logs_api(self, lines=40):
        """Ottieni log Wazuh via API (remoto)"""
        try:
            token = self._get_wazuh_token()
            if not token:
                return None
            
            headers = {"Authorization": f"Bearer {token}"}
            url = f"{WAZUH_API_URL}/manager/logs?limit={lines}&sort=-timestamp"
            
            res = requests.get(url, headers=headers, verify=False, timeout=10)
            
            if res.status_code == 200:
                data = res.json()
                logs = data.get('data', {}).get('affected_items', [])
                
                # Formatta log
                formatted_logs = []
                for log in logs:
                    timestamp = log.get('timestamp', '')
                    level = log.get('level', '')
                    message = log.get('message', '')
                    formatted_logs.append(f"{timestamp} [{level}] {message}")
                
                return '
'.join(formatted_logs)
            else:
                return None
        except Exception as e:
            logger.error(f"Wazuh logs API error: {e}")
            return None

    def get_service_logs(self, service_name: str, lines: int = 40) -> dict:
        """Ottieni log di un servizio"""
        if service_name not in MANAGED_SERVICES:
            return {
                'status': 'error',
                'error': f'Servizio {service_name} non trovato. Servizi disponibili: {", ".join(MANAGED_SERVICES.keys())}'
            }
        
        # Wazuh è remoto, usa API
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
        
        # Servizi locali usano journalctl
        systemd_service = MANAGED_SERVICES[service_name]
        
        try:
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
    
    def restart_service(self, service_name: str) -> dict:
        """Riavvia un servizio systemd"""
        if service_name not in MANAGED_SERVICES:
            return {
                'status': 'error',
                'error': f'Servizio {service_name} non trovato'
            }
        
        # Wazuh è remoto, usa API
        if service_name == 'wazuh':
            return self._restart_wazuh_api()
        
        # Servizi locali usano systemctl
        systemd_service = MANAGED_SERVICES[service_name]
        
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
    
    def create_backup(self) -> dict:
        """Crea backup completo del progetto"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_filename = f'nanobot_backup_{timestamp}.tar.gz'
        backup_path = os.path.join(BACKUP_DIR, backup_filename)
        
        try:
            with tarfile.open(backup_path, 'w:gz') as tar:
                tar.add(NANOBOT_ROOT, arcname='nanobot', 
                       filter=lambda x: None if any(p in x.name for p in [
                           '__pycache__', '.git', 'venv', 'logs', 'cache', 
                           '*.pyc', 'backups/*.tar.gz', 'data/*.db'
                       ]) else x)
            
            size_bytes = os.path.getsize(backup_path)
            size_mb = size_bytes / (1024 * 1024)
            
            self._log_action('backup', 'all', 'success', f'{backup_filename} ({size_mb:.1f}MB)')
            
            return {
                'status': 'success',
                'message': f'✅ Backup creato: {backup_filename}',
                'backup_path': backup_path,
                'backup_filename': backup_filename,
                'size_mb': round(size_mb, 2),
                'timestamp': timestamp
            }
        
        except Exception as e:
            self._log_action('backup', 'all', 'error', str(e))
            return {'status': 'error', 'error': str(e)}
    
    def update_from_git(self) -> dict:
        """Aggiorna codice da Gitea e riavvia servizi"""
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
    
    def get_config(self) -> dict:
        """Ottieni configurazione attuale del sistema"""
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
        
        self._log_action('get_config', 'all', 'success')
        return {'status': 'success', 'config': config}
    
    def _get_version(self) -> str:
        """Ottieni versione Nanobot"""
        try:
            result = subprocess.run(['git', '-C', NANOBOT_ROOT, 'describe', '--tags', '--always'], 
                                  capture_output=True, text=True)
            return result.stdout.strip() if result.returncode == 0 else 'unknown'
        except:
            return 'unknown'
    
    def _get_paths(self) -> dict:
        """Ottieni percorsi principali"""
        return {
            'nanobot_root': NANOBOT_ROOT,
            'backup_dir': BACKUP_DIR,
            'audit_dir': AUDIT_DIR,
            'log_dir': LOG_DIR,
            'config_dir': os.path.join(NANOBOT_ROOT, 'config'),
            'data_dir': os.path.join(NANOBOT_ROOT, 'data')
        }
    
    def _get_services_status(self) -> dict:
        """Ottieni status di tutti i servizi"""
        status = {}
        for name, systemd_name in MANAGED_SERVICES.items():
            try:
                # Wazuh è remoto, controlla via API
                if name == 'wazuh':
                    token = self._get_wazuh_token()
                    if token:
                        headers = {"Authorization": f"Bearer {token}"}
                        res = requests.get(f"{WAZUH_API_URL}/manager/status", 
                                         headers=headers, verify=False, timeout=5)
                        if res.status_code == 200:
                            data = res.json()
                            wazuh_status = data.get('data', {}).get('affected_items', [{}])[0].get('wazuh-manager', '')
                            status[name] = 'active' if 'running' in wazuh_status.lower() else 'inactive'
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
    
    def _get_services_uptime(self) -> dict:
        """Ottieni uptime di tutti i servizi attivi"""
        uptime = {}
        for name, systemd_name in MANAGED_SERVICES.items():
            try:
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
    
    def _get_disk_usage(self) -> dict:
        """Ottieni utilizzo disco"""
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
    
    def _get_elastic_config(self) -> dict:
        """Ottieni configurazione Elasticsearch con HTTPS e autenticazione"""
        try:
            # Importa credenziali
            try:
                import config
                from modules.secret_loader import get_elastic_pass
                
                # Usa ES_HOST dalla config (https://localhost:9200)
                elastic_host_full = getattr(config, 'ES_HOST', 'https://localhost:9200')
                elastic_user = getattr(config, 'ES_USER', 'elastic')
                elastic_pass = get_elastic_pass()
                
                if not elastic_pass:
                    return {
                        'status': 'error',
                        'message': '❌ Password Elastic non configurata'
                    }
                
                # Crea contesto SSL che ignora certificati self-signed
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
                
                # Test connessione root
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
                            
                            # Ottieni health status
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
    
    def _get_wazuh_config(self) -> dict:
        """Ottieni configurazione Wazuh con versione"""
        try:
            wazuh_config = '/var/ossec/etc/ossec.conf'
            wazuh_control = '/var/ossec/bin/wazuh-control'
            
            if os.path.exists(wazuh_config):
                try:
                    result = subprocess.run([wazuh_control, 'status'],
                                          capture_output=True, text=True, timeout=5)
                    
                    if 'is running' in result.stdout:
                        try:
                            version_result = subprocess.run([wazuh_control, 'info', '-v'],
                                                          capture_output=True, text=True, timeout=5)
                            version_output = version_result.stdout.strip()
                            
                            version = 'unknown'
                            if version_output.startswith('v'):
                                version = version_output[1:]
                            
                            return {
                                'status': 'running',
                                'version': version,
                                'path': wazuh_config,
                                'message': f'✅ Wazuh v{version} attivo'
                            }
                        except:
                            return {
                                'status': 'running',
                                'version': 'unknown',
                                'path': wazuh_config,
                                'message': '✅ Wazuh manager attivo'
                            }
                    else:
                        return {
                            'status': 'stopped',
                            'version': 'unknown',
                            'path': wazuh_config,
                            'message': '⚠️ Configurato ma non attivo'
                        }
                except:
                    return {
                        'status': 'configured',
                        'version': 'unknown',
                        'path': wazuh_config,
                        'message': '⚠️ Configurato ma status sconosciuto'
                    }
            return {'status': 'not found', 'version': 'unknown', 'message': '❌ File configurazione non trovato'}
        except:
            return {'status': 'error', 'version': 'unknown', 'message': '❌ Errore lettura configurazione'}
    
    def _get_redis_config(self) -> dict:
        """Ottieni configurazione Redis con detection avanzata"""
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
    
    def _get_dashboard_config(self) -> dict:
        """Ottieni configurazione dashboard"""
        try:
            return {
                'port': 8000,
                'auth': 'basic',
                'status': 'configured',
                'message': '✅ Dashboard web attiva'
            }
        except:
            return {'status': 'error', 'message': '❌ Errore configurazione'}
    
    def _get_backups_info(self) -> dict:
        """Ottieni informazioni sui backup"""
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


# Istanza globale
service_manager = ServiceManager()
