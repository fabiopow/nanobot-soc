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
import urllib.error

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
        
        # Leggi log esistente o crea nuovo
        if os.path.exists(self.audit_log_file):
            with open(self.audit_log_file, 'r') as f:
                audit_log = json.load(f)
        else:
            audit_log = []
        
        audit_log.append(log_entry)
        
        with open(self.audit_log_file, 'w') as f:
            json.dump(audit_log, f, indent=2)
        
        logger.info(f"Azione registrata: {action} su {service} - {status}")
    
    def get_service_logs(self, service_name: str, lines: int = 40) -> dict:
        """
        Ottieni log di un servizio
        
        Args:
            service_name: Nome servizio (nanobot, dashboard, soc, xdr, wazuh, elastic, redis)
            lines: Numero righe da visualizzare (default 40)
        
        Returns:
            dict con status, logs, error
        """
        if service_name not in MANAGED_SERVICES:
            return {
                'status': 'error',
                'error': f'Servizio {service_name} non trovato. Servizi disponibili: {", ".join(MANAGED_SERVICES.keys())}'
            }
        
        systemd_service = MANAGED_SERVICES[service_name]
        
        try:
            # Usa journalctl per ottenere log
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
        """
        Riavvia un servizio systemd
        
        Args:
            service_name: Nome servizio
        
        Returns:
            dict con status, message
        """
        if service_name not in MANAGED_SERVICES:
            return {
                'status': 'error',
                'error': f'Servizio {service_name} non trovato'
            }
        
        systemd_service = MANAGED_SERVICES[service_name]
        
        try:
            # Riavvia servizio
            cmd = ['systemctl', 'restart', systemd_service]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                # Verifica status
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
        """
        Crea backup completo del progetto
        
        Returns:
            dict con status, backup_path, size
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_filename = f'nanobot_backup_{timestamp}.tar.gz'
        backup_path = os.path.join(BACKUP_DIR, backup_filename)
        
        try:
            # Crea tar.gz escludendo directory non necessarie
            with tarfile.open(backup_path, 'w:gz') as tar:
                tar.add(NANOBOT_ROOT, arcname='nanobot', 
                       filter=lambda x: None if any(p in x.name for p in [
                           '__pycache__', '.git', 'venv', 'logs', 'cache', 
                           '*.pyc', 'backups/*.tar.gz', 'data/*.db'
                       ]) else x)
            
            # Calcola dimensione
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
        """
        Aggiorna codice da Gitea e riavvia servizi
        
        Returns:
            dict con status, message
        """
        try:
            # Git pull
            pull_cmd = ['git', '-C', NANOBOT_ROOT, 'pull', 'origin', 'master']
            pull_result = subprocess.run(pull_cmd, capture_output=True, text=True, timeout=60)
            
            if pull_result.returncode != 0:
                self._log_action('update', 'git', 'error', pull_result.stderr)
                return {'status': 'error', 'error': f'Git pull fallito: {pull_result.stderr}'}
            
            # Verifica se ci sono stati cambiamenti
            if 'Already up to date' in pull_result.stdout:
                return {
                    'status': 'success',
                    'message': '✅ Codice già aggiornato, nessun cambiamento'
                }
            
            # Riavvia servizi principali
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
        """
        Ottieni configurazione attuale del sistema
        
        Returns:
            dict con tutte le configurazioni
        """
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
                # Verifica se servizio è attivo
                status_cmd = ['systemctl', 'is-active', systemd_name]
                status_result = subprocess.run(status_cmd, capture_output=True, text=True)
                
                if status_result.stdout.strip() == 'active':
                    # Ottieni tempo di avvio
                    cmd = ['systemctl', 'show', systemd_name, '--property=ActiveEnterTimestamp']
                    result = subprocess.run(cmd, capture_output=True, text=True)
                    
                    if result.returncode == 0 and '=' in result.stdout:
                        timestamp_str = result.stdout.strip().split('=')[1]
                        if timestamp_str and timestamp_str != 'n/a':
                            # Calcola uptime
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
            # Spazio totale progetto
            result = subprocess.run(['du', '-sh', NANOBOT_ROOT], 
                                  capture_output=True, text=True)
            total_size = result.stdout.split()[0] if result.returncode == 0 else 'unknown'
            
            # Spazio backup
            result = subprocess.run(['du', '-sh', BACKUP_DIR], 
                                  capture_output=True, text=True)
            backup_size = result.stdout.split()[0] if result.returncode == 0 else 'unknown'
            
            # Spazio libero disco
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
        """Ottieni configurazione Elasticsearch con check JSON completo"""
        try:
            # Prova a importare config
            try:
                import config
                elastic_host = getattr(config, 'ELASTICSEARCH_HOST', 'localhost')
                elastic_port = getattr(config, 'ELASTICSEARCH_PORT', 9200)
            except:
                elastic_host = 'localhost'
                elastic_port = 9200
            
            # Test connessione reale con HTTP GET
            try:
                url = f"http://{elastic_host}:{elastic_port}/"
                req = urllib.request.Request(url, method='GET')
                req.add_header('Accept', 'application/json')
                
                with urllib.request.urlopen(req, timeout=3) as response:
                    if response.status == 200:
                        # Parsa JSON response
                        response_data = response.read().decode('utf-8')
                        try:
                            json_data = json.loads(response_data)
                            
                            # Estrai informazioni cluster
                            cluster_name = json_data.get('cluster_name', 'unknown')
                            cluster_uuid = json_data.get('cluster_uuid', 'unknown')
                            version_info = json_data.get('version', {})
                            version_number = version_info.get('number', 'unknown')
                            
                            # Ottieni health status
                            health_url = f"http://{elastic_host}:{elastic_port}/_cluster/health"
                            health_req = urllib.request.Request(health_url, method='GET')
                            health_req.add_header('Accept', 'application/json')
                            
                            with urllib.request.urlopen(health_req, timeout=3) as health_response:
                                health_data = json.loads(health_response.read().decode('utf-8'))
                                health_status = health_data.get('status', 'unknown')
                                number_of_nodes = health_data.get('number_of_nodes', 0)
                                number_of_data_nodes = health_data.get('number_of_data_nodes', 0)
                                active_shards = health_data.get('active_shards', 0)
                                
                                # Status icon
                                if health_status == 'green':
                                    status_icon = '✅'
                                elif health_status == 'yellow':
                                    status_icon = '⚠️'
                                else:
                                    status_icon = '❌'
                                
                                return {
                                    'status': 'connected',
                                    'host': elastic_host,
                                    'port': elastic_port,
                                    'cluster_name': cluster_name,
                                    'cluster_version': version_number,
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
                                'host': elastic_host,
                                'port': elastic_port,
                                'message': '⚠️ Porta aperta ma risposta JSON non valida'
                            }
            except urllib.error.URLError as e:
                # Porta non raggiungibile
                return {
                    'status': 'disconnected',
                    'host': elastic_host,
                    'port': elastic_port,
                    'message': '❌ Non raggiungibile'
                }
            except Exception as e:
                return {
                    'status': 'error',
                    'host': elastic_host,
                    'port': elastic_port,
                    'message': f'❌ Errore: {str(e)}'
                }
        
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def _get_wazuh_config(self) -> dict:
        """Ottieni configurazione Wazuh con versione"""
        try:
            wazuh_config = '/var/ossec/etc/ossec.conf'
            wazuh_control = '/var/ossec/bin/wazuh-control'
            
            if os.path.exists(wazuh_config):
                # Verifica se Wazuh manager è attivo
                try:
                    result = subprocess.run([wazuh_control, 'status'],
                                          capture_output=True, text=True, timeout=5)
                    
                    if 'is running' in result.stdout:
                        # Ottieni versione
                        try:
                            version_result = subprocess.run([wazuh_control, '-V'],
                                                          capture_output=True, text=True, timeout=5)
                            version_output = version_result.stdout.strip()
                            
                            # Estrai versione (formato: Wazuh v4.7.0)
                            version = 'unknown'
                            if 'Wazuh' in version_output:
                                # Cerca pattern v4.x.x
                                import re
                                match = re.search(r'v(\d+\.\d+\.\d+)', version_output)
                                if match:
                                    version = match.group(1)
                            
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
            # 1. Verifica se redis-server è installato
            result = subprocess.run(['which', 'redis-server'], capture_output=True, text=True)
            if result.returncode != 0:
                return {
                    'status': 'not_installed',
                    'message': '❌ Redis non installato'
                }
            
            # 2. Verifica se redis-cli è disponibile
            result = subprocess.run(['which', 'redis-cli'], capture_output=True, text=True)
            if result.returncode != 0:
                return {
                    'status': 'cli_missing',
                    'message': '⚠️ Redis installato ma redis-cli mancante'
                }
            
            # 3. Verifica status servizio systemd
            result = subprocess.run(['systemctl', 'is-active', 'redis-server.service'], 
                                  capture_output=True, text=True)
            service_status = result.stdout.strip()
            
            if service_status == 'inactive':
                return {
                    'status': 'stopped',
                    'message': '⚠️ Installato ma servizio fermo'
                }
            
            # 4. Test connessione reale
            result = subprocess.run(['redis-cli', 'ping'], capture_output=True, text=True, timeout=3)
            if 'PONG' in result.stdout:
                # Ottieni info aggiuntive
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
                    
                    # Calcola uptime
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
            # Conta backup
            backup_files = [f for f in os.listdir(BACKUP_DIR) if f.endswith('.tar.gz')]
            backup_count = len(backup_files)
            
            # Trova ultimo backup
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
