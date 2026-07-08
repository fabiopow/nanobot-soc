"""
Nanobot SOC - Service Manager Module
Gestione completa servizi SOC via Telegram e Dashboard
"""
import subprocess
import os
import json
import tarfile
from datetime import datetime
from pathlib import Path
import logging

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
            'elastic': self._get_elastic_config(),
            'wazuh': self._get_wazuh_config(),
            'redis': self._get_redis_config(),
            'dashboard': self._get_dashboard_config()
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
    
    def _get_elastic_config(self) -> dict:
        """Ottieni configurazione Elasticsearch"""
        try:
            config_file = os.path.join(NANOBOT_ROOT, 'config.py')
            with open(config_file, 'r') as f:
                content = f.read()
            
            # Estrai config (semplificato)
            return {
                'host': 'localhost:9200',
                'status': 'configured' if 'ELASTICSEARCH' in content else 'not found'
            }
        except:
            return {'status': 'error'}
    
    def _get_wazuh_config(self) -> dict:
        """Ottieni configurazione Wazuh"""
        try:
            wazuh_config = '/var/ossec/etc/ossec.conf'
            if os.path.exists(wazuh_config):
                return {'status': 'configured', 'path': wazuh_config}
            return {'status': 'not found'}
        except:
            return {'status': 'error'}
    
    def _get_redis_config(self) -> dict:
        """Ottieni configurazione Redis"""
        try:
            result = subprocess.run(['redis-cli', 'ping'], capture_output=True, text=True)
            return {'status': 'running' if 'PONG' in result.stdout else 'stopped'}
        except:
            return {'status': 'not installed'}
    
    def _get_dashboard_config(self) -> dict:
        """Ottieni configurazione dashboard"""
        try:
            return {
                'port': 8000,
                'auth': 'basic',
                'status': 'configured'
            }
        except:
            return {'status': 'error'}


# Istanza globale
service_manager = ServiceManager()
