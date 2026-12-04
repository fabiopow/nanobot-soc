"""
SOAR Engine - Security Orchestration, Automation and Response
Gestisce auto-ban, whitelist, notifiche automatiche
"""

import json
import subprocess
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
import urllib.request

logger = logging.getLogger(__name__)

DATA_DIR = Path('/opt/nanobot/data')
BANS_FILE = DATA_DIR / 'soar_bans.json'
WHITELIST_FILE = DATA_DIR / 'soar_whitelist.json'
CONFIG_FILE = DATA_DIR / 'soar_config.json'
LOG_FILE = DATA_DIR / 'soar_actions.log'

# Inizializza file se non esistono
for f in [BANS_FILE, WHITELIST_FILE, CONFIG_FILE]:
    if not f.exists():
        f.write_text('{}' if f != WHITELIST_FILE else '[]')


def load_config() -> Dict:
    """Carica configurazione SOAR"""
    default = {
        'enabled': True,
        'auto_ban_threshold': 75,
        'ban_duration_hours': 24,
        'whitelist': [],
        'notifications': {
            'telegram_enabled': False,
            'telegram_bot_token': '',
            'telegram_chat_id': '',
            'email_enabled': False,
            'email_to': '',
            'webhook_url': ''
        }
    }
    
    if CONFIG_FILE.exists():
        try:
            config = json.loads(CONFIG_FILE.read_text())
            # Merge con default
            for key, value in default.items():
                if key not in config:
                    config[key] = value
            return config
        except:
            pass
    return default


def save_config(config: Dict):
    """Salva configurazione SOAR"""
    CONFIG_FILE.write_text(json.dumps(config, indent=2))


def load_bans() -> Dict:
    """Carica lista IP bannati"""
    if BANS_FILE.exists():
        try:
            return json.loads(BANS_FILE.read_text())
        except:
            pass
    return {}


def save_bans(bans: Dict):
    """Salva lista IP bannati"""
    BANS_FILE.write_text(json.dumps(bans, indent=2))


def load_whitelist() -> List:
    """Carica whitelist IP"""
    if WHITELIST_FILE.exists():
        try:
            return json.loads(WHITELIST_FILE.read_text())
        except:
            pass
    return []


def save_whitelist(whitelist: List):
    """Salva whitelist IP"""
    WHITELIST_FILE.write_text(json.dumps(whitelist, indent=2))


def log_action(action: str, ip: str, reason: str, details: Dict = None):
    """Log azione SOAR"""
    entry = {
        'timestamp': datetime.now().isoformat(),
        'action': action,
        'ip': ip,
        'reason': reason,
        'details': details or {}
    }
    
    log_line = json.dumps(entry) + '\n'
    
    with open(LOG_FILE, 'a') as f:
        f.write(log_line)
    
    logger.info(f"[SOAR] {action}: {ip} - {reason}")


def is_whitelisted(ip: str) -> bool:
    """Verifica se IP è in whitelist"""
    whitelist = load_whitelist()
    return ip in whitelist


def ban_ip(ip: str, reason: str, duration_hours: Optional[int] = None, details: Dict = None) -> Dict:
    """
    Banna un IP usando iptables
    Ritorna {'success': bool, 'message': str}
    """
    if is_whitelisted(ip):
        return {
            'success': False,
            'message': f'IP {ip} è in whitelist, ban rifiutato'
        }
    
    config = load_config()
    if duration_hours is None:
        duration_hours = config.get('ban_duration_hours', 24)
    
    bans = load_bans()
    
    # Verifica se già bannato
    if ip in bans:
        return {
            'success': True,
            'message': f'IP {ip} già bannato',
            'existing_ban': bans[ip]
        }
    
    # Applica ban iptables
    try:
        # Aggiungi regola DROP
        result = subprocess.run(
            ['iptables', '-I', 'INPUT', '-s', ip, '-j', 'DROP'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode != 0:
            # Prova con sudo
            result = subprocess.run(
                ['sudo', 'iptables', '-I', 'INPUT', '-s', ip, '-j', 'DROP'],
                capture_output=True,
                text=True,
                timeout=5
            )
        
        if result.returncode == 0:
            # Salva ban
            ban_entry = {
                'ip': ip,
                'reason': reason,
                'banned_at': datetime.now().isoformat(),
                'duration_hours': duration_hours,
                'expires_at': None,  # TODO: calcola expiry
                'details': details or {}
            }
            
            bans[ip] = ban_entry
            save_bans(bans)
            
            log_action('BAN', ip, reason, details)
            
            # Invia notifica
            send_notification(f'🚫 IP Banned: {ip}', reason, details)
            
            return {
                'success': True,
                'message': f'IP {ip} bannato con successo',
                'ban': ban_entry
            }
        else:
            error_msg = result.stderr or 'Errore sconosciuto'
            log_action('BAN_FAILED', ip, f'iptables error: {error_msg}', details)
            return {
                'success': False,
                'message': f'Errore iptables: {error_msg}'
            }
    
    except Exception as e:
        error_msg = str(e)
        log_action('BAN_ERROR', ip, f'Exception: {error_msg}', details)
        return {
            'success': False,
            'message': f'Errore: {error_msg}'
        }


def unban_ip(ip: str) -> Dict:
    """Rimuove ban da un IP"""
    bans = load_bans()
    
    if ip not in bans:
        return {
            'success': False,
            'message': f'IP {ip} non è bannato'
        }
    
    try:
        # Rimuovi regola iptables
        result = subprocess.run(
            ['iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode != 0:
            result = subprocess.run(
                ['sudo', 'iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
                capture_output=True,
                text=True,
                timeout=5
            )
        
        if result.returncode == 0:
            # Rimuovi da bans
            del bans[ip]
            save_bans(bans)
            
            log_action('UNBAN', ip, 'Rimosso manualmente')
            
            return {
                'success': True,
                'message': f'IP {ip} sbannato con successo'
            }
        else:
            error_msg = result.stderr or 'Errore sconosciuto'
            return {
                'success': False,
                'message': f'Errore iptables: {error_msg}'
            }
    
    except Exception as e:
        return {
            'success': False,
            'message': f'Errore: {str(e)}'
        }


def add_to_whitelist(ip: str, reason: str = '') -> Dict:
    """Aggiunge IP a whitelist"""
    whitelist = load_whitelist()
    
    if ip in whitelist:
        return {
            'success': True,
            'message': f'IP {ip} già in whitelist'
        }
    
    whitelist.append({
        'ip': ip,
        'added_at': datetime.now().isoformat(),
        'reason': reason
    })
    
    save_whitelist(whitelist)
    log_action('WHITELIST_ADD', ip, reason)
    
    # Se era bannato, rimuovi ban
    bans = load_bans()
    if ip in bans:
        unban_ip(ip)
    
    return {
        'success': True,
        'message': f'IP {ip} aggiunto a whitelist'
    }


def remove_from_whitelist(ip: str) -> Dict:
    """Rimuove IP da whitelist"""
    whitelist = load_whitelist()
    
    whitelist = [w for w in whitelist if w['ip'] != ip]
    save_whitelist(whitelist)
    
    log_action('WHITELIST_REMOVE', ip, 'Rimosso manualmente')
    
    return {
        'success': True,
        'message': f'IP {ip} rimosso da whitelist'
    }


def check_auto_ban(ip: str, threat_score: int, details: Dict = None) -> Dict:
    """
    Controlla se IP deve essere auto-bannato
    Chiamato da FASE 11 quando viene calcolato threat score
    """
    config = load_config()
    
    if not config.get('enabled', False):
        return {'action': 'skipped', 'reason': 'SOAR disabilitato'}
    
    if is_whitelisted(ip):
        return {'action': 'skipped', 'reason': 'IP in whitelist'}
    
    threshold = config.get('auto_ban_threshold', 75)
    
    if threat_score >= threshold:
        reason = f'Threat score {threat_score} >= soglia {threshold}'
        result = ban_ip(ip, reason, details=details)
        return {'action': 'banned', 'result': result}
    
    return {'action': 'skipped', 'reason': f'Score {threat_score} < soglia {threshold}'}


def send_notification(title: str, message: str, details: Dict = None):
    """Invia notifica tramite canali configurati"""
    config = load_config()
    notifications = config.get('notifications', {})
    
    # Telegram
    if notifications.get('telegram_enabled'):
        send_telegram(title, message, notifications)
    
    # Webhook
    if notifications.get('webhook_url'):
        send_webhook(title, message, details, notifications)


def send_telegram(title: str, message: str, config: Dict):
    """Invia notifica Telegram"""
    try:
        bot_token = config.get('telegram_bot_token')
        chat_id = config.get('telegram_chat_id')
        
        if not bot_token or not chat_id:
            return
        
        text = f"*{title}*\n{message}"
        
        url = f'https://api.telegram.org/bot{bot_token}/sendMessage'
        data = json.dumps({
            'chat_id': chat_id,
            'text': text,
            'parse_mode': 'Markdown'
        }).encode()
        
        req = urllib.request.Request(
            url,
            data=data,
            headers={'Content-Type': 'application/json'}
        )
        
        urllib.request.urlopen(req, timeout=5)
        log_action('NOTIFICATION', 'telegram', title)
    
    except Exception as e:
        logger.error(f"[SOAR] Errore Telegram: {e}")


def send_webhook(title: str, message: str, details: Dict, config: Dict):
    """Invia notifica a webhook"""
    try:
        webhook_url = config.get('webhook_url')
        if not webhook_url:
            return
        
        payload = {
            'title': title,
            'message': message,
            'details': details or {},
            'timestamp': datetime.now().isoformat()
        }
        
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            webhook_url,
            data=data,
            headers={'Content-Type': 'application/json'}
        )
        
        urllib.request.urlopen(req, timeout=5)
        log_action('NOTIFICATION', 'webhook', title)
    
    except Exception as e:
        logger.error(f"[SOAR] Errore webhook: {e}")


def get_status() -> Dict:
    """Ritorna stato SOAR"""
    bans = load_bans()
    whitelist = load_whitelist()
    config = load_config()
    
    # Conta azioni dal log
    action_count = 0
    if LOG_FILE.exists():
        action_count = len(LOG_FILE.read_text().strip().split('\n'))
    
    return {
        'enabled': config.get('enabled', False),
        'auto_ban_threshold': config.get('auto_ban_threshold', 75),
        'ban_duration_hours': config.get('ban_duration_hours', 24),
        'active_bans': len(bans),
        'whitelist_count': len(whitelist),
        'total_actions': action_count,
        'bans': list(bans.values()),
        'whitelist': [
            {"ip": w, "reason": "Legacy Entry", "source": "auto"} if isinstance(w, str) else w 
            for w in whitelist
        ],
        'notifications': config.get('notifications', {})
    }
