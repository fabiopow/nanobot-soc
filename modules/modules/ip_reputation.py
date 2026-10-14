# ============================================================
# FASE 11: IP Reputation Engine (local heuristics + cache)
# ============================================================

import json
import ipaddress
import hashlib
from datetime import datetime, timedelta
from pathlib import Path

CACHE_FILE = Path('/opt/nanobot/data/ip_reputation_cache.json')
INTEL_FILE = Path('/opt/nanobot/data/threat_intel.json')
CACHE_TTL_HOURS = 24

# Load threat intelligence (una volta sola)
_threat_intel = None

def load_threat_intel():
    global _threat_intel
    if _threat_intel is None:
        try:
            with open(INTEL_FILE, 'r') as f:
                _threat_intel = json.load(f)
        except Exception as e:
            print(f"[IP-REP] Errore caricamento threat_intel: {e}")
            _threat_intel = {'tor_exit_nodes': [], 'cloud_providers': {}, 'known_malicious': [], 'suspicious_patterns': {}}
    return _threat_intel


def load_cache():
    if CACHE_FILE.exists():
        try:
            with open(CACHE_FILE, 'r') as f:
                return json.load(f)
        except:
            pass
    return {}


def save_cache(cache):
    try:
        with open(CACHE_FILE, 'w') as f:
            json.dump(cache, f, indent=2)
    except Exception as e:
        print(f"[IP-REP] Errore salvataggio cache: {e}")


def is_ip_in_subnet(ip_str, subnet_str):
    """Verifica se IP è in una subnet CIDR"""
    try:
        ip = ipaddress.ip_address(ip_str)
        if '/' in subnet_str:
            network = ipaddress.ip_network(subnet_str, strict=False)
            return ip in network
        else:
            return ip_str == subnet_str
    except:
        return False


def is_private_ip(ip_str):
    """Verifica se IP è privato/locale"""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_reserved
    except:
        return False


def get_reputation(ip, force_refresh=False):
    """
    Calcola reputation per un IP usando heuristics locali.
    Ritorna dict con: score (0-100), level, color, reasons, provider, is_tor, is_cloud
    """
    # IP privati/loopback → sempre puliti
    if is_private_ip(ip):
        return {
            'ip': ip,
            'score': 0,
            'level': 'clean',
            'color': '#10b981',
            'icon': '✅',
            'label': 'Local/Private',
            'reasons': ['IP privato o loopback'],
            'provider': None,
            'is_tor': False,
            'is_cloud': False,
            'cached_at': datetime.utcnow().isoformat(),
            'source': 'local'
        }
    
    # Controlla cache
    if not force_refresh:
        cache = load_cache()
        if ip in cache:
            try:
                cached_at = datetime.fromisoformat(cache[ip]['cached_at'])
                if datetime.utcnow() - cached_at < timedelta(hours=CACHE_TTL_HOURS):
                    return cache[ip]
            except:
                pass
    
    # Calcola reputation
    intel = load_threat_intel()
    
    score = 0
    reasons = []
    is_tor = False
    is_cloud = False
    provider = None
    
    # 1. Known malicious (score +95)
    if ip in intel.get('known_malicious', []):
        score += 95
        reasons.append('Known malicious IP (blacklist locale)')
    
    # 2. Tor exit node (score +75)
    if ip in intel.get('tor_exit_nodes', []):
        score += 75
        is_tor = True
        reasons.append('Tor exit node')
    
    # 3. Cloud provider (score +15, benign ma da monitorare)
    for provider_name, subnets in intel.get('cloud_providers', {}).items():
        for subnet in subnets:
            if is_ip_in_subnet(ip, subnet):
                score += 15
                is_cloud = True
                provider = provider_name
                reasons.append(f'Cloud provider: {provider_name}')
                break
        if provider:
            break
    
    # Limita score a 100
    score = min(score, 100)
    
    # Determina level e colore
    if score >= 75:
        level, color, icon, label = 'critical', '#ef4444', '🔴', 'Critical Threat'
    elif score >= 50:
        level, color, icon, label = 'high', '#f97316', '🟠', 'High Risk'
    elif score >= 25:
        level, color, icon, label = 'medium', '#f59e0b', '🟡', 'Medium Risk'
    elif score > 0:
        level, color, icon, label = 'low', '#84cc16', '🟢', 'Low Risk'
    else:
        level, color, icon, label = 'clean', '#10b981', '✅', 'Clean'
    
    if not reasons:
        reasons.append('Nessuna minaccia rilevata (IP sconosciuto)')
    
    result = {
        'ip': ip,
        'score': score,
        'level': level,
        'color': color,
        'icon': icon,
        'label': label,
        'reasons': reasons,
        'provider': provider,
        'is_tor': is_tor,
        'is_cloud': is_cloud,
        'cached_at': datetime.utcnow().isoformat(),
        'source': 'local_intel'
    }
    
    # Salva in cache
    cache = load_cache()
    cache[ip] = result
    save_cache(cache)
    
    return result


def batch_reputation(ip_list):
    """Calcola reputation per lista IP (batch)"""
    results = {}
    for ip in ip_list:
        results[ip] = get_reputation(ip)
    return results
