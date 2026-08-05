import ipaddress
from modules.net_utils import is_internal_ip, is_private_ip
ASSET_ROLES = {'192.168.1.1': {'name': 'Gateway/Router', 'role': 'INFRASTRUCTURE', 'tags': ['NETWORK-CORE'], 'criticality': 1.0}, '192.168.1.54': {'name': 'Windows-Hypervisor', 'role': 'HYPERVISOR-PILAR', 'tags': ['WINDOWS', 'VIRTUALBOX', 'MAIN-HOST'], 'criticality': 1.5}, '192.168.1.52': {'name': 'SIEM-Wazuh', 'role': 'SECURITY-MONITOR', 'tags': ['WAZUH', 'ANALYTICS'], 'criticality': 1.3}, '192.168.1.155': {'name': 'Nanobot-SOC-Core', 'role': 'SECURITY-CORE', 'tags': ['SURICATA', 'BOT', 'ELASTIC'], 'criticality': 1.4}, '192.168.1.195': {'name': 'Debian-Docker-Srv', 'role': 'INFRASTRUCTURE', 'tags': ['STORAGE', 'DOCKER', 'NEXTCLOUD'], 'criticality': 1.2}, '10.8.0.4': {'name': 'ADMIN-LAPTOP', 'role': 'ADMIN-ACCESS', 'tags': ['VPN-PEER', 'POWER-USER'], 'criticality': 0.9}}
PUBLIC_SERVICES = {'8.8.8.8': 'Google DNS', '8.8.4.4': 'Google DNS', '1.1.1.1': 'Cloudflare DNS', '9.9.9.9': 'Quad9 DNS', '208.67.222.222': 'OpenDNS'}
DOCKER_NETWORKS = [ipaddress.ip_network('172.17.0.0/16'), ipaddress.ip_network('172.18.0.0/16'), ipaddress.ip_network('172.19.0.0/16'), ipaddress.ip_network('10.0.0.0/24')]

def is_internal(ip):
    """
    Verifica se l'IP è loopback, privato o parte di una rete Docker.
    Ritorna (bool, net_type)
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_loopback:
            return (True, 'LOOPBACK')
        for net in DOCKER_NETWORKS:
            if ip_obj in net:
                return (True, 'DOCKER-NET')
        if ip_obj.is_private:
            return (True, 'LAN')
        return (False, 'WAN')
    except:
        return (False, 'UNKNOWN')

def get_asset_info(ip):
    """
    [V6.2] Restituisce l'oggetto identità completo con riconoscimento DOCKER/INTERNAL.
    """
    if ip in ASSET_ROLES:
        return ASSET_ROLES[ip]
    internal, net_type = is_internal(ip)
    if net_type == 'DOCKER-NET':
        return {'name': f'Docker-Node-{ip.split('.')[-1]}', 'role': 'CONTAINER-SERVICE', 'tags': ['DOCKER-INTERNAL'], 'criticality': 0.3}
    name = PUBLIC_SERVICES.get(ip, f'HOST-{ip.split('.')[-1]}')
    return {'name': name, 'role': 'GENERIC-NODE', 'tags': [net_type] if net_type != 'UNKNOWN' else [], 'criticality': 0.5}

def get_friendly_name(ip, asn_info=None):
    """
    Mantiene la compatibilità con i vecchi moduli che usano solo la stringa nome.
    """
    if ip in ASSET_ROLES:
        return ASSET_ROLES[ip]['name']
    if ip in PUBLIC_SERVICES:
        return PUBLIC_SERVICES[ip]
    if asn_info:
        a = str(asn_info).lower()
        if 'google' in a:
            return 'Google Cloud'
        if 'amazon' in a or 'aws' in a:
            return 'AWS Infra'
        if 'akamai' in a:
            return 'Akamai CDN'
        if 'microsoft' in a or 'azure' in a:
            return 'Azure Cloud'
        if 'cloudflare' in a:
            return 'Cloudflare Net'
        if 'telecom italia' in a:
            return 'TIM Network'
    internal, net_type = is_internal(ip)
    if net_type == 'DOCKER-NET':
        return f'Docker-Node-{ip.split('.')[-1]}'
    return ip

def get_behavioral_profile(ip, metrics, tags_list):
    """
    [V3.0] BEHAVIORAL TAGGER
    Analizza la telemetria e assegna tag di profilo invece del generico 'GENERIC'.
    """
    asset = get_asset_info(ip)
    final_tags = set(tags_list) if tags_list else set()
    if 'GENERIC' in final_tags:
        final_tags.remove('GENERIC')
    if asset.get('role') == 'INFRASTRUCTURE':
        final_tags.add('INFRA-CORE')
    if asset.get('role') == 'USER-ENDPOINT':
        final_tags.add('USER-CLIENT')
    for t in asset.get('tags', []):
        final_tags.add(t)
    dns_ratio = metrics.get('dns_ratio', 1.0)
    total_dest = metrics.get('total_destinations', 0)
    tunnel_score = metrics.get('tunnel_score', 0)
    internal_hits = metrics.get('internal_destinations', 0)
    if internal_hits > 0:
        final_tags.add('LATERAL-TRAFFIC')
        if internal_hits > 5:
            final_tags.add('INTERNAL-SCANNER')
    if dns_ratio < 0.5 and total_dest > 10:
        final_tags.add('HIGH-TLS-FLOW')
    if total_dest > 30:
        final_tags.add('WAN-EXPLORER')
    if tunnel_score > 40:
        final_tags.add('ENCRYPTED-TUNNEL')
    if not final_tags:
        final_tags.add(asset.get('role', 'UNKNOWN-NODE'))
    return sorted(list(final_tags))