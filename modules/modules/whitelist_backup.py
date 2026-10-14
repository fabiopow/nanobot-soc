"""
Advanced Whitelist Management - Export/Import/Backup/Diff
FASE 37 - Advanced Whitelist Management
"""
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any
import logging

logger = logging.getLogger(__name__)

# Path whitelist REALI
WHITELIST_FILES = {
    'ban': 'data/whitelist.json',
    'dns': 'config/domains_whitelist.json',
    'soc': 'config/soc_whitelist.json',
    'detection': 'config/detection_whitelist.json',
    'ja3': 'data/ja3_blacklist.json'
}

BACKUP_DIR = Path('/opt/nanobot/backups/whitelist')
EXPORT_DIR = Path('/opt/nanobot/exports')


def load_all_whitelists() -> Dict[str, Any]:
    """Carica tutte le whitelist dai file JSON con struttura reale"""
    result = {}
    
    for category, filepath in WHITELIST_FILES.items():
        try:
            if Path(filepath).exists():
                with open(filepath, 'r') as f:
                    result[category] = json.load(f)
            else:
                result[category] = {}
                logger.warning(f"File non trovato: {filepath}")
        except Exception as e:
            logger.error(f"Errore caricamento {category}: {e}")
            result[category] = {}
    
    return result


def export_all(export_path: Optional[str] = None) -> str:
    """
    Esporta tutte le whitelist in un unico JSON
    
    Args:
        export_path: Path di destinazione (default: exports/whitelist_YYYYMMDD_HHMMSS.json)
    
    Returns:
        Path del file esportato
    """
    if export_path is None:
        EXPORT_DIR.mkdir(exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        export_path = EXPORT_DIR / f'whitelist_{timestamp}.json'
    
    export_data = {
        'metadata': {
            'exported_at': datetime.now().isoformat(),
            'version': '2.0',
            'source': 'nanobot_soc',
            'format': 'advanced_whitelist'
        },
        'whitelists': load_all_whitelists()
    }
    
    with open(export_path, 'w') as f:
        json.dump(export_data, f, indent=2)
    
    logger.info(f"✅ Export completato: {export_path}")
    return str(export_path)


def import_from_file(import_path: str, dry_run: bool = False) -> Dict:
    """
    Importa whitelist da file JSON
    
    Args:
        import_path: Path del file da importare
        dry_run: Se True, non applica le modifiche (solo validazione)
    
    Returns:
        Report dell'import
    """
    import_path = Path(import_path)
    
    if not import_path.exists():
        return {'success': False, 'error': f'File non trovato: {import_path}'}
    
    try:
        with open(import_path, 'r') as f:
            import_data = json.load(f)
        
        # Validazione struttura
        if 'whitelists' not in import_data:
            return {'success': False, 'error': 'Formato non valido: manca chiave "whitelists"'}
        
        whitelists = import_data['whitelists']
        
        if dry_run:
            return {
                'success': True,
                'dry_run': True,
                'categories': list(whitelists.keys()),
                'metadata': import_data.get('metadata', {})
            }
        
        # Backup prima dell'import
        backup_path = backup_all()
        
        # Import effettivo
        imported = {}
        for category, data in whitelists.items():
            if category in WHITELIST_FILES:
                filepath = WHITELIST_FILES[category]
                with open(filepath, 'w') as f:
                    json.dump(data, f, indent=2)
                imported[category] = True
        
        return {
            'success': True,
            'backup': backup_path,
            'imported': imported,
            'imported_at': datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Errore import: {e}")
        return {'success': False, 'error': str(e)}


def backup_all() -> str:
    """Crea backup di tutte le whitelist"""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    backup_path = BACKUP_DIR / f'whitelist_backup_{timestamp}.json'
    
    return export_all(str(backup_path))


def list_backups() -> List[Dict]:
    """Lista tutti i backup disponibili"""
    if not BACKUP_DIR.exists():
        return []
    
    backups = []
    for backup_file in sorted(BACKUP_DIR.glob('whitelist_backup_*.json'), reverse=True):
        stat = backup_file.stat()
        backups.append({
            'filename': backup_file.name,
            'path': str(backup_file),
            'size': stat.st_size,
            'created': datetime.fromtimestamp(stat.st_mtime).isoformat()
        })
    
    return backups


def restore_from_backup(backup_filename: str) -> Dict:
    """Ripristina whitelist da backup"""
    backup_path = BACKUP_DIR / backup_filename
    
    if not backup_path.exists():
        return {'success': False, 'error': f'Backup non trovato: {backup_filename}'}
    
    return import_from_file(str(backup_path))


def diff_whitelists(old_path: str, new_path: Optional[str] = None) -> Dict:
    """
    Confronta due versioni di whitelist e mostra differenze
    
    Args:
        old_path: Path del file vecchio
        new_path: Path del file nuovo (default: whitelist attuali)
    
    Returns:
        Report delle differenze per categoria
    """
    # Carica vecchia versione
    with open(old_path, 'r') as f:
        old_data = json.load(f).get('whitelists', {})
    
    # Carica nuova versione
    if new_path:
        with open(new_path, 'r') as f:
            new_data = json.load(f).get('whitelists', {})
    else:
        new_data = load_all_whitelists()
    
    diff = {}
    
    for category in set(old_data.keys()) | set(new_data.keys()):
        old_category = old_data.get(category, {})
        new_category = new_data.get(category, {})
        
        # Confronto intelligente basato sulla struttura
        category_diff = _compare_structures(old_category, new_category)
        
        if category_diff:
            diff[category] = category_diff
    
    return diff


def _compare_structures(old: Any, new: Any) -> Dict:
    """Confronta due strutture dati (list, dict, scalar)"""
    result = {}
    
    if isinstance(old, dict) and isinstance(new, dict):
        # Confronto dict
        added_keys = set(new.keys()) - set(old.keys())
        removed_keys = set(old.keys()) - set(new.keys())
        changed_keys = {}
        
        for key in set(old.keys()) & set(new.keys()):
            if old[key] != new[key]:
                changed_keys[key] = {
                    'old': old[key],
                    'new': new[key]
                }
        
        if added_keys or removed_keys or changed_keys:
            result = {
                'added_keys': list(added_keys),
                'removed_keys': list(removed_keys),
                'changed_keys': changed_keys
            }
    
    elif isinstance(old, list) and isinstance(new, list):
        # Confronto list
        old_set = set(str(x) for x in old)
        new_set = set(str(x) for x in new)
        
        added = new_set - old_set
        removed = old_set - new_set
        
        if added or removed:
            result = {
                'added': list(added),
                'removed': list(removed),
                'added_count': len(added),
                'removed_count': len(removed)
            }
    
    elif old != new:
        # Confronto scalar
        result = {
            'old': old,
            'new': new
        }
    
    return result


def validate_advanced() -> Dict:
    """
    Validazione avanzata delle whitelist
    
    Returns:
        Report di validazione con issues, warnings, stats
    """
    whitelists = load_all_whitelists()
    issues = []
    warnings = []
    stats = {}
    
    # 1. Check file esistenti
    for category, filepath in WHITELIST_FILES.items():
        if not Path(filepath).exists():
            issues.append(f'File mancante: {filepath}')
    
    # 2. Check ban whitelist (infrastruttura critica)
    ban_data = whitelists.get('ban', {})
    critical_infra = ban_data.get('critical_infrastructure', {})
    
    required_critical = ['192.168.1.1', '192.168.1.254', '192.168.1.155', '192.168.1.54']
    for ip in required_critical:
        if ip not in critical_infra:
            issues.append(f'IP critico mancante in critical_infrastructure: {ip}')
    
    # 3. Check coerenza infrastructure IPs
    infra_ips = list(critical_infra.keys())
    ban_ips = ban_data.get('ips', [])
    
    for ip in infra_ips:
        if ip not in ban_ips:
            warnings.append(f'IP {ip} in critical_infrastructure ma non in ips list')
    
    # 4. Check DNS whitelist
    dns_data = whitelists.get('dns', {})
    safe_domains = dns_data.get('safe_domains', [])
    stats['dns_domains'] = len(safe_domains)
    
    # Domini sospetti (non .com/.net/.org/.io)
    suspicious = [d for d in safe_domains if not any(d.endswith(tld) for tld in ['.com', '.net', '.org', '.io', '.dev'])]
    if suspicious:
        warnings.append(f'Domini non standard in DNS whitelist: {len(suspicious)}')
    
    # 5. Check SOC whitelist
    soc_data = whitelists.get('soc', {})
    trusted_ips = soc_data.get('trusted_ips', [])
    noise_sigs = soc_data.get('noise_signatures', [])
    stats['soc_trusted_ips'] = len(trusted_ips)
    stats['soc_noise_signatures'] = len(noise_sigs)
    
    # 6. Check detection whitelist
    det_data = whitelists.get('detection', {})
    det_ips = det_data.get('whitelisted_ips', [])
    det_subnets = det_data.get('whitelisted_subnets', [])
    det_domains = det_data.get('whitelisted_domains', [])
    stats['detection_ips'] = len(det_ips)
    stats['detection_subnets'] = len(det_subnets)
    stats['detection_domains'] = len(det_domains)
    
    # 7. Check JA3 blacklist
    ja3_data = whitelists.get('ja3', {})
    fingerprints = ja3_data.get('fingerprints', {})
    stats['ja3_fingerprints'] = len(fingerprints)
    
    # 8. Check duplicati tra categorie
    all_ips = []
    all_ips.extend(infra_ips)
    all_ips.extend(trusted_ips)
    for item in det_ips:
        if isinstance(item, dict) and 'ip' in item:
            all_ips.append(item['ip'])
    
    duplicates = [ip for ip in set(all_ips) if all_ips.count(ip) > 1]
    if duplicates:
        warnings.append(f'Duplicati trovati: {duplicates}')
    
    return {
        'valid': len(issues) == 0,
        'issues': issues,
        'warnings': warnings,
        'stats': stats,
        'validated_at': datetime.now().isoformat()
    }


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Uso: python whitelist_backup.py [export|import|backup|list|restore|diff|validate]")
        sys.exit(1)
    
    command = sys.argv[1]
    
    if command == 'export':
        path = export_all()
        print(f"✅ Export completato: {path}")
    
    elif command == 'backup':
        path = backup_all()
        print(f"✅ Backup creato: {path}")
    
    elif command == 'list':
        backups = list_backups()
        for b in backups:
            print(f"{b['filename']} - {b['created']} - {b['size']} bytes")
    
    elif command == 'validate':
        result = validate_advanced()
        print(f"\n📊 STATO VALIDAZIONE")
        print(f"✅ Valido: {result['valid']}")
        print(f"\n📈 Statistiche:")
        for key, value in result['stats'].items():
            print(f"  • {key}: {value}")
        
        if result['issues']:
            print(f"\n❌ Issues ({len(result['issues'])}):")
            for issue in result['issues']:
                print(f"  • {issue}")
        
        if result['warnings']:
            print(f"\n⚠️  Warnings ({len(result['warnings'])}):")
            for warning in result['warnings']:
                print(f"  • {warning}")
    
    elif command == 'import':
        if len(sys.argv) < 3:
            print("Uso: python whitelist_backup.py import <file_path> [--dry-run]")
            sys.exit(1)
        
        file_path = sys.argv[2]
        dry_run = '--dry-run' in sys.argv
        result = import_from_file(file_path, dry_run)
        print(json.dumps(result, indent=2))
    
    elif command == 'restore':
        if len(sys.argv) < 3:
            print("Uso: python whitelist_backup.py restore <backup_filename>")
            sys.exit(1)
        
        filename = sys.argv[2]
        result = restore_from_backup(filename)
        print(json.dumps(result, indent=2))
    
    elif command == 'diff':
        if len(sys.argv) < 3:
            print("Uso: python whitelist_backup.py diff <old_backup> [new_backup]")
            sys.exit(1)
        
        old_path = sys.argv[2]
        new_path = sys.argv[3] if len(sys.argv) > 3 else None
        diff = diff_whitelists(old_path, new_path)
        print(json.dumps(diff, indent=2))
    
    else:
        print(f"Comando non supportato: {command}")
