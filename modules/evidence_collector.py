"""
Automated Evidence Collector per Audit GDPR/ISO 27001
Raccoglie automaticamente tutti gli artifacts di compliance in un pacchetto ZIP
"""
import json
import sqlite3
import zipfile
import io
import os
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)

EVIDENCE_DIR = Path('/opt/nanobot/data/evidence_packs')
COMPLIANCE_DB = Path('/opt/nanobot/data/compliance.db')
NANOBOT_DB = Path('/opt/nanobot/data/nanobot_soc.db')


def collect_evidence_pack(period_hours: int = 720, pack_id: Optional[str] = None) -> Dict:
    """
    Raccoglie tutti gli artifacts di compliance e crea un evidence pack ZIP.
    
    Args:
        period_hours: Periodo da raccogliere (default 720 = 30 giorni)
        pack_id: ID univoco del pack (default: timestamp)
    
    Returns:
        Dict con metadata del pack creato
    """
    if pack_id is None:
        pack_id = f"evidence_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    
    # Crea directory se non esiste
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    
    pack_metadata = {
        'pack_id': pack_id,
        'created_at': datetime.now().isoformat(),
        'period_hours': period_hours,
        'period_start': (datetime.now() - timedelta(hours=period_hours)).isoformat(),
        'period_end': datetime.now().isoformat(),
        'collector_version': '1.0',
        'nanobot_version': 'FASE 39',
        'components': {}
    }
    
    evidence_files = {}
    
    # ═══════════════════════════════════════════════════════
    # 1. AUDIT EVENTS
    # ═══════════════════════════════════════════════════════
    try:
        audit_events = collect_audit_events(period_hours)
        evidence_files['audit_events.json'] = json.dumps(audit_events, indent=2, default=str)
        pack_metadata['components']['audit_events'] = {
            'count': len(audit_events),
            'status': 'OK'
        }
        logger.info(f"✅ Collected {len(audit_events)} audit events")
    except Exception as e:
        logger.error(f"❌ Error collecting audit events: {e}")
        pack_metadata['components']['audit_events'] = {'count': 0, 'status': f'ERROR: {e}'}
    
    # ═══════════════════════════════════════════════════════
    # 2. COMPLIANCE CONTROLS
    # ═══════════════════════════════════════════════════════
    try:
        controls = collect_compliance_controls()
        evidence_files['compliance_controls.json'] = json.dumps(controls, indent=2, default=str)
        pack_metadata['components']['compliance_controls'] = {
            'count': len(controls),
            'status': 'OK'
        }
        logger.info(f"✅ Collected {len(controls)} compliance controls")
    except Exception as e:
        logger.error(f"❌ Error collecting compliance controls: {e}")
        pack_metadata['components']['compliance_controls'] = {'count': 0, 'status': f'ERROR: {e}'}
    
    # ═══════════════════════════════════════════════════════
    # 3. POLICY VIOLATIONS
    # ═══════════════════════════════════════════════════════
    try:
        violations = collect_policy_violations(period_hours)
        evidence_files['policy_violations.json'] = json.dumps(violations, indent=2, default=str)
        pack_metadata['components']['policy_violations'] = {
            'count': len(violations),
            'status': 'OK'
        }
        logger.info(f"✅ Collected {len(violations)} policy violations")
    except Exception as e:
        logger.error(f"❌ Error collecting policy violations: {e}")
        pack_metadata['components']['policy_violations'] = {'count': 0, 'status': f'ERROR: {e}'}
    
    # ═══════════════════════════════════════════════════════
    # 4. SLA METRICS
    # ═══════════════════════════════════════════════════════
    try:
        sla_metrics = collect_sla_metrics(period_hours)
        evidence_files['sla_metrics.json'] = json.dumps(sla_metrics, indent=2, default=str)
        pack_metadata['components']['sla_metrics'] = {
            'count': len(sla_metrics),
            'status': 'OK'
        }
        logger.info(f"✅ Collected {len(sla_metrics)} SLA metrics")
    except Exception as e:
        logger.error(f"❌ Error collecting SLA metrics: {e}")
        pack_metadata['components']['sla_metrics'] = {'count': 0, 'status': f'ERROR: {e}'}
    
    # ═══════════════════════════════════════════════════════
    # 5. ACTIVE BANS
    # ═══════════════════════════════════════════════════════
    try:
        bans = collect_active_bans()
        evidence_files['active_bans.json'] = json.dumps(bans, indent=2, default=str)
        pack_metadata['components']['active_bans'] = {
            'count': len(bans),
            'status': 'OK'
        }
        logger.info(f"✅ Collected {len(bans)} active bans")
    except Exception as e:
        logger.error(f"❌ Error collecting active bans: {e}")
        pack_metadata['components']['active_bans'] = {'count': 0, 'status': f'ERROR: {e}'}
    
    # ═══════════════════════════════════════════════════════
    # 6. COMPLIANCE REPORTS STORICI
    # ═══════════════════════════════════════════════════════
    try:
        reports = collect_compliance_reports(period_hours)
        evidence_files['compliance_reports.json'] = json.dumps(reports, indent=2, default=str)
        pack_metadata['components']['compliance_reports'] = {
            'count': len(reports),
            'status': 'OK'
        }
        logger.info(f"✅ Collected {len(reports)} compliance reports")
    except Exception as e:
        logger.error(f"❌ Error collecting compliance reports: {e}")
        pack_metadata['components']['compliance_reports'] = {'count': 0, 'status': f'ERROR: {e}'}
    
    # ═══════════════════════════════════════════════════════
    # 7. METADATA & MANIFEST
    # ═══════════════════════════════════════════════════════
    evidence_files['manifest.json'] = json.dumps(pack_metadata, indent=2, default=str)
    
    # ═══════════════════════════════════════════════════════
    # 8. CREA ZIP PACK
    # ═══════════════════════════════════════════════════════
    zip_path = EVIDENCE_DIR / f"{pack_id}.zip"
    try:
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for filename, content in evidence_files.items():
                zf.writestr(filename, content)
        
        file_size = zip_path.stat().st_size
        pack_metadata['zip_file'] = str(zip_path)
        pack_metadata['zip_size_bytes'] = file_size
        pack_metadata['status'] = 'SUCCESS'
        
        logger.info(f"✅ Evidence pack creato: {zip_path} ({file_size} bytes)")
        
    except Exception as e:
        logger.error(f"❌ Error creating ZIP: {e}")
        pack_metadata['status'] = f'ERROR: {e}'
        return pack_metadata
    
    # Salva metadata separatamente per listing veloce
    metadata_path = EVIDENCE_DIR / f"{pack_id}.json"
    metadata_path.write_text(json.dumps(pack_metadata, indent=2, default=str))
    
    return pack_metadata


def collect_audit_events(period_hours: int) -> List[Dict]:
    """Raccoglie audit events dal periodo specificato"""
    if not COMPLIANCE_DB.exists():
        return []
    
    conn = sqlite3.connect(str(COMPLIANCE_DB))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    since = (datetime.now() - timedelta(hours=period_hours)).isoformat()
    
    cursor.execute("""
        SELECT * FROM audit_events 
        WHERE timestamp >= ?
        ORDER BY timestamp DESC
    """, (since,))
    
    events = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return events


def collect_compliance_controls() -> List[Dict]:
    """Raccoglie tutti i compliance controls con status attuale"""
    if not COMPLIANCE_DB.exists():
        return []
    
    conn = sqlite3.connect(str(COMPLIANCE_DB))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("SELECT * FROM compliance_controls ORDER BY control_id")
    controls = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return controls


def collect_policy_violations(period_hours: int) -> List[Dict]:
    """Raccoglie policy violations dal periodo specificato"""
    if not COMPLIANCE_DB.exists():
        return []
    
    conn = sqlite3.connect(str(COMPLIANCE_DB))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    since = (datetime.now() - timedelta(hours=period_hours)).isoformat()
    
    cursor.execute("""
        SELECT * FROM policy_violations 
        WHERE created_at >= ?
        ORDER BY created_at DESC
    """, (since,))
    
    violations = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return violations


def collect_sla_metrics(period_hours: int) -> List[Dict]:
    """Raccoglie SLA metrics dal periodo specificato"""
    if not COMPLIANCE_DB.exists():
        return []
    
    conn = sqlite3.connect(str(COMPLIANCE_DB))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    since = (datetime.now() - timedelta(hours=period_hours)).isoformat()
    
    cursor.execute("""
        SELECT * FROM sla_metrics 
        WHERE created_at >= ?
        ORDER BY created_at DESC
    """, (since,))
    
    metrics = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return metrics


def collect_active_bans() -> List[Dict]:
    """Raccoglie ban attivi correnti"""
    try:
        from modules.ban_manager import list_bans
        bans = list_bans(limit=1000)
        return bans if bans else []
    except Exception as e:
        logger.error(f"Error collecting bans: {e}")
        return []


def collect_compliance_reports(period_hours: int) -> List[Dict]:
    """Raccoglie compliance reports storici"""
    if not COMPLIANCE_DB.exists():
        return []
    
    conn = sqlite3.connect(str(COMPLIANCE_DB))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    since = (datetime.now() - timedelta(hours=period_hours)).isoformat()
    
    cursor.execute("""
        SELECT * FROM compliance_reports 
        WHERE created_at >= ?
        ORDER BY created_at DESC
    """, (since,))
    
    reports = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return reports


def list_evidence_packs(limit: int = 50) -> List[Dict]:
    """Lista tutti gli evidence packs disponibili"""
    if not EVIDENCE_DIR.exists():
        return []
    
    packs = []
    for metadata_file in sorted(EVIDENCE_DIR.glob('*.json'), reverse=True)[:limit]:
        try:
            metadata = json.loads(metadata_file.read_text())
            packs.append(metadata)
        except Exception as e:
            logger.error(f"Error reading {metadata_file}: {e}")
    
    return packs


def get_evidence_pack(pack_id: str) -> Optional[Path]:
    """Ritorna il path del pack ZIP per download"""
    zip_path = EVIDENCE_DIR / f"{pack_id}.zip"
    if zip_path.exists():
        return zip_path
    return None


def delete_evidence_pack(pack_id: str) -> bool:
    """Elimina un evidence pack"""
    zip_path = EVIDENCE_DIR / f"{pack_id}.zip"
    metadata_path = EVIDENCE_DIR / f"{pack_id}.json"
    
    deleted = False
    if zip_path.exists():
        zip_path.unlink()
        deleted = True
    if metadata_path.exists():
        metadata_path.unlink()
        deleted = True
    
    return deleted


if __name__ == '__main__':
    # Test manuale
    logging.basicConfig(level=logging.INFO)
    print("🧪 Test evidence collector...")
    
    result = collect_evidence_pack(period_hours=24, pack_id="test_manual")
    print(f"\n📦 Pack creato: {result.get('pack_id')}")
    print(f"📊 Status: {result.get('status')}")
    print(f"📁 File: {result.get('zip_file')}")
    print(f"💾 Size: {result.get('zip_size_bytes', 0)} bytes")
    
    for component, info in result.get('components', {}).items():
        print(f"  • {component}: {info.get('count')} items ({info.get('status')})")

