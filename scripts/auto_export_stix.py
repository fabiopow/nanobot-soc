#!/usr/bin/env python3
"""
Auto-export STIX Bundle giornaliero - FASE 27 Step 5

Cron job che genera STIX bundle con IOC ad alta confidence
e li salva in /opt/nanobot/data/stix_exports/ per condivisione.

Crontab: 0 2 * * * (ogni giorno alle 02:00)
"""

import sys
import os
import json
from datetime import datetime
from pathlib import Path

# Aggiungi path per import moduli
sys.path.insert(0, '/opt/nanobot')

from modules.stix_export import get_stix_export


def main():
    """Genera STIX bundle giornaliero"""
    print(f"[{datetime.now().isoformat()}] Auto-export STIX avviato")
    
    # Directory output
    export_dir = Path('/opt/nanobot/data/stix_exports')
    export_dir.mkdir(parents=True, exist_ok=True)
    
    # Genera bundle con IOC alta confidence
    engine = get_stix_export()
    
    bundle = engine.export_stix_bundle(
        min_confidence=0.8,
        max_age_days=7,
        limit=50000
    )
    
    # Salva bundle
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f"stix_daily_{timestamp}.json"
    filepath = export_dir / filename
    
    with open(filepath, 'w') as f:
        json.dump(bundle, f, indent=2)
    
    # Conta oggetti
    objects_count = len(bundle.get('objects', []))
    indicators_count = len([o for o in bundle.get('objects', []) if o.get('type') == 'indicator'])
    
    print(f"[{datetime.now().isoformat()}] Bundle generato: {filename}")
    print(f"  • Oggetti totali: {objects_count}")
    print(f"  • Indicators: {indicators_count}")
    print(f"  • File size: {filepath.stat().st_size / 1024:.1f} KB")
    
    # Pulisci vecchi export (>30 giorni)
    cutoff = datetime.now().timestamp() - (30 * 24 * 3600)
    deleted = 0
    for old_file in export_dir.glob("stix_daily_*.json"):
        if old_file.stat().st_mtime < cutoff:
            old_file.unlink()
            deleted += 1
    
    if deleted > 0:
        print(f"  • Vecchi export eliminati: {deleted}")
    
    print(f"[{datetime.now().isoformat()}] Auto-export completato")


if __name__ == "__main__":
    main()
