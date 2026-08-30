#!/usr/bin/env python3
"""
Script per trigger scansione DevSecOps manuale.

Uso:
    python3 scripts/run_devsecops_scan.py
"""

import sys
sys.path.insert(0, '/opt/nanobot')

from modules.devsecops_engine import get_devsecops_engine

def main():
    print("🔒 DevSecOps Scan - Esecuzione manuale")
    print("=" * 60)
    
    engine = get_devsecops_engine()
    result = engine.run_full_scan()
    
    print(f"\n✅ Scan completato!")
    print(f"   Scan ID: {result['scan_id']}")
    print(f"   Score: {result['score']}/100")
    print(f"   Total Issues: {result['total_issues']}")
    
    print(f"\n📊 Breakdown:")
    print(f"   SAST: {result['sast']['total']} issues")
    print(f"   Dependencies: {result['dependencies']['total']} issues")
    print(f"   Secrets: {result['secrets']['total']} issues")
    print(f"   Docker: {result['docker']['total']} issues")
    
    # Salva report JSON
    import json
    report_file = '/opt/nanobot/data/devsecops_latest_scan.json'
    with open(report_file, 'w') as f:
        json.dump(result, f, indent=2)
    
    print(f"\n📄 Report salvato: {report_file}")

if __name__ == '__main__':
    main()
