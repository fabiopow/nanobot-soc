#!/usr/bin/env python3
"""
CI Security Gate - FASE 29 (Step 5)

Script per CI/CD pipeline che:
- Esegue scan DevSecOps
- Valuta security gate (score minimo richiesto)
- Esce con codice 0 (pass) o 1 (fail)

Uso:
    python scripts/ci_security_gate.py --min-score 70
    python scripts/ci_security_gate.py --min-score 70 --block-critical
"""

import sys
import argparse
import json
from pathlib import Path

sys.path.insert(0, '/opt/nanobot')


def main():
    parser = argparse.ArgumentParser(description='CI Security Gate')
    parser.add_argument('--min-score', type=float, default=70,
                       help='Minimum security score required (default: 70)')
    parser.add_argument('--block-critical', action='store_true',
                       help='Block if any CRITICAL issues found')
    parser.add_argument('--block-high', action='store_true',
                       help='Block if any HIGH issues found')
    parser.add_argument('--report-file', type=str,
                       default='/opt/nanobot/data/devsecops_latest_scan.json',
                       help='Path to scan report JSON')
    
    args = parser.parse_args()
    
    print("=" * 70)
    print("🔒 CI Security Gate - FASE 29")
    print("=" * 70)
    
    # Verifica se esiste report scan
    report_file = Path(args.report_file)
    if not report_file.exists():
        print("⚠️  Nessun report scan trovato, eseguo scan...")
        from modules.devsecops_engine import get_devsecops_engine
        engine = get_devsecops_engine()
        result = engine.run_full_scan()
        
        # Salva report
        with open(report_file, 'w') as f:
            json.dump(result, f, indent=2)
        
        scan_data = result
    else:
        with open(report_file) as f:
            scan_data = json.load(f)
    
    # Estrai dati
    score = scan_data.get('score', 0)
    total_issues = scan_data.get('total_issues', 0)
    
    # Conta issues per severity
    all_issues = (
        scan_data.get('sast', {}).get('issues', []) +
        scan_data.get('dependencies', {}).get('issues', []) +
        scan_data.get('secrets', {}).get('issues', []) +
        scan_data.get('docker', {}).get('issues', [])
    )
    
    critical_count = sum(1 for i in all_issues if i.get('severity') == 'CRITICAL')
    high_count = sum(1 for i in all_issues if i.get('severity') == 'HIGH')
    medium_count = sum(1 for i in all_issues if i.get('severity') == 'MEDIUM')
    low_count = sum(1 for i in all_issues if i.get('severity') == 'LOW')
    
    # Stampa report
    print(f"\n📊 Security Scan Results:")
    print(f"   Score: {score:.1f}/100")
    print(f"   Total Issues: {total_issues}")
    print(f"     • CRITICAL: {critical_count}")
    print(f"     • HIGH: {high_count}")
    print(f"     • MEDIUM: {medium_count}")
    print(f"     • LOW: {low_count}")
    
    # Valuta gate
    print(f"\n🚦 Security Gate Evaluation:")
    gate_passed = True
    failure_reasons = []
    
    # Gate 1: Score minimo
    if score < args.min_score:
        gate_passed = False
        failure_reasons.append(f"Score {score:.1f} < minimum {args.min_score}")
        print(f"   ❌ Score check: FAILED ({score:.1f} < {args.min_score})")
    else:
        print(f"   ✅ Score check: PASSED ({score:.1f} >= {args.min_score})")
    
    # Gate 2: Block CRITICAL
    if args.block_critical and critical_count > 0:
        gate_passed = False
        failure_reasons.append(f"{critical_count} CRITICAL issues found")
        print(f"   ❌ CRITICAL check: FAILED ({critical_count} issues)")
    else:
        print(f"   ✅ CRITICAL check: PASSED ({critical_count} issues)")
    
    # Gate 3: Block HIGH
    if args.block_high and high_count > 0:
        gate_passed = False
        failure_reasons.append(f"{high_count} HIGH issues found")
        print(f"   ❌ HIGH check: FAILED ({high_count} issues)")
    else:
        print(f"   ✅ HIGH check: PASSED ({high_count} issues)")
    
    # Risultato finale
    print("\n" + "=" * 70)
    if gate_passed:
        print("✅ SECURITY GATE PASSED - Deploy allowed")
        print("=" * 70)
        return 0
    else:
        print("❌ SECURITY GATE FAILED - Deploy blocked")
        print("\nFailure reasons:")
        for reason in failure_reasons:
            print(f"   • {reason}")
        print("\n💡 To bypass: git commit --no-verify (local only)")
        print("=" * 70)
        return 1


if __name__ == '__main__':
    sys.exit(main())
