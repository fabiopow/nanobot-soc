"""
Export Engine - FASE 25 (Step 5)

Genera report investigativi in vari formati:
- PDF (con grafici e timeline)
- CSV (raw data)
- JSON (strutturato)
"""

import json
import csv
import io
import logging
from datetime import datetime
from typing import Dict, List, Any, Optional

logger = logging.getLogger("export_engine")


class ExportEngine:
    """Engine per generazione report investigativi"""

    def __init__(self):
        from modules.hunt_query_engine import get_hunt_query_engine
        from modules.timeline_engine import get_timeline_engine
        from modules.attacker_profiler import get_attacker_profiler
        
        self.query_engine = get_hunt_query_engine()
        self.timeline_engine = get_timeline_engine()
        self.profiler = get_attacker_profiler()

    def export_csv(self, query: str = None, hours: int = 24) -> str:
        """
        Esporta findings in formato CSV.
        
        Returns:
            stringa CSV
        """
        # Esegui query o carica tutti
        if query:
            result = self.query_engine.execute_query(query, limit=1000)
            findings = result.get('findings', [])
        else:
            events = self.query_engine._load_events(hours)
            findings = []
            for event in events[:1000]:
                finding = self.query_engine._event_to_finding(event, {})
                findings.append(finding)

        if not findings:
            return "Nessun dato trovato\n"

        # Genera CSV
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            'timestamp', 'severity', 'source_ip', 'destination', 'details',
            'category', 'protocol', 'ti_matched', 'ti_score', 'ti_sources',
            'attacker_category', 'behavior_score', 'risk_level'
        ])
        
        writer.writeheader()
        for f in findings:
            writer.writerow({
                'timestamp': f.get('timestamp', ''),
                'severity': f.get('severity', ''),
                'source_ip': f.get('source_ip', ''),
                'destination': f.get('destination', ''),
                'details': f.get('details', ''),
                'category': f.get('category', ''),
                'protocol': f.get('protocol', ''),
                'ti_matched': f.get('ti_matched', False),
                'ti_score': f.get('ti_score', 0),
                'ti_sources': f.get('ti_sources', ''),
                'attacker_category': f.get('attacker_category', 'unknown'),
                'behavior_score': f.get('behavior_score', 0),
                'risk_level': f.get('risk_level', 'LOW')
            })

        return output.getvalue()

    def export_json(self, query: str = None, hours: int = 24) -> str:
        """
        Esporta findings in formato JSON strutturato.
        
        Returns:
            stringa JSON
        """
        # Esegui query o carica tutti
        if query:
            result = self.query_engine.execute_query(query, limit=1000)
            findings = result.get('findings', [])
        else:
            events = self.query_engine._load_events(hours)
            findings = []
            for event in events[:1000]:
                finding = self.query_engine._event_to_finding(event, {})
                findings.append(finding)

        # Struttura report
        report = {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'query': query or 'all events',
                'time_range_hours': hours,
                'total_findings': len(findings)
            },
            'findings': findings,
            'summary': self._generate_summary(findings)
        }

        return json.dumps(report, indent=2, ensure_ascii=False)

    def export_html_report(self, query: str = None, hours: int = 24) -> str:
        """
        Genera report HTML completo (stampabile come PDF dal browser).
        
        Returns:
            stringa HTML
        """
        # Raccogli dati
        timeline = self.timeline_engine.generate_timeline(query=query, hours=hours, max_events=200)
        
        if query:
            result = self.query_engine.execute_query(query, limit=100)
            findings = result.get('findings', [])
        else:
            findings = timeline.get('timeline', [])

        # Genera HTML
        html = f'''<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <title>Report Investigativo - {datetime.now().strftime('%Y-%m-%d %H:%M')}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; color: #333; }}
        h1 {{ color: #2c5282; border-bottom: 3px solid #2c5282; padding-bottom: 10px; }}
        h2 {{ color: #2c5282; margin-top: 30px; }}
        .metadata {{ background: #f7fafc; padding: 15px; border-radius: 8px; margin-bottom: 30px; }}
        .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin: 20px 0; }}
        .stat-card {{ background: #edf2f7; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-value {{ font-size: 2em; font-weight: bold; color: #2c5282; }}
        .stat-label {{ color: #718096; font-size: 0.9em; margin-top: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th {{ background: #2c5282; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border-bottom: 1px solid #e2e8f0; }}
        tr:nth-child(even) {{ background: #f7fafc; }}
        .severity-CRITICAL {{ color: #e53e3e; font-weight: bold; }}
        .severity-HIGH {{ color: #dd6b20; font-weight: bold; }}
        .severity-MEDIUM {{ color: #d69e2e; font-weight: bold; }}
        .severity-LOW {{ color: #3182ce; font-weight: bold; }}
        .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 0.8em; font-weight: bold; color: white; }}
        .badge-ti {{ background: #e53e3e; }}
        .badge-category {{ background: #805ad5; }}
        .footer {{ margin-top: 40px; padding-top: 20px; border-top: 2px solid #e2e8f0; color: #718096; font-size: 0.9em; }}
    </style>
</head>
<body>
    <h1>🎯 Report Investigativo Threat Hunting</h1>
    
    <div class="metadata">
        <strong>Generato:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
        <strong>Query:</strong> {query or 'Tutti gli eventi'}<br>
        <strong>Finestra temporale:</strong> Ultime {hours} ore
    </div>

    <h2>📊 Statistiche</h2>
    <div class="stats">
        <div class="stat-card">
            <div class="stat-value">{len(findings)}</div>
            <div class="stat-label">Eventi Totali</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{timeline['stats']['unique_ips']}</div>
            <div class="stat-label">IP Unici</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{timeline['stats']['time_span_hours']:.1f}h</div>
            <div class="stat-label">Time Span</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{len(timeline['correlations'])}</div>
            <div class="stat-label">Correlazioni</div>
        </div>
    </div>

    <h2>🔍 Findings Dettagliati</h2>
    <table>
        <thead>
            <tr>
                <th>Timestamp</th>
                <th>Severità</th>
                <th>IP Sorgente</th>
                <th>TI</th>
                <th>Categoria</th>
                <th>Destinazione</th>
                <th>Dettagli</th>
            </tr>
        </thead>
        <tbody>
'''

        for f in findings[:50]:  # Max 50 per PDF
            ti_badge = '<span class="badge badge-ti">🚨 TI</span>' if f.get('ti_matched') else '—'
            cat_badge = f'<span class="badge badge-category">{f.get("attacker_category", "unknown")}</span>'
            
            html += f'''
            <tr>
                <td>{f.get('timestamp', '')}</td>
                <td class="severity-{f.get('severity', 'LOW')}">{f.get('severity', 'LOW')}</td>
                <td style="font-family: monospace;">{f.get('source_ip', '')}</td>
                <td>{ti_badge}</td>
                <td>{cat_badge}</td>
                <td style="font-family: monospace;">{f.get('destination', '')}</td>
                <td>{f.get('details', '')[:80]}...</td>
            </tr>
'''

        html += '''
        </tbody>
    </table>

    <div class="footer">
        <strong>Nanobot Threat Hunting System</strong><br>
        Report generato automaticamente da FASE 25 - Export Engine
    </div>
</body>
</html>'''

        return html

    def _generate_summary(self, findings: List[Dict]) -> Dict[str, Any]:
        """Genera summary statistico dei findings"""
        if not findings:
            return {}

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        ti_matches = 0
        categories = {}

        for f in findings:
            sev = f.get('severity', 'LOW')
            if sev in severity_counts:
                severity_counts[sev] += 1

            if f.get('ti_matched'):
                ti_matches += 1

            cat = f.get('attacker_category', 'unknown')
            categories[cat] = categories.get(cat, 0) + 1

        return {
            'severity_distribution': severity_counts,
            'ti_matches': ti_matches,
            'attacker_categories': categories,
            'total_findings': len(findings)
        }


# Singleton
_export_engine = None

def get_export_engine():
    """Ritorna istanza singleton del export engine"""
    global _export_engine
    if _export_engine is None:
        _export_engine = ExportEngine()
    return _export_engine


if __name__ == "__main__":
    # Test CLI
    engine = get_export_engine()

    print("📤 Export Engine - Test")
    print("=" * 60)

    # Test CSV
    csv_data = engine.export_csv(query="severity:HIGH AND last:24h", hours=24)
    print(f"\n📄 CSV generato: {len(csv_data)} caratteri")
    print(csv_data[:200] + "...")

    # Test JSON
    json_data = engine.export_json(query="severity:HIGH AND last:24h", hours=24)
    print(f"\n📋 JSON generato: {len(json_data)} caratteri")
    data = json.loads(json_data)
    print(f"   Findings: {data['metadata']['total_findings']}")

    # Test HTML
    html_data = engine.export_html_report(query="severity:HIGH AND last:24h", hours=24)
    print(f"\n🌐 HTML generato: {len(html_data)} caratteri")
    print(f"   (Salva come .html e apri nel browser per vedere il report)")
