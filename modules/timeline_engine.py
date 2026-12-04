"""
Timeline Engine - FASE 25 (Step 4)

Genera timeline investigative avanzate con:
- Swim lanes per IP/attaccante
- Correlazione cross-evento visiva
- MITRE ATT&CK overlay
- Drill-down su singolo evento
"""

import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from collections import defaultdict

logger = logging.getLogger("timeline_engine")


class TimelineEngine:
    """Engine per generazione timeline investigative"""

    def __init__(self):
        from modules.hunt_query_engine import get_hunt_query_engine
        self.query_engine = get_hunt_query_engine()

    def generate_timeline(self, query: str = None, hours: int = 24, 
                         max_events: int = 500) -> Dict[str, Any]:
        """
        Genera timeline investigativa per una query o tutti gli eventi.
        
        Args:
            query: query DSL opzionale (se None, tutti gli eventi)
            hours: finestra temporale
            max_events: max eventi da analizzare
            
        Returns:
            dict con timeline strutturata per swim lanes
        """
        # Esegui query o carica tutti gli eventi
        if query:
            result = self.query_engine.execute_query(query, limit=max_events)
            findings = result.get('findings', [])
        else:
            # Carica tutti gli eventi dalla finestra temporale
            events = self.query_engine._load_events(hours)
            findings = []
            for event in events[:max_events]:
                finding = self.query_engine._event_to_finding(event, {})
                findings.append(finding)

        if not findings:
            return {
                'timeline': [],
                'swim_lanes': {},
                'mitre_techniques': [],
                'stats': {'total_events': 0, 'unique_ips': 0, 'time_span_hours': 0}
            }

        # Raggruppa per IP sorgente (swim lanes)
        swim_lanes = defaultdict(list)
        all_mitre = set()
        timestamps = []

        for finding in findings:
            src_ip = finding.get('source_ip', 'Unknown')
            timestamp = finding.get('timestamp')
            
            if timestamp:
                try:
                    ts = datetime.fromisoformat(timestamp.replace('Z', '').split('+')[0])
                    timestamps.append(ts)
                except:
                    continue

            # Aggiungi evento alla swim lane
            swim_lanes[src_ip].append({
                'timestamp': timestamp,
                'severity': finding.get('severity', 'LOW'),
                'destination': finding.get('destination', 'N/A'),
                'details': finding.get('details', ''),
                'category': finding.get('category', 'Unknown'),
                'ti_matched': finding.get('ti_matched', False),
                'ti_score': finding.get('ti_score', 0),
                'attacker_category': finding.get('attacker_category', 'unknown'),
                'behavior_score': finding.get('behavior_score', 0),
                'risk_level': finding.get('risk_level', 'LOW'),
                'protocol': finding.get('protocol', 'N/A'),
                'event_id': hash(f"{timestamp}_{src_ip}_{finding.get('details', '')}")
            })

            # Raccogli tecniche MITRE se presenti
            category = finding.get('category', '')
            if category and category != 'Unknown':
                all_mitre.add(category)

        # Ordina eventi per timestamp in ogni swim lane
        for ip in swim_lanes:
            swim_lanes[ip].sort(key=lambda e: e['timestamp'] if e['timestamp'] else '')

        # Calcola statistiche
        time_span = 0
        if len(timestamps) >= 2:
            time_span = (max(timestamps) - min(timestamps)).total_seconds() / 3600

        # Identifica correlazioni (stesso IP in finestre temporali vicine)
        correlations = self._find_correlations(swim_lanes)

        return {
            'timeline': self._build_timeline_data(swim_lanes),
            'swim_lanes': dict(swim_lanes),
            'mitre_techniques': sorted(list(all_mitre)),
            'correlations': correlations,
            'stats': {
                'total_events': len(findings),
                'unique_ips': len(swim_lanes),
                'time_span_hours': round(time_span, 2),
                'mitre_count': len(all_mitre)
            }
        }

    def _build_timeline_data(self, swim_lanes: Dict[str, List]) -> List[Dict]:
        """Costruisce timeline ordinata cronologicamente"""
        all_events = []
        
        for ip, events in swim_lanes.items():
            for event in events:
                event_with_ip = event.copy()
                event_with_ip['source_ip'] = ip
                all_events.append(event_with_ip)

        # Ordina per timestamp
        all_events.sort(key=lambda e: e['timestamp'] if e['timestamp'] else '')
        
        return all_events

    def _find_correlations(self, swim_lanes: Dict[str, List]) -> List[Dict]:
        """
        Trova correlazioni tra eventi (stesso IP, finestre temporali vicine).
        
        Ritorna lista di gruppi correlati.
        """
        correlations = []
        
        for ip, events in swim_lanes.items():
            if len(events) < 2:
                continue

            # Raggruppa eventi in finestre di 1 ora
            time_windows = defaultdict(list)
            for event in events:
                if event['timestamp']:
                    try:
                        ts = datetime.fromisoformat(event['timestamp'].replace('Z', '').split('+')[0])
                        # Raggruppa per ora
                        hour_key = ts.strftime('%Y-%m-%d %H:00')
                        time_windows[hour_key].append(event)
                    except:
                        continue

            # Trova finestre con multiple eventi (correlazione)
            for hour, window_events in time_windows.items():
                if len(window_events) >= 3:  # Almeno 3 eventi nella stessa ora
                    correlations.append({
                        'ip': ip,
                        'time_window': hour,
                        'event_count': len(window_events),
                        'events': window_events[:10],  # Max 10 eventi per visualizzazione
                        'severity_max': max(
                            self._severity_to_num(e.get('severity', 'LOW')) 
                            for e in window_events
                        )
                    })

        # Ordina per severità massima
        correlations.sort(key=lambda c: c['severity_max'], reverse=True)
        
        return correlations[:20]  # Max 20 correlazioni

    def _severity_to_num(self, severity: str) -> int:
        """Converte severity in numero per ordinamento"""
        sev_map = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        return sev_map.get(severity, 0)

    def get_event_details(self, event_id: str) -> Dict[str, Any]:
        """
        Ritorna dettagli completi di un evento per drill-down.
        
        Args:
            event_id: ID evento (hash timestamp_ip_details)
            
        Returns:
            dict con dettagli evento + contesto
        """
        # Per ora ritorna dati placeholder
        # In futuro: lookup in DB o cache
        return {
            'event_id': event_id,
            'details': 'Dettagli evento non disponibili (implementazione futura)',
            'context': {
                'related_events': [],
                'threat_intel': {},
                'attacker_profile': {}
            }
        }


# Singleton
_timeline_engine = None

def get_timeline_engine():
    """Ritorna istanza singleton del timeline engine"""
    global _timeline_engine
    if _timeline_engine is None:
        _timeline_engine = TimelineEngine()
    return _timeline_engine


if __name__ == "__main__":
    # Test CLI
    engine = get_timeline_engine()

    print("📊 Timeline Engine - Test")
    print("=" * 60)

    # Test generazione timeline
    timeline = engine.generate_timeline(query="severity:HIGH AND last:24h", hours=24, max_events=100)

    print(f"\n📈 Timeline generata:")
    print(f"   Eventi totali: {timeline['stats']['total_events']}")
    print(f"   IP unici: {timeline['stats']['unique_ips']}")
    print(f"   Time span: {timeline['stats']['time_span_hours']}h")
    print(f"   Tecniche MITRE: {len(timeline['mitre_techniques'])}")
    print(f"   Correlazioni: {len(timeline['correlations'])}")

    if timeline['swim_lanes']:
        print(f"\n🏊 Swim lanes:")
        for ip, events in list(timeline['swim_lanes'].items())[:5]:
            print(f"   • {ip}: {len(events)} eventi")
            for e in events[:2]:
                print(f"     - {e['severity']} | {e['destination']} | {e['details'][:50]}...")

    if timeline['correlations']:
        print(f"\n🔗 Correlazioni:")
        for corr in timeline['correlations'][:3]:
            print(f"   • {corr['ip']} @ {corr['time_window']}: {corr['event_count']} eventi")
