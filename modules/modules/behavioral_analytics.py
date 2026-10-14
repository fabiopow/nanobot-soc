"""
Advanced Behavioral Analytics - FASE 41
Session analysis + Peer group anomaly scoring
"""
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List
from collections import Counter, defaultdict
import math
import logging

logger = logging.getLogger(__name__)

DB_PATH = '/opt/nanobot/data/nanobot_soc.db'
PEER_GROUPS_FILE = Path('/opt/nanobot/data/peer_groups.json')


def analyze_sessions(ip: str, hours: int = 24) -> Dict:
    """
    Analizza sessioni di un IP (raggruppamento attività in sessioni logiche).
    
    Sessione = attività consecutiva con gap < 30 minuti
    """
    try:
        if not Path(DB_PATH).exists():
            return {"ip": ip, "sessions": [], "error": "DB not found"}
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Verifica tabella
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'")
        if not cursor.fetchone():
            conn.close()
            return {"ip": ip, "sessions": [], "error": "No alerts table"}
        
        since = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        cursor.execute("""
            SELECT timestamp, severity, action, source_ip, destination_ip, protocol
            FROM alerts
            WHERE source_ip = ? AND timestamp >= ?
            ORDER BY timestamp
        """, (ip, since))
        
        events = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        if not events:
            return {"ip": ip, "sessions": [], "total_events": 0}
        
        # Raggruppa in sessioni (gap > 30min = nuova sessione)
        sessions = []
        current_session = [events[0]]
        
        for i in range(1, len(events)):
            try:
                t1 = datetime.fromisoformat(events[i-1]['timestamp'].replace('Z', '+00:00'))
                t2 = datetime.fromisoformat(events[i]['timestamp'].replace('Z', '+00:00'))
                gap_minutes = (t2 - t1).total_seconds() / 60
                
                if gap_minutes > 30:
                    # Chiudi sessione corrente
                    sessions.append(_summarize_session(current_session))
                    current_session = [events[i]]
                else:
                    current_session.append(events[i])
            except:
                current_session.append(events[i])
        
        # Ultima sessione
        if current_session:
            sessions.append(_summarize_session(current_session))
        
        # Statistiche aggregate
        if sessions:
            avg_duration = sum(s['duration_minutes'] for s in sessions) / len(sessions)
            avg_events = sum(s['event_count'] for s in sessions) / len(sessions)
            total_events = sum(s['event_count'] for s in sessions)
            
            # Anomaly score della sessione (basato su deviazione da media)
            for session in sessions:
                duration_dev = abs(session['duration_minutes'] - avg_duration) / max(avg_duration, 1)
                events_dev = abs(session['event_count'] - avg_events) / max(avg_events, 1)
                session['anomaly_score'] = round(min(100, (duration_dev + events_dev) * 50), 2)
        else:
            avg_duration = 0
            avg_events = 0
            total_events = 0
        
        return {
            "ip": ip,
            "period_hours": hours,
            "total_events": total_events,
            "sessions_count": len(sessions),
            "sessions": sessions,
            "stats": {
                "avg_session_duration_minutes": round(avg_duration, 2),
                "avg_events_per_session": round(avg_events, 2),
                "longest_session_minutes": max([s['duration_minutes'] for s in sessions]) if sessions else 0,
                "shortest_session_minutes": min([s['duration_minutes'] for s in sessions]) if sessions else 0,
                "most_active_hour": _get_peak_hour(sessions)
            }
        }
        
    except Exception as e:
        logger.error(f"Session analysis error: {e}", exc_info=True)
        return {"ip": ip, "error": str(e)}


def _summarize_session(events: List[Dict]) -> Dict:
    """Riassume una sessione in metriche."""
    if not events:
        return {}
    
    try:
        start = datetime.fromisoformat(events[0]['timestamp'].replace('Z', '+00:00'))
        end = datetime.fromisoformat(events[-1]['timestamp'].replace('Z', '+00:00'))
        duration = (end - start).total_seconds() / 60
    except:
        start = end = datetime.now()
        duration = 0
    
    severities = [e.get('severity', 'UNKNOWN') for e in events]
    actions = [e.get('action', 'unknown') for e in events]
    destinations = set(e.get('destination_ip', '') for e in events if e.get('destination_ip'))
    
    return {
        "start": events[0]['timestamp'],
        "end": events[-1]['timestamp'],
        "duration_minutes": round(duration, 2),
        "event_count": len(events),
        "severity_breakdown": dict(Counter(severities)),
        "unique_destinations": len(destinations),
        "top_actions": dict(Counter(actions).most_common(5)),
        "critical_events": sum(1 for s in severities if s in ('CRITICAL', 'critical'))
    }


def _get_peak_hour(sessions: List[Dict]) -> int:
    """Trova l'ora di picco attività."""
    hours = Counter()
    for session in sessions:
        try:
            start = datetime.fromisoformat(session['start'].replace('Z', '+00:00'))
            hours[start.hour] += session['event_count']
        except:
            pass
    
    return hours.most_common(1)[0][0] if hours else 0


def compute_peer_groups() -> Dict:
    """
    Calcola peer groups basati su comportamento simile.
    
    Gruppi basati su:
    - Volume alerts (low/medium/high)
    - Tipi di attività dominanti
    - Pattern orari
    """
    try:
        if not Path(DB_PATH).exists():
            return {"peer_groups": {}, "error": "DB not found"}
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'")
        if not cursor.fetchone():
            conn.close()
            return {"peer_groups": {}, "error": "No alerts table"}
        
        # Profili IP
        cursor.execute("""
            SELECT source_ip, 
                   COUNT(*) as total,
                   COUNT(DISTINCT destination_ip) as unique_dsts
            FROM alerts
            WHERE timestamp >= datetime('now', '-30 days')
            GROUP BY source_ip
            HAVING total > 5
        """)
        
        profiles = {}
        for row in cursor.fetchall():
            ip, total, unique_dsts = row
            profiles[ip] = {
                "total_alerts": total,
                "unique_destinations": unique_dsts,
                "activity_level": "high" if total > 100 else "medium" if total > 20 else "low"
            }
        
        conn.close()
        
        # Raggruppa in peer groups
        peer_groups = {
            "high_activity": [],
            "medium_activity": [],
            "low_activity": []
        }
        
        for ip, profile in profiles.items():
            group = profile['activity_level']
            peer_groups[f"{group}_activity"].append({
                "ip": ip,
                "profile": profile
            })
        
        # Salva
        result = {
            "peer_groups": peer_groups,
            "computed_at": datetime.now().isoformat(),
            "total_ips": len(profiles)
        }
        
        PEER_GROUPS_FILE.write_text(json.dumps(result, indent=2))
        
        return result
        
    except Exception as e:
        logger.error(f"Peer groups error: {e}")
        return {"peer_groups": {}, "error": str(e)}


def peer_group_anomaly(ip: str) -> Dict:
    """
    Calcola anomaly score di un IP rispetto al suo peer group.
    
    Score alto = comportamento anomalo vs peer.
    """
    try:
        # Carica peer groups
        if not PEER_GROUPS_FILE.exists():
            compute_peer_groups()
        
        pg_data = json.loads(PEER_GROUPS_FILE.read_text())
        
        # Trova il peer group dell'IP
        my_group = None
        my_profile = None
        
        for group_name, members in pg_data.get('peer_groups', {}).items():
            for member in members:
                if member['ip'] == ip:
                    my_group = group_name
                    my_profile = member['profile']
                    break
            if my_group:
                break
        
        if not my_group or not my_profile:
            return {
                "ip": ip,
                "peer_group": "unknown",
                "anomaly_score": 0,
                "note": "IP not in any peer group"
            }
        
        # Calcola statistiche del gruppo
        group_members = pg_data['peer_groups'][my_group]
        group_alerts = [m['profile']['total_alerts'] for m in group_members]
        
        mean = sum(group_alerts) / len(group_alerts)
        variance = sum((x - mean) ** 2 for x in group_alerts) / len(group_alerts)
        std = math.sqrt(variance) if variance > 0 else 1
        
        # Z-score
        z_score = (my_profile['total_alerts'] - mean) / std if std > 0 else 0
        
        # Anomaly score (0-100)
        anomaly_score = min(100, abs(z_score) * 25)
        
        return {
            "ip": ip,
            "peer_group": my_group,
            "peer_group_size": len(group_members),
            "anomaly_score": round(anomaly_score, 2),
            "z_score": round(z_score, 3),
            "interpretation": _interpret_z_score(z_score),
            "profile": my_profile,
            "group_stats": {
                "mean_alerts": round(mean, 2),
                "std_alerts": round(std, 2)
            },
            "computed_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Peer anomaly error: {e}")
        return {"ip": ip, "error": str(e)}


def _interpret_z_score(z: float) -> str:
    """Interpreta z-score."""
    abs_z = abs(z)
    if abs_z < 1:
        return "Normal behavior within peer group"
    elif abs_z < 2:
        return "Slightly deviant from peer group"
    elif abs_z < 3:
        return "Notable deviation - investigate"
    else:
        return "Highly anomalous - immediate investigation recommended"


if __name__ == '__main__':
    print("🧪 Test Behavioral Analytics...")
    
    sessions = analyze_sessions("192.168.1.1", hours=24)
    print(f"Sessions: {sessions.get('sessions_count', 0)}")
    print(f"Total events: {sessions.get('total_events', 0)}")
    
    pg = compute_peer_groups()
    print(f"Peer groups computed: {pg.get('total_ips', 0)} IPs")
    
    anomaly = peer_group_anomaly("192.168.1.1")
    print(f"Anomaly score: {anomaly.get('anomaly_score')}/100 ({anomaly.get('interpretation')})")
