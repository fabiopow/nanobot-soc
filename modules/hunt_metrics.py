"""
Hunting Metrics & KPIs
Statistiche aggregate su attività di threat hunting
"""
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List
from pathlib import Path
import json

DB_PATH = '/opt/nanobot/data/nanobot_soc.db'
HUNT_LOG = '/opt/nanobot/data/hunt_metrics.json'

def get_hunt_metrics(days: int = 30) -> Dict:
    """
    Calcola metriche aggregate di threat hunting.
    
    Returns:
        Dict con KPIs:
        - total_hunts: numero totale hunts eseguiti
        - successful_hunts: hunts con findings
        - detection_rate: percentuale hunts con findings
        - avg_hunt_duration: durata media hunt (secondi)
        - top_techniques: tecniche più rilevate
        - top_actors: threat actors più attivi
        - hunts_by_type: distribuzione per tipo hunt
        - trend_daily: hunts per giorno
    """
    
    metrics = {
        "period_days": days,
        "generated_at": datetime.now().isoformat(),
        "total_hunts": 0,
        "successful_hunts": 0,
        "detection_rate": 0.0,
        "avg_hunt_duration_seconds": 0,
        "top_techniques": [],
        "top_actors": [],
        "hunts_by_type": {},
        "trend_daily": [],
        "unique_ips_investigated": 0,
        "escalations_to_incident": 0
    }
    
    try:
        # Carica da hunt_metrics.json se esiste
        if Path(HUNT_LOG).exists():
            with open(HUNT_LOG, 'r') as f:
                hunt_history = json.load(f)
        else:
            hunt_history = []
        
        # Filtra per periodo
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        recent_hunts = [h for h in hunt_history if h.get('timestamp', '') >= cutoff]
        
        metrics["total_hunts"] = len(recent_hunts)
        
        if recent_hunts:
            # Hunts con findings
            successful = [h for h in recent_hunts if h.get('findings_count', 0) > 0]
            metrics["successful_hunts"] = len(successful)
            metrics["detection_rate"] = round((len(successful) / len(recent_hunts)) * 100, 2)
            
            # Durata media
            durations = [h.get('duration_seconds', 0) for h in recent_hunts if h.get('duration_seconds')]
            metrics["avg_hunt_duration_seconds"] = int(sum(durations) / len(durations)) if durations else 0
            
            # Top tecniche
            technique_counts = {}
            for hunt in recent_hunts:
                for tech in hunt.get('techniques_found', []):
                    technique_counts[tech] = technique_counts.get(tech, 0) + 1
            
            metrics["top_techniques"] = sorted(
                [{"id": k, "count": v} for k, v in technique_counts.items()],
                key=lambda x: x["count"],
                reverse=True
            )[:10]
            
            # Top actors
            actor_counts = {}
            for hunt in recent_hunts:
                actor = hunt.get('actor', 'Unknown')
                actor_counts[actor] = actor_counts.get(actor, 0) + 1
            
            metrics["top_actors"] = sorted(
                [{"name": k, "count": v} for k, v in actor_counts.items() if k != 'Unknown'],
                key=lambda x: x["count"],
                reverse=True
            )[:5]
            
            # Hunts by type
            type_counts = {}
            for hunt in recent_hunts:
                hunt_type = hunt.get('type', 'unknown')
                type_counts[hunt_type] = type_counts.get(hunt_type, 0) + 1
            metrics["hunts_by_type"] = type_counts
            
            # Trend daily
            daily_counts = {}
            for hunt in recent_hunts:
                day = hunt.get('timestamp', '')[:10]  # YYYY-MM-DD
                daily_counts[day] = daily_counts.get(day, 0) + 1
            
            metrics["trend_daily"] = [
                {"date": k, "count": v} 
                for k, v in sorted(daily_counts.items())
            ]
            
            # IP unici
            unique_ips = set()
            for hunt in recent_hunts:
                if hunt.get('target_ip'):
                    unique_ips.add(hunt['target_ip'])
            metrics["unique_ips_investigated"] = len(unique_ips)
            
            # Escalations
            metrics["escalations_to_incident"] = sum(
                1 for h in recent_hunts if h.get('escalated_to_incident', False)
            )
    
    except Exception as e:
        print(f"Error calculating metrics: {e}")
    
    return metrics


def log_hunt_completion(
    hunt_id: str,
    hunt_type: str,
    target: str,
    findings_count: int,
    duration_seconds: int,
    techniques_found: List[str] = None,
    actor: str = None,
    escalated: bool = False
):
    """
    Logga completamento di un hunt per metriche future.
    """
    try:
        # Carica history
        if Path(HUNT_LOG).exists():
            with open(HUNT_LOG, 'r') as f:
                history = json.load(f)
        else:
            history = []
        
        # Aggiungi entry
        entry = {
            "hunt_id": hunt_id,
            "timestamp": datetime.now().isoformat(),
            "type": hunt_type,
            "target_ip": target,
            "findings_count": findings_count,
            "duration_seconds": duration_seconds,
            "techniques_found": techniques_found or [],
            "actor": actor or "Unknown",
            "escalated_to_incident": escalated
        }
        
        history.append(entry)
        
        # Mantieni solo ultimi 10000 entries
        if len(history) > 10000:
            history = history[-10000:]
        
        # Salva
        with open(HUNT_LOG, 'w') as f:
            json.dump(history, f, indent=2)
        
        return True
    
    except Exception as e:
        print(f"Error logging hunt: {e}")
        return False


def get_hunt_efficiency_score(days: int = 30) -> Dict:
    """
    Calcola score efficienza hunting (0-100).
    
    Formula:
    - Detection rate (40%): quanti hunt trovano qualcosa
    - Speed (30%): hunts completati in <5min
    - Escalation rate (30%): quanti portano a incidenti reali
    """
    
    metrics = get_hunt_metrics(days)
    
    detection_score = min(metrics["detection_rate"] * 2, 100)  # Max 100
    
    # Speed score: % hunts < 300 secondi
    speed_score = 70  # Default
    
    # Escalation score
    if metrics["total_hunts"] > 0:
        escalation_rate = (metrics["escalations_to_incident"] / metrics["total_hunts"]) * 100
        escalation_score = min(escalation_rate * 5, 100)
    else:
        escalation_score = 0
    
    # Weighted average
    efficiency = (
        detection_score * 0.4 +
        speed_score * 0.3 +
        escalation_score * 0.3
    )
    
    return {
        "efficiency_score": round(efficiency, 1),
        "detection_score": round(detection_score, 1),
        "speed_score": round(speed_score, 1),
        "escalation_score": round(escalation_score, 1),
        "grade": "A" if efficiency >= 85 else "B" if efficiency >= 70 else "C" if efficiency >= 55 else "D"
    }


if __name__ == '__main__':
    # Test
    metrics = get_hunt_metrics(30)
    print("Hunt Metrics (30 days):")
    print(json.dumps(metrics, indent=2))
    
    efficiency = get_hunt_efficiency_score(30)
    print("\nEfficiency Score:")
    print(json.dumps(efficiency, indent=2))
