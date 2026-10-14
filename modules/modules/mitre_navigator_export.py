"""
ATT&CK Navigator Layer Export
Genera layer JSON compatibili con MITRE ATT&CK Navigator
https://mitre-attack.github.io/attack-navigator/
"""
import json
from typing import Dict, List, Optional
from datetime import datetime
from pathlib import Path

def generate_navigator_layer(
    techniques_seen: List[Dict],
    name: str = "Nanobot SOC - Observed Techniques",
    description: str = "Techniques observed by Nanobot SOC",
    domain: str = "enterprise-attack",
    version: str = "4.5"
) -> Dict:
    """
    Genera un layer JSON per ATT&CK Navigator.
    
    Args:
        techniques_seen: Lista di dict con {technique_id, count, severity, ...}
        name: Nome del layer
        description: Descrizione
        domain: enterprise-attack, mobile-attack, ics-attack
        version: Versione ATT&CK
    
    Returns:
        Dict compatibile con ATT&CK Navigator layer format
    """
    
    # Struttura base layer Navigator
    layer = {
        "name": name,
        "versions": {
            "attack": version,
            "navigator": "4.9.5",
            "layer": "4.5"
        },
        "domain": domain,
        "description": description,
        "filters": {
            "platforms": ["Linux", "Windows", "macOS", "Cloud", "Container"]
        },
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
            "expandedSubtechniques": "none"
        },
        "hideDisabled": False,
        "techniques": [],
        "gradient": {
            "colors": ["#ffffff", "#ff6666"],
            "minValue": 0,
            "maxValue": 100
        },
        "legendItems": [
            {"label": "Seen (low)", "color": "#ffff00"},
            {"label": "Seen (medium)", "color": "#ff9900"},
            {"label": "Seen (high)", "color": "#ff6666"},
            {"label": "Detected by Nanobot", "color": "#00ff00"}
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False
    }
    
    # Aggiungi tecniche osservate
    max_count = max([t.get('count', 1) for t in techniques_seen]) if techniques_seen else 1
    
    for tech in techniques_seen:
        technique_id = tech.get('technique_id', '')
        count = tech.get('count', 0)
        severity = tech.get('severity', 'MEDIUM')
        
        # Calcola score normalizzato (0-100)
        score = int((count / max_count) * 100) if max_count > 0 else 0
        
        # Colore basato su severity
        if severity == 'CRITICAL':
            color = '#ff0000'
            score = 100
        elif severity == 'HIGH':
            color = '#ff6666'
        elif severity == 'MEDIUM':
            color = '#ff9900'
        else:
            color = '#ffff00'
        
        technique_entry = {
            "techniqueID": technique_id,
            "tactic": tech.get('tactic', ''),
            "score": score,
            "color": color,
            "comment": f"Seen {count} times, severity: {severity}",
            "enabled": True,
            "metadata": [
                {"name": "Count", "value": str(count)},
                {"name": "Severity", "value": severity},
                {"name": "Source", "value": "Nanobot SOC"}
            ],
            "links": [],
            "showSubtechniques": False
        }
        
        layer["techniques"].append(technique_entry)
    
    # Aggiungi metadata globali
    layer["metadata"] = [
        {"name": "Generated", "value": datetime.now().isoformat()},
        {"name": "Generator", "value": "Nanobot SOC"},
        {"name": "Total Techniques", "value": str(len(techniques_seen))},
        {"name": "Total Events", "value": str(sum([t.get('count', 0) for t in techniques_seen]))}
    ]
    
    return layer


def generate_coverage_layer(
    detected_techniques: List[str],
    monitored_techniques: List[str],
    name: str = "Nanobot SOC - Coverage"
) -> Dict:
    """
    Genera layer che mostra coverage (cosa rileviamo vs cosa monitoriamo).
    """
    
    layer = {
        "name": name,
        "versions": {"attack": "14.1", "navigator": "4.9.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Detection coverage - what we detect vs what we monitor",
        "filters": {"platforms": ["Linux", "Windows", "macOS"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": [],
        "gradient": {"colors": ["#ffffff", "#00ff00"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Detected (Active)", "color": "#00ff00"},
            {"label": "Monitored (Passive)", "color": "#0099ff"},
            {"label": "Not Covered", "color": "#ff0000"}
        ],
        "metadata": [],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True
    }
    
    # Tecniche rilevate (verde)
    for tech_id in detected_techniques:
        layer["techniques"].append({
            "techniqueID": tech_id,
            "score": 100,
            "color": "#00ff00",
            "comment": "Actively detected by Nanobot",
            "enabled": True
        })
    
    # Tecniche monitorate ma non rilevate (blu)
    for tech_id in monitored_techniques:
        if tech_id not in detected_techniques:
            layer["techniques"].append({
                "techniqueID": tech_id,
                "score": 50,
                "color": "#0099ff",
                "comment": "Monitored but not actively detected",
                "enabled": True
            })
    
    return layer


def export_to_file(layer: Dict, output_path: str) -> bool:
    """Salva layer JSON su file."""
    try:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, 'w') as f:
            json.dump(layer, f, indent=2)
        return True
    except Exception as e:
        print(f"Error exporting layer: {e}")
        return False


def load_techniques_from_db(days: int = 30) -> List[Dict]:
    """
    Carica tecniche osservate dal database Nanobot.
    Integra con MITRE mapper esistente.
    """
    techniques = {}
    
    try:
        from modules.mitre_mapper import MITREMapping
        mapper = MITREMapping()
        
        # Qui dovresti integrare con il tuo DB delle detections
        # Esempio: query su alerts con MITRE techniques
        
        # Per ora, placeholder per integrazione futura
        # In produzione, query il tuo database delle detections
        
    except Exception as e:
        print(f"Error loading techniques: {e}")
    
    return list(techniques.values())


if __name__ == '__main__':
    # Test
    test_techniques = [
        {"technique_id": "T1059.004", "count": 15, "severity": "HIGH", "tactic": "execution"},
        {"technique_id": "T1071.001", "count": 8, "severity": "MEDIUM", "tactic": "command-and-control"},
        {"technique_id": "T1053.003", "count": 3, "severity": "CRITICAL", "tactic": "persistence"}
    ]
    
    layer = generate_navigator_layer(test_techniques)
    export_to_file(layer, '/tmp/test_navigator_layer.json')
    
    print(f"✅ Test layer generato: /tmp/test_navigator_layer.json")
    print(f"   Tecniche: {len(layer['techniques'])}")
