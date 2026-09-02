#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 33 — MITRE ATT&CK Coverage Matrix
=======================================
Genera coverage matrix completa per validare detection capabilities.

Autore: Nanobot SOC Team
Versione: 1.0.0
"""

import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass

logger = logging.getLogger("nanobot.mitre_coverage")


# ============================================================
# MITRE ATT&CK FRAMEWORK (Enterprise)
# ============================================================

MITRE_TACTICS = {
    "TA0043": {"name": "Reconnaissance", "color": "#9C27B0"},
    "TA0042": {"name": "Resource Development", "color": "#673AB7"},
    "TA0001": {"name": "Initial Access", "color": "#3F51B5"},
    "TA0002": {"name": "Execution", "color": "#2196F3"},
    "TA0003": {"name": "Persistence", "color": "#03A9F4"},
    "TA0004": {"name": "Privilege Escalation", "color": "#00BCD4"},
    "TA0005": {"name": "Defense Evasion", "color": "#009688"},
    "TA0006": {"name": "Credential Access", "color": "#4CAF50"},
    "TA0007": {"name": "Discovery", "color": "#8BC34A"},
    "TA0008": {"name": "Lateral Movement", "color": "#CDDC39"},
    "TA0009": {"name": "Collection", "color": "#FFEB3B"},
    "TA0011": {"name": "Command and Control", "color": "#FFC107"},
    "TA0010": {"name": "Exfiltration", "color": "#FF9800"},
    "TA0040": {"name": "Impact", "color": "#FF5722"},
}

# Tecniche principali per tactic (subset per coverage)
MITRE_TECHNIQUES = {
    "TA0043": [  # Reconnaissance
        ("T1595", "Active Scanning"),
        ("T1592", "Gather Victim Host Information"),
        ("T1589", "Gather Victim Identity Information"),
    ],
    "TA0042": [  # Resource Development
        ("T1583", "Acquire Infrastructure"),
        ("T1584", "Compromise Infrastructure"),
        ("T1587", "Develop Capabilities"),
    ],
    "TA0001": [  # Initial Access
        ("T1190", "Exploit Public-Facing Application"),
        ("T1566", "Phishing"),
        ("T1078", "Valid Accounts"),
        ("T1133", "External Remote Services"),
    ],
    "TA0002": [  # Execution
        ("T1059", "Command and Scripting Interpreter"),
        ("T1203", "Exploitation for Client Execution"),
        ("T1053", "Scheduled Task/Job"),
    ],
    "TA0003": [  # Persistence
        ("T1053", "Scheduled Task/Job"),
        ("T1547", "Boot or Logon Autostart Execution"),
        ("T1078", "Valid Accounts"),
        ("T1136", "Create Account"),
    ],
    "TA0004": [  # Privilege Escalation
        ("T1548", "Abuse Elevation Control Mechanism"),
        ("T1068", "Exploitation for Privilege Escalation"),
        ("T1078", "Valid Accounts"),
    ],
    "TA0005": [  # Defense Evasion
        ("T1070", "Indicator Removal"),
        ("T1027", "Obfuscated Files or Information"),
        ("T1055", "Process Injection"),
        ("T1562", "Impair Defenses"),
    ],
    "TA0006": [  # Credential Access
        ("T1110", "Brute Force"),
        ("T1552", "Unsecured Credentials"),
        ("T1003", "OS Credential Dumping"),
    ],
    "TA0007": [  # Discovery
        ("T1046", "Network Service Scanning"),
        ("T1087", "Account Discovery"),
        ("T1083", "File and Directory Discovery"),
        ("T1016", "System Network Configuration Discovery"),
    ],
    "TA0008": [  # Lateral Movement
        ("T1021", "Remote Services"),
        ("T1570", "Lateral Tool Transfer"),
        ("T1080", "Taint Shared Content"),
    ],
    "TA0009": [  # Collection
        ("T1005", "Data from Local System"),
        ("T1039", "Data from Network Shared Drive"),
        ("T1113", "Screen Capture"),
    ],
    "TA0011": [  # Command and Control
        ("T1071", "Application Layer Protocol"),
        ("T1105", "Ingress Tool Transfer"),
        ("T1571", "Non-Standard Port"),
        ("T1095", "Non-Application Layer Protocol"),
    ],
    "TA0010": [  # Exfiltration
        ("T1041", "Exfiltration Over C2 Channel"),
        ("T1048", "Exfiltration Over Alternative Protocol"),
        ("T1567", "Exfiltration Over Web Service"),
    ],
    "TA0040": [  # Impact
        ("T1486", "Data Encrypted for Impact"),
        ("T1499", "Endpoint Denial of Service"),
        ("T1485", "Data Destruction"),
    ],
}


# ============================================================
# COVERAGE ENGINE
# ============================================================

class MitreCoverageEngine:
    """Genera e gestisce la coverage matrix MITRE ATT&CK"""

    def __init__(self):
        self.coverage_data = None

    def generate_coverage_matrix(self) -> Dict:
        """
        Genera la coverage matrix completa.
        
        Returns:
            Dict con coverage per tactic e technique
        """
        try:
            from modules.purple_team_engine import get_purple_team_engine
            
            pt_engine = get_purple_team_engine()
            scenarios = pt_engine.list_scenarios()
            
            # Estrai tecniche coperte
            covered_techniques = set()
            for s in scenarios:
                covered_techniques.add(s['mitre_technique'])
            
            # Genera matrix
            matrix = {}
            total_techniques = 0
            total_covered = 0
            
            for tactic_id, tactic_info in MITRE_TACTICS.items():
                tactic_name = tactic_info['name']
                techniques = MITRE_TECHNIQUES.get(tactic_id, [])
                
                tactic_data = {
                    "tactic_id": tactic_id,
                    "tactic_name": tactic_name,
                    "color": tactic_info['color'],
                    "techniques": [],
                    "covered_count": 0,
                    "total_count": len(techniques),
                    "coverage_pct": 0
                }
                
                for tech_id, tech_name in techniques:
                    is_covered = tech_id in covered_techniques
                    tactic_data["techniques"].append({
                        "technique_id": tech_id,
                        "technique_name": tech_name,
                        "covered": is_covered
                    })
                    
                    total_techniques += 1
                    if is_covered:
                        tactic_data["covered_count"] += 1
                        total_covered += 1
                
                # Calcola coverage %
                if tactic_data["total_count"] > 0:
                    tactic_data["coverage_pct"] = round(
                        (tactic_data["covered_count"] / tactic_data["total_count"]) * 100, 1
                    )
                
                matrix[tactic_id] = tactic_data
            
            # Statistiche globali
            overall_coverage = round((total_covered / total_techniques * 100), 1) if total_techniques > 0 else 0
            
            self.coverage_data = {
                "generated_at": datetime.now().isoformat(),
                "total_tactics": len(matrix),
                "total_techniques": total_techniques,
                "total_covered": total_covered,
                "overall_coverage_pct": overall_coverage,
                "matrix": matrix
            }
            
            return self.coverage_data
            
        except Exception as e:
            logger.error(f"[MITRE Coverage] Errore: {e}", exc_info=True)
            return {"error": str(e)}

    def get_gap_analysis(self) -> Dict:
        """Analisi dei gap di detection"""
        if not self.coverage_data:
            self.generate_coverage_matrix()
        
        gaps = []
        partial_coverage = []
        
        for tactic_id, tactic_data in self.coverage_data["matrix"].items():
            uncovered = [t for t in tactic_data["techniques"] if not t["covered"]]
            
            if len(uncovered) == tactic_data["total_count"]:
                # Tactic completamente non coperta
                gaps.append({
                    "tactic": tactic_data["tactic_name"],
                    "tactic_id": tactic_id,
                    "severity": "critical",
                    "uncovered_techniques": len(uncovered),
                    "techniques": [t["technique_id"] for t in uncovered]
                })
            elif len(uncovered) > 0:
                # Tactic parzialmente coperta
                partial_coverage.append({
                    "tactic": tactic_data["tactic_name"],
                    "tactic_id": tactic_id,
                    "coverage_pct": tactic_data["coverage_pct"],
                    "uncovered": [t["technique_id"] for t in uncovered]
                })
        
        return {
            "critical_gaps": gaps,
            "partial_coverage": partial_coverage,
            "total_gaps": len(gaps),
            "total_partial": len(partial_coverage)
        }

    def get_coverage_summary(self) -> Dict:
        """Riassunto coverage per reporting"""
        if not self.coverage_data:
            self.generate_coverage_matrix()
        
        summary = {
            "overall": self.coverage_data["overall_coverage_pct"],
            "by_tactic": {},
            "best_covered": [],
            "worst_covered": [],
            "recommendations": []
        }
        
        # Coverage per tactic
        for tactic_id, data in self.coverage_data["matrix"].items():
            summary["by_tactic"][data["tactic_name"]] = data["coverage_pct"]
        
        # Top 3 best/worst
        sorted_tactics = sorted(
            self.coverage_data["matrix"].items(),
            key=lambda x: x[1]["coverage_pct"],
            reverse=True
        )
        
        summary["best_covered"] = [
            {"tactic": t[1]["tactic_name"], "pct": t[1]["coverage_pct"]}
            for t in sorted_tactics[:3]
        ]
        
        summary["worst_covered"] = [
            {"tactic": t[1]["tactic_name"], "pct": t[1]["coverage_pct"]}
            for t in sorted_tactics[-3:]
        ]
        
        # Raccomandazioni
        if summary["overall"] < 50:
            summary["recommendations"].append(
                "⚠️ Coverage sotto 50% — prioritizzare scenari per tactic critiche"
            )
        
        gaps = self.get_gap_analysis()
        if gaps["critical_gaps"]:
            summary["recommendations"].append(
                f"🚨 {len(gaps['critical_gaps'])} tactic completamente scoperte"
            )
        
        return summary

    def export_json(self) -> str:
        """Esporta coverage matrix in JSON"""
        if not self.coverage_data:
            self.generate_coverage_matrix()
        return json.dumps(self.coverage_data, indent=2)

    def export_markdown(self) -> str:
        """Esporta coverage matrix in Markdown"""
        if not self.coverage_data:
            self.generate_coverage_matrix()
        
        md = "# MITRE ATT&CK Coverage Matrix\n\n"
        md += f"**Generated:** {self.coverage_data['generated_at']}\n"
        md += f"**Overall Coverage:** {self.coverage_data['overall_coverage_pct']}%\n\n"
        
        md += "| Tactic | Coverage | Techniques |\n"
        md += "|--------|----------|------------|\n"
        
        for tactic_id, data in self.coverage_data["matrix"].items():
            covered = data["covered_count"]
            total = data["total_count"]
            pct = data["coverage_pct"]
            md += f"| {data['tactic_name']} | {pct}% ({covered}/{total}) | "
            md += ", ".join([t["technique_id"] for t in data["techniques"] if t["covered"]])
            md += " |\n"
        
        return md


# ============================================================
# SINGLETON
# ============================================================

_engine = None

def get_mitre_coverage_engine() -> MitreCoverageEngine:
    """Ritorna istanza singleton"""
    global _engine
    if _engine is None:
        _engine = MitreCoverageEngine()
    return _engine


if __name__ == "__main__":
    # Test
    logging.basicConfig(level=logging.INFO)
    engine = get_mitre_coverage_engine()
    
    print("🧪 Test MITRE Coverage Engine")
    print("=" * 60)
    
    coverage = engine.generate_coverage_matrix()
    print(f"\n📊 Coverage Matrix:")
    print(f"   • Tattiche: {coverage['total_tactics']}")
    print(f"   • Tecniche totali: {coverage['total_techniques']}")
    print(f"   • Tecniche coperte: {coverage['total_covered']}")
    print(f"   • Coverage: {coverage['overall_coverage_pct']}%")
    
    print(f"\n📋 Coverage per tactic:")
    for tactic_id, data in coverage['matrix'].items():
        emoji = "✅" if data['coverage_pct'] >= 50 else "⚠️" if data['coverage_pct'] > 0 else "❌"
        print(f"   {emoji} {data['tactic_name']}: {data['coverage_pct']}%")
    
    gaps = engine.get_gap_analysis()
    print(f"\n⚠️ Critical gaps: {gaps['total_gaps']}")
    print(f"⚠️ Partial coverage: {gaps['total_partial']}")
    
    print("\n✅ Test completato")
