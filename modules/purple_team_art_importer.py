#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 33+ — Atomic Red Team (ART) YAML Importer
================================================
Importa test da Atomic Red Team ufficiale e li converte
in scenari Purple Team Nanobot.

Autore: Nanobot SOC Team
Repository: https://github.com/redcanaryco/atomic-red-team
"""

import json
import logging
import re
from pathlib import Path
from typing import Dict, List, Optional

import yaml

logger = logging.getLogger("nanobot.art_importer")


# ============================================================
# ART IMPORTER
# ============================================================

class AtomicRedTeamImporter:
    """Importa test Atomic Red Team in formato YAML"""
    
    ART_REPO_URL = "https://github.com/redcanaryco/atomic-red-team"
    ART_LOCAL_PATH = "data/atomic-red-team"
    
    def __init__(self):
        self.art_path = Path(self.ART_LOCAL_PATH)
    
    def clone_repo(self) -> bool:
        """Clona repository Atomic Red Team"""
        import subprocess
        
        if self.art_path.exists():
            logger.info("[ART] Repository già presente, pull updates...")
            try:
                subprocess.run(
                    ["git", "pull"],
                    cwd=self.art_path,
                    capture_output=True,
                    timeout=60
                )
                return True
            except Exception as e:
                logger.warning(f"[ART] Pull failed: {e}")
                return False
        
        logger.info("[ART] Cloning repository...")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", 
                 "https://github.com/redcanaryco/atomic-red-team.git",
                 str(self.art_path)],
                capture_output=True,
                timeout=300
            )
            logger.info("[ART] Repository cloned")
            return True
        except Exception as e:
            logger.error(f"[ART] Clone failed: {e}")
            return False
    
    def list_available_tests(self, technique: Optional[str] = None) -> List[Dict]:
        """Lista test disponibili"""
        tests = []
        
        if not self.art_path.exists():
            return tests
        
        # Cerca YAML
        yaml_files = list(self.art_path.glob("atomics/**/*.yaml"))
        
        for yaml_file in yaml_files:
            try:
                with open(yaml_file) as f:
                    data = yaml.safe_load(f)
                
                if not data:
                    continue
                
                # Filtra per technique
                tech_id = data.get("attack_technique", "")
                if technique and technique.upper() not in tech_id.upper():
                    continue
                
                for test in data.get("atomic_tests", []):
                    tests.append({
                        "technique_id": tech_id,
                        "technique_name": data.get("display_name", ""),
                        "test_name": test.get("name", ""),
                        "description": test.get("description", "")[:200],
                        "platforms": test.get("supported_platforms", []),
                        "file": str(yaml_file)
                    })
            except Exception as e:
                continue
        
        return tests
    
    def import_test(self, yaml_file: str, test_index: int = 0) -> Optional[Dict]:
        """
        Importa un singolo test e lo converte in scenario Nanobot.
        
        Args:
            yaml_file: path file YAML ART
            test_index: indice del test nel file (default primo)
        
        Returns:
            Scenario Nanobot pronto per essere aggiunto
        """
        try:
            with open(yaml_file) as f:
                data = yaml.safe_load(f)
            
            test = data.get("atomic_tests", [])[test_index]
            
            # Estrai info
            technique_id = data.get("attack_technique", "")
            tactic_name = self._infer_tactic(technique_id)
            
            # Genera ID unico
            scenario_id = f"ART_{technique_id}_{test_index}".replace("-", "_").replace(".", "_")
            
            # Estrai comandi (solo Linux, se disponibile)
            commands = []
            executor = test.get("executor", {})
            executor_name = executor.get("name", "")
            command = executor.get("command", "")
            
            if executor_name in ["sh", "bash", "command_prompt"] and command:
                # Dividi in comandi individuali
                for line in command.strip().split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        commands.append({
                            "type": "shell",
                            "cmd": line,
                            "timeout": 30
                        })
            
            # Cleanup commands
            cleanup = []
            cleanup_cmd = executor.get("cleanup_command", "")
            if cleanup_cmd:
                for line in cleanup_cmd.strip().split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        cleanup.append({"cmd": line, "timeout": 30})
            
            scenario = {
                "id": scenario_id,
                "name": test.get("name", f"ART {technique_id}"),
                "mitre_technique": technique_id,
                "mitre_tactic": tactic_name,
                "description": test.get("description", "")[:200],
                "severity": "medium",
                "commands": commands[:10],  # Max 10 comandi
                "expected_detection": f"Detection for {technique_id}",
                "cleanup_commands": cleanup,
                "requires_root": False,
                "estimated_duration": 60,
                "source": "atomic-red-team",
                "art_test_name": test.get("name", ""),
                "art_file": yaml_file
            }
            
            return scenario
            
        except Exception as e:
            logger.error(f"[ART] Import error: {e}")
            return None
    
    def _infer_tactic(self, technique_id: str) -> str:
        """Inferisce tactic da ID tecnica (supporta subtechniques)"""
        # Rimuovi subtechnique (T1059.006 → T1059)
        base_technique = technique_id.split('.')[0]
        
        # Mapping basato su numeri MITRE
        tactic_map = {
            "T1595": "Reconnaissance",
            "T1592": "Reconnaissance",
            "T1589": "Reconnaissance",
            "T1583": "Resource Development",
            "T1584": "Resource Development",
            "T1587": "Resource Development",
            "T1190": "Initial Access",
            "T1566": "Initial Access",
            "T1078": "Initial Access",
            "T1133": "Initial Access",
            "T1059": "Execution",
            "T1203": "Execution",
            "T1053": "Execution",
            "T1547": "Persistence",
            "T1136": "Persistence",
            "T1548": "Privilege Escalation",
            "T1068": "Privilege Escalation",
            "T1070": "Defense Evasion",
            "T1027": "Defense Evasion",
            "T1055": "Defense Evasion",
            "T1562": "Defense Evasion",
            "T1110": "Credential Access",
            "T1552": "Credential Access",
            "T1003": "Credential Access",
            "T1046": "Discovery",
            "T1087": "Discovery",
            "T1083": "Discovery",
            "T1016": "Discovery",
            "T1021": "Lateral Movement",
            "T1570": "Lateral Movement",
            "T1005": "Collection",
            "T1039": "Collection",
            "T1113": "Collection",
            "T1071": "Command and Control",
            "T1105": "Command and Control",
            "T1571": "Command and Control",
            "T1041": "Exfiltration",
            "T1048": "Exfiltration",
            "T1567": "Exfiltration",
            "T1486": "Impact",
            "T1499": "Impact",
            "T1485": "Impact",
        }
        
        return tactic_map.get(base_technique, tactic_map.get(technique_id, "Unknown"))
    
    def import_technique_batch(self, technique_id: str, max_tests: int = 3) -> List[Dict]:
        """Importa tutti i test di una tecnica (max N)"""
        tests = self.list_available_tests(technique_id)
        
        imported = []
        for i, test_info in enumerate(tests[:max_tests]):
            scenario = self.import_test(test_info["file"], 0)
            if scenario:
                imported.append(scenario)
        
        return imported


# ============================================================
# SINGLETON
# ============================================================

_importer = None

def get_art_importer() -> AtomicRedTeamImporter:
    global _importer
    if _importer is None:
        _importer = AtomicRedTeamImporter()
    return _importer


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    print("🧪 Test Atomic Red Team Importer")
    print("=" * 60)
    
    importer = get_art_importer()
    
    print("📥 Cloning repository...")
    if importer.clone_repo():
        print("✅ Repository disponibile")
        
        # Lista test disponibili
        tests = importer.list_available_tests()
        print(f"\n📊 Test disponibili: {len(tests)}")
        
        # Esempio: importa T1059 (Command and Scripting Interpreter)
        print("\n🧪 Import esempio T1059:")
        t1059_tests = importer.list_available_tests("T1059")
        print(f"   Tests T1059: {len(t1059_tests)}")
        
        if t1059_tests:
            scenario = importer.import_test(t1059_tests[0]["file"])
            if scenario:
                print(f"   ✅ Importato: {scenario['name']}")
                print(f"   Commands: {len(scenario['commands'])}")
    else:
        print("❌ Clone fallito")
