#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FASE 34 — Red Team Campaign Manager
=====================================
Orchestra multi-stage attack campaigns combinando
Purple Team scenarios e Atomic Red Team tests.

Autore: Nanobot SOC Team
Versione: 1.0.0
"""

import json
import logging
import sqlite3
import subprocess
import time
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from pathlib import Path
from enum import Enum

logger = logging.getLogger("nanobot.campaign_manager")


# ============================================================
# DATA MODELS
# ============================================================

class CampaignStatus(Enum):
    DRAFT = "draft"
    READY = "ready"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class StageStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    DETECTED = "detected"  # Rilevato da detection system


class StageSource(Enum):
    PURPLE_TEAM = "purple_team"  # Scenario dal Purple Team Engine
    ATOMIC_RED = "atomic_red"    # Test da Atomic Red Team
    CUSTOM = "custom"            # Comando custom


# ============================================================
# DATABASE
# ============================================================

CAMPAIGN_DB = "data/campaigns.db"


def _init_campaign_db():
    """Inizializza DB campaigns"""
    import os
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(CAMPAIGN_DB)
    cursor = conn.cursor()
    
    # Tabella campagne
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS campaigns (
            campaign_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT,
            mitre_tactics TEXT,
            difficulty TEXT DEFAULT 'medium',
            status TEXT DEFAULT 'draft',
            created_at TEXT,
            updated_at TEXT,
            total_stages INTEGER DEFAULT 0,
            estimated_duration INTEGER DEFAULT 0
        )
    """)
    
    # Tabella stages
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS campaign_stages (
            stage_id TEXT PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            stage_order INTEGER NOT NULL,
            name TEXT NOT NULL,
            description TEXT,
            source TEXT NOT NULL,
            reference_id TEXT NOT NULL,
            mitre_technique TEXT,
            delay_seconds INTEGER DEFAULT 0,
            mode TEXT DEFAULT 'dry',
            stop_on_detection BOOLEAN DEFAULT 0,
            FOREIGN KEY (campaign_id) REFERENCES campaigns(campaign_id)
        )
    """)
    
    # Tabella esecuzioni
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS campaign_executions (
            execution_id TEXT PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            duration_seconds REAL,
            stages_completed INTEGER DEFAULT 0,
            stages_detected INTEGER DEFAULT 0,
            stages_failed INTEGER DEFAULT 0,
            total_stages INTEGER,
            detection_rate REAL DEFAULT 0,
            mode TEXT DEFAULT 'dry',
            output_log TEXT,
            FOREIGN KEY (campaign_id) REFERENCES campaigns(campaign_id)
        )
    """)
    
    # Tabella stage executions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS stage_executions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            execution_id TEXT NOT NULL,
            stage_id TEXT NOT NULL,
            stage_order INTEGER,
            status TEXT,
            started_at TEXT,
            completed_at TEXT,
            duration_seconds REAL,
            detected BOOLEAN DEFAULT 0,
            output TEXT,
            errors TEXT,
            FOREIGN KEY (execution_id) REFERENCES campaign_executions(execution_id),
            FOREIGN KEY (stage_id) REFERENCES campaign_stages(stage_id)
        )
    """)
    
    conn.commit()
    conn.close()


_init_campaign_db()


# ============================================================
# TEMPLATE CAMPAGNE PREDEFINITE
# ============================================================

CAMPAIGN_TEMPLATES = [
    {
        "name": "APT Initial Access",
        "description": "Simula initial access vector tramite phishing e credential abuse",
        "mitre_tactics": "TA0001,TA0006",
        "difficulty": "medium",
        "stages": [
            {"name": "Phishing Email", "source": "purple_team", "ref": "T1566_phishing", "delay": 0, "technique": "T1566"},
            {"name": "Credential Discovery", "source": "purple_team", "ref": "T1087_account_discovery", "delay": 5, "technique": "T1087"},
            {"name": "Brute Force SSH", "source": "purple_team", "ref": "T1110_brute_force_ssh", "delay": 10, "technique": "T1110"},
        ]
    },
    {
        "name": "Lateral Movement Chain",
        "description": "Catena di attacco: discovery → lateral movement → privilege escalation",
        "mitre_tactics": "TA0007,TA0008,TA0004",
        "difficulty": "high",
        "stages": [
            {"name": "Port Scan", "source": "purple_team", "ref": "T1046_port_scanning", "delay": 0, "technique": "T1046"},
            {"name": "Lateral Movement", "source": "purple_team", "ref": "T1021_lateral_movement", "delay": 15, "technique": "T1021"},
            {"name": "Privilege Escalation", "source": "purple_team", "ref": "T1548_sudo_abuse", "delay": 20, "technique": "T1548"},
            {"name": "Account Discovery", "source": "purple_team", "ref": "T1087_account_discovery", "delay": 10, "technique": "T1087"},
        ]
    },
    {
        "name": "Data Exfiltration Path",
        "description": "Raccolta dati e exfiltration verso server esterno",
        "mitre_tactics": "TA0009,TA0010",
        "difficulty": "high",
        "stages": [
            {"name": "File Discovery", "source": "purple_team", "ref": "T1083_file_discovery", "delay": 0, "technique": "T1083"},
            {"name": "Data Collection", "source": "purple_team", "ref": "T1005_local_data", "delay": 10, "technique": "T1005"},
            {"name": "Data Exfiltration", "source": "purple_team", "ref": "T1041_data_exfiltration", "delay": 15, "technique": "T1041"},
        ]
    },
    {
        "name": "C2 Persistence",
        "description": "Stabilisce command and control e persistence",
        "mitre_tactics": "TA0011,TA0003",
        "difficulty": "critical",
        "stages": [
            {"name": "C2 Beaconing", "source": "purple_team", "ref": "T1071_c2_beaconing", "delay": 0, "technique": "T1071"},
            {"name": "Scheduled Task", "source": "purple_team", "ref": "T1053_scheduled_task", "delay": 20, "technique": "T1053"},
            {"name": "Encoded Command", "source": "purple_team", "ref": "T1027_obfuscation", "delay": 10, "technique": "T1027"},
        ]
    },
    {
        "name": "Full APT Simulation",
        "description": "Simulazione APT completa: initial access → lateral → exfil",
        "mitre_tactics": "TA0001,TA0007,TA0008,TA0010",
        "difficulty": "critical",
        "stages": [
            {"name": "Active Scanning", "source": "purple_team", "ref": "T1595_active_scanning", "delay": 0, "technique": "T1595"},
            {"name": "Phishing", "source": "purple_team", "ref": "T1566_phishing", "delay": 10, "technique": "T1566"},
            {"name": "Account Discovery", "source": "purple_team", "ref": "T1087_account_discovery", "delay": 15, "technique": "T1087"},
            {"name": "Lateral Movement", "source": "purple_team", "ref": "T1021_lateral_movement", "delay": 20, "technique": "T1021"},
            {"name": "Data Collection", "source": "purple_team", "ref": "T1005_local_data", "delay": 15, "technique": "T1005"},
            {"name": "Data Exfiltration", "source": "purple_team", "ref": "T1041_data_exfiltration", "delay": 20, "technique": "T1041"},
        ]
    },
    {
        "name": "Reconnaissance Only",
        "description": "Fase di ricognizione senza exploitation",
        "mitre_tactics": "TA0043,TA0007",
        "difficulty": "low",
        "stages": [
            {"name": "Active Scanning", "source": "purple_team", "ref": "T1595_active_scanning", "delay": 0, "technique": "T1595"},
            {"name": "Port Scan", "source": "purple_team", "ref": "T1046_port_scanning", "delay": 10, "technique": "T1046"},
            {"name": "File Discovery", "source": "purple_team", "ref": "T1083_file_discovery", "delay": 10, "technique": "T1083"},
        ]
    },
]


# ============================================================
# CAMPAIGN ENGINE
# ============================================================

class CampaignManager:
    """Gestore campagne Red Team"""
    
    def __init__(self):
        self.db_path = CAMPAIGN_DB
    
    # ---------- CRUD Campaigns ----------
    
    def list_campaigns(self) -> List[Dict]:
        """Lista tutte le campagne"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM campaigns ORDER BY created_at DESC
        """)
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()
        
        # Aggiungi stages per ogni campaign
        for camp in rows:
            camp["stages"] = self.get_campaign_stages(camp["campaign_id"])
        
        return rows
    
    def get_campaign(self, campaign_id: str) -> Optional[Dict]:
        """Ottieni campagna con stages"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return None
        
        camp = dict(row)
        camp["stages"] = self.get_campaign_stages(campaign_id)
        return camp
    
    def get_campaign_stages(self, campaign_id: str) -> List[Dict]:
        """Ottieni stages di una campagna ordinati"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM campaign_stages 
            WHERE campaign_id = ? 
            ORDER BY stage_order
        """, (campaign_id,))
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()
        return rows
    
    def create_campaign(self, name: str, description: str = "", 
                        mitre_tactics: str = "", difficulty: str = "medium",
                        stages: List[Dict] = None) -> Dict:
        """Crea nuova campagna"""
        campaign_id = f"camp_{uuid.uuid4().hex[:12]}"
        now = datetime.now().isoformat()
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Calcola stats
        total_stages = len(stages) if stages else 0
        estimated_duration = sum(s.get("delay_seconds", 0) for s in (stages or [])) + total_stages * 5
        
        cursor.execute("""
            INSERT INTO campaigns 
            (campaign_id, name, description, mitre_tactics, difficulty, status,
             created_at, updated_at, total_stages, estimated_duration)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            campaign_id, name, description, mitre_tactics, difficulty,
            CampaignStatus.DRAFT.value, now, now, total_stages, estimated_duration
        ))
        
        # Aggiungi stages
        for i, stage in enumerate(stages or []):
            stage_id = f"stage_{uuid.uuid4().hex[:12]}"
            cursor.execute("""
                INSERT INTO campaign_stages 
                (stage_id, campaign_id, stage_order, name, description, source,
                 reference_id, mitre_technique, delay_seconds, mode, stop_on_detection)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                stage_id, campaign_id, i,
                stage.get("name", f"Stage {i+1}"),
                stage.get("description", ""),
                stage.get("source", StageSource.PURPLE_TEAM.value),
                stage.get("reference_id") or stage.get("ref", ""),
                stage.get("mitre_technique", ""),
                stage.get("delay_seconds", 0),
                stage.get("mode", "dry"),
                1 if stage.get("stop_on_detection", False) else 0
            ))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[Campaign] Creata: {name} ({campaign_id})")
        return self.get_campaign(campaign_id)
    
    def delete_campaign(self, campaign_id: str) -> bool:
        """Elimina campagna e stages"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM stage_executions WHERE execution_id IN (SELECT execution_id FROM campaign_executions WHERE campaign_id = ?)", (campaign_id,))
        cursor.execute("DELETE FROM campaign_executions WHERE campaign_id = ?", (campaign_id,))
        cursor.execute("DELETE FROM campaign_stages WHERE campaign_id = ?", (campaign_id,))
        cursor.execute("DELETE FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        conn.commit()
        conn.close()
        return True
    
    def create_from_template(self, template_name: str) -> Optional[Dict]:
        """Crea campagna da template"""
        template = next((t for t in CAMPAIGN_TEMPLATES if t["name"] == template_name), None)
        if not template:
            return None
        
        stages = [{
            "name": s["name"],
            "source": s["source"],
            "reference_id": s["ref"],
            "mitre_technique": s.get("technique", ""),
            "delay_seconds": s.get("delay", 0),
            "mode": "dry"
        } for s in template["stages"]]
        
        return self.create_campaign(
            name=template["name"],
            description=template["description"],
            mitre_tactics=template["mitre_tactics"],
            difficulty=template["difficulty"],
            stages=stages
        )
    
    def list_templates(self) -> List[Dict]:
        """Lista template disponibili"""
        return [{
            "name": t["name"],
            "description": t["description"],
            "mitre_tactics": t["mitre_tactics"],
            "difficulty": t["difficulty"],
            "stage_count": len(t["stages"]),
            "stages": t["stages"]
        } for t in CAMPAIGN_TEMPLATES]
    
    # ---------- EXECUTION ----------
    
    def execute_campaign(self, campaign_id: str, mode: str = "dry") -> Dict:
        """
        Esegue una campagna.
        
        Args:
            campaign_id: ID campagna
            mode: "dry" (no esecuzione), "real" (esecuzione vera), 
                  "simulate" (dry + detection simulata)
        """
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return {"success": False, "error": "Campaign not found"}
        
        if not campaign["stages"]:
            return {"success": False, "error": "Campaign has no stages"}
        
        execution_id = f"cexec_{uuid.uuid4().hex[:12]}"
        started_at = datetime.now()
        
        # Salva execution
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO campaign_executions 
            (execution_id, campaign_id, status, started_at, total_stages, mode)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            execution_id, campaign_id,
            CampaignStatus.RUNNING.value,
            started_at.isoformat(),
            len(campaign["stages"]),
            mode
        ))
        conn.commit()
        conn.close()
        
        logger.info(f"[Campaign] Starting execution {execution_id} ({mode})")
        
        # Esegui stages sequenzialmente
        output_lines = []
        stages_completed = 0
        stages_detected = 0
        stages_failed = 0
        stop_execution = False
        
        for stage in campaign["stages"]:
            if stop_execution:
                # Skip remaining
                self._save_stage_execution(
                    execution_id, stage["stage_id"], stage["stage_order"],
                    StageStatus.SKIPPED.value, False, "", ""
                )
                continue
            
            # Delay
            if stage["delay_seconds"] > 0:
                output_lines.append(f"⏱️  Waiting {stage['delay_seconds']}s before stage {stage['stage_order']+1}...")
                time.sleep(stage["delay_seconds"])
            
            output_lines.append(f"\n{'='*60}")
            output_lines.append(f"🎯 STAGE {stage['stage_order']+1}: {stage['name']}")
            output_lines.append(f"   MITRE: {stage['mitre_technique']} | Source: {stage['source']}")
            output_lines.append(f"{'='*60}")
            
            # Esegui stage
            result = self._execute_stage(stage, mode)
            
            # Salva risultato
            self._save_stage_execution(
                execution_id, stage["stage_id"], stage["stage_order"],
                result["status"], result.get("detected", False),
                result.get("output", ""), result.get("errors", "")
            )
            
            if result["status"] == StageStatus.COMPLETED.value:
                stages_completed += 1
                if result.get("detected"):
                    stages_detected += 1
                    output_lines.append(f"🚨 STAGE DETECTED by security systems")
                else:
                    output_lines.append(f"✅ Stage completed (NOT detected)")
                
                # Stop on detection?
                if stage.get("stop_on_detection") and result.get("detected"):
                    output_lines.append(f"🛑 Stop on detection triggered")
                    stop_execution = True
            else:
                stages_failed += 1
                output_lines.append(f"❌ Stage failed: {result.get('errors', 'Unknown')}")
        
        # Completa execution
        completed_at = datetime.now()
        duration = (completed_at - started_at).total_seconds()
        detection_rate = (stages_detected / stages_completed * 100) if stages_completed > 0 else 0
        
        final_status = CampaignStatus.COMPLETED.value if stages_failed == 0 else CampaignStatus.FAILED.value
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE campaign_executions SET
                status = ?, completed_at = ?, duration_seconds = ?,
                stages_completed = ?, stages_detected = ?, stages_failed = ?,
                detection_rate = ?, output_log = ?
            WHERE execution_id = ?
        """, (
            final_status, completed_at.isoformat(), duration,
            stages_completed, stages_detected, stages_failed,
            detection_rate, "\n".join(output_lines)[:10000],
            execution_id
        ))
        conn.commit()
        conn.close()
        
        # Trigger Detection Graph rebuild
        try:
            from modules.detection_graph import get_detection_graph_engine
            engine = get_detection_graph_engine()
            engine.build_graph(hours=1)
        except Exception as e:
            logger.warning(f"[Campaign] Detection Graph rebuild failed: {e}")
        
        logger.info(f"[Campaign] Execution {execution_id} completed: {stages_completed}/{len(campaign['stages'])} stages, {stages_detected} detected")
        
        return {
            "success": True,
            "execution_id": execution_id,
            "status": final_status,
            "duration_seconds": duration,
            "stages_completed": stages_completed,
            "stages_detected": stages_detected,
            "stages_failed": stages_failed,
            "detection_rate": detection_rate
        }
    
    def _execute_stage(self, stage: Dict, mode: str) -> Dict:
        """Esegue singolo stage"""
        started = datetime.now()
        source = stage["source"]
        ref = stage["reference_id"]
        
        try:
            if source == StageSource.PURPLE_TEAM.value:
                # Esegui scenario Purple Team
                from modules.purple_team_engine import get_purple_team_engine
                engine = get_purple_team_engine()
                result = engine.execute_scenario(ref, dry_run=(mode != "real"))
                
                # Check detection via detection_graph
                detected = self._check_detection_for_technique(stage["mitre_technique"])
                
                # Simulate mode: assume detection basata su severity tecnica
                if mode == "simulate" and not detected:
                    high_risk_techniques = {
                        "T1110", "T1071", "T1041", "T1486", "T1566",
                        "T1021", "T1055", "T1003", "T1053", "T1547"
                    }
                    base_tech = stage["mitre_technique"].split('.')[0]
                    if base_tech in high_risk_techniques:
                        detected = True
                
                return {
                    "status": StageStatus.COMPLETED.value,
                    "detected": detected,
                    "output": result.output_log[:2000],
                    "errors": result.error_log[:1000]
                }
            
            elif source == StageSource.ATOMIC_RED.value:
                # Esegui test ART
                from modules.purple_team_art_importer import run_art_test
                result = run_art_test(ref, 0, mode=mode, run_cleanup=True)
                detected = self._check_detection_for_technique(stage["mitre_technique"])
                
                return {
                    "status": StageStatus.COMPLETED.value if result.get("success") else StageStatus.FAILED.value,
                    "detected": detected,
                    "output": result.get("output", "")[:2000],
                    "errors": result.get("errors", "")[:1000]
                }
            
            elif source == StageSource.CUSTOM.value:
                # Custom command
                if mode == "dry":
                    return {
                        "status": StageStatus.COMPLETED.value,
                        "detected": False,
                        "output": f"[DRY RUN] Would execute: {ref}",
                        "errors": ""
                    }
                else:
                    proc = subprocess.run(
                        ref, shell=True, capture_output=True, text=True, timeout=60
                    )
                    return {
                        "status": StageStatus.COMPLETED.value if proc.returncode == 0 else StageStatus.FAILED.value,
                        "detected": False,
                        "output": proc.stdout[:2000],
                        "errors": proc.stderr[:1000]
                    }
            
            return {"status": StageStatus.FAILED.value, "errors": f"Unknown source: {source}"}
        
        except Exception as e:
            logger.error(f"[Campaign] Stage error: {e}", exc_info=True)
            return {"status": StageStatus.FAILED.value, "errors": str(e)}
    
    def _check_detection_for_technique(self, technique: str) -> bool:
        """Verifica se la tecnica è stata rilevata dal Detection Graph"""
        if not technique:
            return False
        
        try:
            from modules.detection_graph import get_detection_graph_engine
            engine = get_detection_graph_engine()
            
            # Force refresh threats (rebuild se vuoto)
            if len(engine.threats) == 0:
                engine.build_graph(hours=1)
            
            threats = engine.get_threats(min_severity=5.0)
            base_tech = technique.split('.')[0]  # T1059.006 → T1059
            
            for threat in threats:
                # Cerca in tutti i campi possibili
                mitre_field = threat.get("mitre", "") or threat.get("mitre_technique", "")
                pattern = threat.get("pattern", "")
                description = threat.get("description", "")
                
                # Match su MITRE code
                if base_tech in mitre_field or technique in mitre_field:
                    return True
                
                # Match su pattern name (es. "brute_force" per T1110)
                pattern_map = {
                    "T1110": "brute_force",
                    "T1046": "port_scan",
                    "T1071": "c2_communication",
                    "T1021": "lateral_movement",
                    "T1041": "data_exfiltration",
                    "T1053": "persistence",
                    "T1548": "privilege_escalation",
                    "T1027": "obfuscation",
                    "T1005": "data_staging",
                    "T1486": "ransomware",
                    "T1595": "reconnaissance",
                    "T1566": "phishing",
                }
                expected_pattern = pattern_map.get(base_tech, "")
                if expected_pattern and expected_pattern in pattern:
                    return True
                
                # Match su description
                if expected_pattern and expected_pattern.replace("_", " ") in description.lower():
                    return True
            
            return False
        except Exception as e:
            logger.warning(f"[Campaign] Detection check failed: {e}")
            return False
    
    def _save_stage_execution(self, execution_id, stage_id, order, status, detected, output, errors):
        """Salva esecuzione stage"""
        now = datetime.now().isoformat()
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO stage_executions 
            (execution_id, stage_id, stage_order, status, started_at, completed_at,
             duration_seconds, detected, output, errors)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (execution_id, stage_id, order, status, now, now, 0.0, 
              1 if detected else 0, output, errors))
        conn.commit()
        conn.close()
    
    # ---------- REPORTING ----------
    
    def get_execution(self, execution_id: str) -> Optional[Dict]:
        """Ottieni dettagli esecuzione"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM campaign_executions WHERE execution_id = ?", (execution_id,))
        exec_row = cursor.fetchone()
        if not exec_row:
            conn.close()
            return None
        
        execution = dict(exec_row)
        
        # Aggiungi stages
        cursor.execute("""
            SELECT se.*, cs.name as stage_name, cs.mitre_technique 
            FROM stage_executions se
            JOIN campaign_stages cs ON se.stage_id = cs.stage_id
            WHERE se.execution_id = ?
            ORDER BY se.stage_order
        """, (execution_id,))
        execution["stages"] = [dict(r) for r in cursor.fetchall()]
        
        # Aggiungi campaign info
        cursor.execute("SELECT * FROM campaigns WHERE campaign_id = ?", (execution["campaign_id"],))
        camp_row = cursor.fetchone()
        execution["campaign"] = dict(camp_row) if camp_row else None
        
        conn.close()
        return execution
    
    def get_execution_history(self, limit: int = 20) -> List[Dict]:
        """Storico esecuzioni"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT ce.*, c.name as campaign_name, c.mitre_tactics
            FROM campaign_executions ce
            JOIN campaigns c ON ce.campaign_id = c.campaign_id
            ORDER BY ce.started_at DESC
            LIMIT ?
        """, (limit,))
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()
        return rows
    
    def get_stats(self) -> Dict:
        """Statistiche generali"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Campagne
        cursor.execute("SELECT COUNT(*) FROM campaigns")
        total_campaigns = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM campaign_stages")
        total_stages = cursor.fetchone()[0]
        
        # Esecuzioni
        cursor.execute("SELECT COUNT(*) FROM campaign_executions")
        total_executions = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM campaign_executions WHERE status = 'completed'")
        completed = cursor.fetchone()[0]
        
        cursor.execute("SELECT SUM(stages_completed), SUM(stages_detected) FROM campaign_executions")
        row = cursor.fetchone()
        total_stages_run = row[0] or 0
        total_detected = row[1] or 0
        
        detection_rate = (total_detected / total_stages_run * 100) if total_stages_run > 0 else 0
        
        # Ultima esecuzione
        cursor.execute("SELECT * FROM campaign_executions ORDER BY started_at DESC LIMIT 1")
        last_exec = cursor.fetchone()
        last_info = None
        if last_exec:
            cols = [d[0] for d in cursor.description]
            last_info = dict(zip(cols, last_exec))
        
        conn.close()
        
        return {
            "total_campaigns": total_campaigns,
            "total_stages": total_stages,
            "total_executions": total_executions,
            "completed_executions": completed,
            "total_stages_run": total_stages_run,
            "total_detected": total_detected,
            "overall_detection_rate": round(detection_rate, 1),
            "last_execution": last_info
        }
    
    def generate_campaign_report(self, execution_id: str) -> Dict:
        """Genera report completo esecuzione"""
        execution = self.get_execution(execution_id)
        if not execution:
            return {"error": "Execution not found"}
        
        campaign = execution.get("campaign", {})
        stages = execution.get("stages", [])
        
        # Group stages by tactic
        by_tactic = {}
        for s in stages:
            tech = s.get("mitre_technique", "Unknown")
            tactic = self._infer_tactic(tech)
            by_tactic.setdefault(tactic, []).append(s)
        
        return {
            "execution": execution,
            "campaign": campaign,
            "stages": stages,
            "by_tactic": by_tactic,
            "summary": {
                "total_stages": len(stages),
                "completed": sum(1 for s in stages if s["status"] == "completed"),
                "detected": sum(1 for s in stages if s.get("detected")),
                "failed": sum(1 for s in stages if s["status"] == "failed"),
                "skipped": sum(1 for s in stages if s["status"] == "skipped"),
                "detection_rate": execution.get("detection_rate", 0)
            }
        }
    
    def _infer_tactic(self, technique: str) -> str:
        """Inferisce tactic da technique"""
        tactic_map = {
            "T1595": "Reconnaissance", "T1592": "Reconnaissance",
            "T1583": "Resource Development", "T1584": "Resource Development",
            "T1190": "Initial Access", "T1566": "Initial Access", "T1133": "Initial Access",
            "T1059": "Execution", "T1053": "Execution",
            "T1547": "Persistence", "T1136": "Persistence",
            "T1548": "Privilege Escalation", "T1068": "Privilege Escalation",
            "T1070": "Defense Evasion", "T1027": "Defense Evasion", "T1055": "Defense Evasion",
            "T1110": "Credential Access", "T1003": "Credential Access",
            "T1046": "Discovery", "T1087": "Discovery", "T1083": "Discovery",
            "T1021": "Lateral Movement", "T1570": "Lateral Movement",
            "T1005": "Collection", "T1113": "Collection",
            "T1071": "Command and Control", "T1105": "Command and Control",
            "T1041": "Exfiltration", "T1048": "Exfiltration",
            "T1486": "Impact", "T1485": "Impact",
        }
        base = technique.split('.')[0] if technique else ""
        return tactic_map.get(base, "Unknown")


# ============================================================
# SINGLETON
# ============================================================

_manager = None

def get_campaign_manager() -> CampaignManager:
    global _manager
    if _manager is None:
        _manager = CampaignManager()
    return _manager


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    print("🧪 Test Campaign Manager")
    print("=" * 60)
    
    mgr = get_campaign_manager()
    
    # Lista template
    templates = mgr.list_templates()
    print(f"\n📋 Template disponibili: {len(templates)}")
    for t in templates:
        print(f"   • {t['name']} ({t['stage_count']} stages, {t['difficulty']})")
    
    # Crea da template
    camp = mgr.create_from_template("APT Initial Access")
    print(f"\n✅ Campagna creata: {camp['name']} ({camp['campaign_id']})")
    print(f"   Stages: {len(camp['stages'])}")
    
    # Stats
    stats = mgr.get_stats()
    print(f"\n📊 Stats: {stats}")

