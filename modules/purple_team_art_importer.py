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
import sqlite3
import subprocess
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

import yaml

logger = logging.getLogger("nanobot.art_importer")


# ============================================================
# ART CACHING (FIX performance - evita blocco dashboard)
# ============================================================

import os
import time

ART_CACHE_PATH = "data/art_cache.json"
ART_CACHE_TTL = 3600  # 1 ora


def _load_art_cache() -> dict:
    """Carica cache da disco"""
    try:
        if os.path.exists(ART_CACHE_PATH):
            with open(ART_CACHE_PATH) as f:
                return json.load(f)
    except:
        pass
    return {}


def _save_art_cache(data: dict):
    """Salva cache su disco"""
    try:
        os.makedirs("data", exist_ok=True)
        with open(ART_CACHE_PATH, 'w') as f:
            json.dump(data, f)
    except Exception as e:
        logger.warning(f"[ART Cache] Save error: {e}")


def _invalidate_art_cache():
    """Invalida cache"""
    try:
        if os.path.exists(ART_CACHE_PATH):
            os.remove(ART_CACHE_PATH)
    except:
        pass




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
        _invalidate_art_cache()  # Invalida cache prima di clone
        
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
        """Lista test disponibili (con caching)"""
        # Usa cache se non c'è filtro specifico
        if not technique:
            cache = _load_art_cache()
            cache_key = "all_tests"
            if cache_key in cache and cache[cache_key].get("timestamp", 0) + ART_CACHE_TTL > time.time():
                return cache[cache_key]["data"]
        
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
            except Exception:
                continue
        
        # Salva in cache se è richiesta completa
        if not technique:
            cache = _load_art_cache()
            cache["all_tests"] = {"timestamp": time.time(), "data": tests}
            _save_art_cache(cache)
        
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
# ART EXECUTION HISTORY + RUN + COVERAGE (FASE 33+ pagina ART)
# ============================================================

ART_DB_PATH = "data/art_executions.db"


def _init_art_db():
    """Inizializza DB esecuzioni ART"""
    import os
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(ART_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS art_executions (
            execution_id TEXT PRIMARY KEY,
            technique_id TEXT NOT NULL,
            test_name TEXT NOT NULL,
            mode TEXT NOT NULL,
            status TEXT,
            started_at TEXT,
            duration_seconds REAL,
            output_log TEXT,
            error_log TEXT,
            cleanup_performed BOOLEAN DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def get_art_status() -> dict:
    """Stato repository ART (con caching)"""
    from pathlib import Path as P
    
    # Check cache
    cache = _load_art_cache()
    if "status" in cache and cache["status"].get("timestamp", 0) + ART_CACHE_TTL > time.time():
        return cache["status"]["data"]
    
    art_path = P("data/atomic-red-team")
    
    if not art_path.exists():
        return {
            "cloned": False,
            "yaml_count": 0,
            "size_mb": 0,
            "test_count": 0
        }
    
    yaml_files = list(art_path.glob("atomics/**/*.yaml"))
    
    # Calcola dimensione (solo file in atomics, non tutto repo)
    total_size = 0
    for p in art_path.glob("atomics/**/*.yaml"):
        try:
            total_size += p.stat().st_size
        except:
            pass
    
    # Aggiungi ~20MB per file repo non-YAML
    total_size += 20 * 1024 * 1024
    
    result = {
        "cloned": True,
        "yaml_count": len(yaml_files),
        "size_mb": round(total_size / (1024*1024), 1),
        "test_count": len(list(art_path.glob("atomics/*/*.yaml")))
    }
    
    # Salva cache
    cache = _load_art_cache()
    cache["status"] = {"timestamp": time.time(), "data": result}
    _save_art_cache(cache)
    
    return result


def get_art_techniques() -> list:
    """Lista tecniche con numero test (usa cache)"""
    from collections import Counter
    
    # Check cache tecniche specifico
    cache = _load_art_cache()
    if "techniques" in cache and cache["techniques"].get("timestamp", 0) + ART_CACHE_TTL > time.time():
        return cache["techniques"]["data"]
    
    importer = get_art_importer()
    tests = importer.list_available_tests()
    
    tech_counter = Counter()
    tech_names = {}
    for t in tests:
        tech_counter[t["technique_id"]] += 1
        tech_names[t["technique_id"]] = t["technique_name"]
    
    techniques = []
    for tech_id, count in tech_counter.most_common():
        techniques.append({
            "technique_id": tech_id,
            "technique_name": tech_names[tech_id],
            "test_count": count
        })
    
    # Salva cache
    cache = _load_art_cache()
    cache["techniques"] = {"timestamp": time.time(), "data": techniques}
    _save_art_cache(cache)
    
    return techniques


def get_art_test_details(yaml_file: str, test_index: int = 0) -> dict:
    """Dettagli YAML completi di un test"""
    import yaml as yaml_lib
    
    try:
        with open(yaml_file) as f:
            data = yaml_lib.safe_load(f)
        
        test = data.get("atomic_tests", [])[test_index]
        executor = test.get("executor", {})
        
        # Input arguments
        input_args = test.get("input_arguments", {})
        
        # Prerequisiti
        prereqs = []
        deps = executor.get("dependencies", [])
        for dep in deps:
            prereqs.append({
                "description": dep.get("description", ""),
                "prereq_command": dep.get("prereq_command", ""),
                "get_prereq_command": dep.get("get_prereq_command", "")
            })
        
        return {
            "technique_id": data.get("attack_technique", ""),
            "technique_name": data.get("display_name", ""),
            "test_name": test.get("name", ""),
            "description": test.get("description", ""),
            "platforms": test.get("supported_platforms", []),
            "executor_name": executor.get("name", ""),
            "command": executor.get("command", ""),
            "cleanup_command": executor.get("cleanup_command", ""),
            "input_arguments": input_args,
            "prerequisites": prereqs,
            "elevation_required": test.get("elevation_required", False),
            "file": yaml_file,
            "test_index": test_index
        }
    except Exception as e:
        return {"error": str(e)}


def run_art_test(yaml_file: str, test_index: int = 0, mode: str = "dry", 
                 run_cleanup: bool = True) -> dict:
    """
    Esegue un test ART.
    
    Args:
        yaml_file: path file YAML
        test_index: indice test
        mode: "dry" (mostra comandi) o "real" (esegue)
        run_cleanup: esegui cleanup dopo
    """
    from datetime import datetime
    
    _init_art_db()
    
    details = get_art_test_details(yaml_file, test_index)
    if "error" in details:
        return {"success": False, "error": details["error"]}
    
    execution_id = f"art_{uuid.uuid4().hex[:12]}"
    started_at = datetime.now()
    
    output_lines = []
    error_lines = []
    cleanup_done = False
    
    commands = []
    if details["command"]:
        commands = [c for c in details["command"].strip().split("\n") if c.strip() and not c.strip().startswith("#")]
    
    if mode == "dry":
        output_lines.append("[DRY RUN] Comandi che verrebbero eseguiti:")
        for i, cmd in enumerate(commands, 1):
            output_lines.append(f"  {i}. {cmd}")
        if details["cleanup_command"]:
            output_lines.append("[DRY RUN] Cleanup:")
            output_lines.append(f"  {details['cleanup_command']}")
        status = "completed"
    else:
        # Esecuzione reale
        for i, cmd in enumerate(commands, 1):
            output_lines.append(f"--- Command {i}/{len(commands)} ---")
            output_lines.append(f"$ {cmd}")
            try:
                proc = subprocess.run(
                    cmd, shell=True, capture_output=True, text=True,
                    timeout=30, cwd="/opt/nanobot"
                )
                if proc.stdout:
                    output_lines.append(proc.stdout.strip()[:500])
                if proc.stderr:
                    error_lines.append(proc.stderr.strip()[:500])
            except subprocess.TimeoutExpired:
                error_lines.append(f"Timeout: {cmd[:50]}")
                break
            except Exception as e:
                error_lines.append(str(e))
                break
        
        # Cleanup
        if run_cleanup and details["cleanup_command"]:
            try:
                subprocess.run(
                    details["cleanup_command"], shell=True,
                    capture_output=True, timeout=30
                )
                cleanup_done = True
                output_lines.append("[CLEANUP] Eseguito")
            except:
                output_lines.append("[CLEANUP] Fallito")
        
        status = "completed"
    
    completed_at = datetime.now()
    duration = (completed_at - started_at).total_seconds()
    
    # Salva su DB
    conn = sqlite3.connect(ART_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR REPLACE INTO art_executions 
        (execution_id, technique_id, test_name, mode, status, started_at,
         duration_seconds, output_log, error_log, cleanup_performed)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        execution_id,
        details["technique_id"],
        details["test_name"],
        mode,
        status,
        started_at.isoformat(),
        duration,
        "\n".join(output_lines)[:5000],
        "\n".join(error_lines)[:2000],
        1 if cleanup_done else 0
    ))
    conn.commit()
    conn.close()
    
    return {
        "success": True,
        "execution_id": execution_id,
        "technique_id": details["technique_id"],
        "test_name": details["test_name"],
        "mode": mode,
        "status": status,
        "duration_seconds": duration,
        "output": "\n".join(output_lines),
        "errors": "\n".join(error_lines),
        "cleanup_performed": cleanup_done
    }


def get_art_history(limit: int = 20) -> list:
    """Storico esecuzioni ART"""
    _init_art_db()
    
    conn = sqlite3.connect(ART_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM art_executions ORDER BY started_at DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    
    columns = [d[0] for d in cursor.description]
    return [dict(zip(columns, row)) for row in rows]


def get_art_coverage() -> dict:
    """Coverage matrix solo ART (tecniche testate)"""
    _init_art_db()
    
    # Tecniche eseguite
    conn = sqlite3.connect(ART_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT DISTINCT technique_id FROM art_executions")
    executed = set(r[0] for r in cursor.fetchall())
    conn.close()
    
    # Tutte le tecniche disponibili
    importer = get_art_importer()
    tests = importer.list_available_tests()
    available = set(t["technique_id"] for t in tests)
    
    tested = available & executed
    
    return {
        "total_available": len(available),
        "total_tested": len(tested),
        "coverage_pct": round(len(tested) / len(available) * 100, 1) if available else 0,
        "tested_techniques": sorted(tested),
        "executed_count": len(executed)
    }





# ============================================================
# ART EVOLUTION — Batch operations, Cron, Report, Campaigns
# ============================================================

ART_CRON_DB = "data/art_cron.json"


def filter_tests_by_platform(technique: str = None, platforms: list = None) -> list:
    """
    Filtra test per piattaforma.
    
    Args:
        technique: filtro opzionale per tecnica (T1059)
        platforms: lista piattaforme ["linux", "windows", "macos"]
    """
    importer = get_art_importer()
    all_tests = importer.list_available_tests(technique)
    
    if not platforms:
        return all_tests
    
    platforms_lower = [p.lower() for p in platforms]
    return [
        t for t in all_tests
        if any(p in platforms_lower for p in (t.get("platforms") or []))
    ]


def batch_import_tests(files: list) -> dict:
    """
    Importa multipli test nel Purple Team Engine.
    
    Args:
        files: lista di path YAML
    
    Returns:
        Dict con risultati import
    """
    importer = get_art_importer()
    results = []
    success = 0
    failed = 0
    
    for file_path in files:
        try:
            scenario = importer.import_test(file_path)
            if scenario:
                results.append({
                    "file": file_path,
                    "scenario_id": scenario["id"],
                    "name": scenario["name"],
                    "status": "imported"
                })
                success += 1
            else:
                results.append({
                    "file": file_path,
                    "status": "failed",
                    "error": "Import returned None"
                })
                failed += 1
        except Exception as e:
            results.append({
                "file": file_path,
                "status": "failed",
                "error": str(e)
            })
            failed += 1
    
    return {
        "total": len(files),
        "success": success,
        "failed": failed,
        "results": results
    }


def batch_run_tests(tests: list, mode: str = "dry", cleanup: bool = True) -> dict:
    """
    Esegue multipli test in batch.
    
    Args:
        tests: lista di dict {"file": ..., "index": ...}
        mode: "dry" o "real"
        cleanup: esegui cleanup
    """
    results = []
    detected = 0
    not_detected = 0
    
    for test in tests:
        file_path = test.get("file")
        index = test.get("index", 0)
        
        result = run_art_test(file_path, index, mode=mode, run_cleanup=cleanup)
        results.append(result)
        
        if result.get("success"):
            # Simple detection: se cleanup è stato eseguito, il test è passato
            if result.get("cleanup_performed"):
                detected += 1
            else:
                not_detected += 1
    
    return {
        "total": len(tests),
        "success": sum(1 for r in results if r.get("success")),
        "failed": sum(1 for r in results if not r.get("success")),
        "results": results
    }


def get_art_coverage_by_tactic() -> dict:
    """
    Coverage ART dettagliata per tactic (per grafico).
    
    Returns:
        Dict con coverage per tactic
    """
    from collections import defaultdict
    
    _init_art_db()
    conn = sqlite3.connect(ART_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT DISTINCT technique_id FROM art_executions")
    tested_techs = set(r[0] for r in cursor.fetchall())
    conn.close()
    
    importer = get_art_importer()
    all_tests = importer.list_available_tests()
    
    # Raggruppa per tactic
    tactic_stats = defaultdict(lambda: {"total": 0, "tested": 0, "tests": []})
    
    for test in all_tests:
        tech_id = test["technique_id"]
        tactic_name = test.get("technique_name", "Unknown")
        
        tactic_stats[tactic_name]["total"] += 1
        if tech_id in tested_techs:
            tactic_stats[tactic_name]["tested"] += 1
    
    # Calcola percentuali
    result = {}
    for tactic, stats in tactic_stats.items():
        pct = round((stats["tested"] / stats["total"]) * 100, 1) if stats["total"] > 0 else 0
        result[tactic] = {
            "total": stats["total"],
            "tested": stats["tested"],
            "coverage_pct": pct
        }
    
    return result


from config import get_es_client


def get_suricata_5tuples_for_art(executions_history, hours_lookback=24):
    """Estrae le 5-tuple uniche da Suricata durante i test ART."""
    try:
        es = get_es_client()
        if not es.ping(): return {"error": "ES down"}
        
        latest_exec = None
        for e in executions_history:
            try:
                t = datetime.fromisoformat(e["started_at"])
                if not latest_exec or t > latest_exec: latest_exec = t
            except: continue
        
        if not latest_exec: return {"info": "No recent execs"}
        
        start_time = latest_exec - timedelta(hours=hours_lookback)
        query = {
            "query": {
                "bool": {
                    "must": [{"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": latest_exec.isoformat()}}}],
                    "should": [{"term": {"event_type": "flow"}}, {"term": {"event_type": "alert"}}]
                }
            },
            "_source": ["src_ip", "dest_ip", "src_port", "dest_port", "proto"],
            "size": 1000
        }
        
        response = es.search(index="logs-suricata.eve-*", body=query)
        tuples = set()
        for hit in response['hits']['hits']:
            s = hit['_source']
            src, dst = s.get('src_ip'), s.get('dest_ip')
            if src and dst:
                tuples.add(f"{src}:{s.get('src_port')} -> {dst}:{s.get('dest_port')} ({s.get('proto')})")
        
        return {"count": len(tuples), "samples": list(tuples)[:5]}
    except Exception as e:
        return {"error": str(e)}

# --- ART REPORT CACHE (PATCH) ---
import threading as _art_threading
_ART_REPORT_CACHE_PATH = "/opt/nanobot/data/art_report_cache.json"
_ART_REPORT_CACHE_TTL = 900
_ART_REPORT_LOCK = _art_threading.Lock()
_ART_REPORT_MEM = {"ts": 0.0, "data": None}

def _art_write_json_atomic(path: str, payload: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    os.replace(tmp, path)

def get_cached_art_report(force: bool = False) -> dict:
    now = time.time()
    if not force and _ART_REPORT_MEM["data"] is not None and (now - _ART_REPORT_MEM["ts"]) < _ART_REPORT_CACHE_TTL:
        return _ART_REPORT_MEM["data"]

    with _ART_REPORT_LOCK:
        now = time.time()
        if not force and _ART_REPORT_MEM["data"] is not None and (now - _ART_REPORT_MEM["ts"]) < _ART_REPORT_CACHE_TTL:
            return _ART_REPORT_MEM["data"]

        if not force and os.path.exists(_ART_REPORT_CACHE_PATH):
            try:
                with open(_ART_REPORT_CACHE_PATH, "r", encoding="utf-8") as f:
                    disk = json.load(f)
                if (now - float(disk.get("timestamp", 0.0))) < _ART_REPORT_CACHE_TTL and isinstance(disk.get("data"), dict):
                    _ART_REPORT_MEM["ts"] = float(disk["timestamp"])
                    _ART_REPORT_MEM["data"] = disk["data"]
                    return disk["data"]
            except Exception:
                pass

        report = generate_art_report()
        _ART_REPORT_MEM["ts"] = now
        _ART_REPORT_MEM["data"] = report
        try:
            _art_write_json_atomic(_ART_REPORT_CACHE_PATH, {"timestamp": now, "data": report})
        except Exception as e:
            logger.warning(f"[ART Report Cache] Save error: {e}")
        return report

def generate_art_report() -> dict:
    """Report completo ART con gestione errori robusta"""
    from datetime import datetime, timedelta
    
    # Valori di default per evitare crash frontend
    default_report = {
        "generated_at": datetime.now().isoformat(),
        "repository": {"yaml_count": 0, "size_mb": 0, "available_tests": 0},
        "coverage": {"overall_pct": 0, "tested_techniques": 0, "total_techniques": 0, "by_tactic": {}},
        "executions": {"total": 0, "recent_7days": 0, "dry_run": 0, "real_run": 0, "by_technique": {}},
        "recent_history": []
    }

    try:
        history = get_art_history(limit=500)
        coverage = get_art_coverage()
        coverage_by_tactic = get_art_coverage_by_tactic()
        status = get_art_status()
        
        # ... (resto della logica esistente) ...
        week_ago = datetime.now() - timedelta(days=7)
        recent_execs = [e for e in history if datetime.fromisoformat(e["started_at"]) >= week_ago]
        
        dry_count = sum(1 for e in history if e.get("mode") == "dry")
        real_count = sum(1 for e in history if e.get("mode") == "real")
        
        from collections import Counter
        tech_counter = Counter(e["technique_id"] for e in history)

        return {
            "generated_at": datetime.now().isoformat(),
            "repository": {
                "cloned": status["cloned"],
                "yaml_count": status["yaml_count"],
                "size_mb": status["size_mb"],
                "available_tests": status["test_count"]
            },
            "coverage": {
                "overall_pct": coverage["coverage_pct"],
                "tested_techniques": coverage["total_tested"],
                "total_techniques": coverage["total_available"],
                "by_tactic": coverage_by_tactic
            },
            "executions": {
                "total": len(history),
                "recent_7days": len(recent_execs),
                "dry_run": dry_count,
                "real_run": real_count,
                "by_technique": dict(tech_counter.most_common(10))
            },
            "recent_history": recent_execs[:20]
        }
    except Exception as e:
        print(f"[ART REPORT ERROR] {e}")
        return default_report



def format_art_report_telegram(report: dict) -> str:
    """Formatta report ART per Telegram con 5-tuple"""
    cov = report["coverage"]
    execs = report["executions"]
    repo = report["repository"]
    
    msg = "🟥 *Atomic Red Team Weekly Report*\n"
    msg += "_" + datetime.fromisoformat(report['generated_at']).strftime('%d/%m/%Y %H:%M') + "_\n\n"
    msg += "*📦 Repository:*\n"
    msg += "• YAML: " + str(repo['yaml_count']) + " | Tests: " + str(repo['available_tests']) + "\n"
    msg += "• Size: " + str(repo['size_mb']) + " MB\n\n"
    msg += "*📊 Coverage:*\n"
    msg += "• Overall: *" + str(cov['overall_pct']) + "%*\n"
    msg += "• Tested: " + str(cov['tested_techniques']) + "/" + str(cov['total_techniques']) + " techniques\n\n"
    msg += "*🔥 Executions (total):*\n"
    msg += "• Totale: " + str(execs['total']) + "\n"
    msg += "• Ultime 7gg: " + str(execs['recent_7days']) + "\n"
    msg += "• Dry run: " + str(execs['dry_run']) + " | Real: " + str(execs['real_run']) + "\n"
    
    if execs['by_technique']:
        msg += "\n*🎯 Top 5 tecniche testate:*\n"
        for tech, count in list(execs['by_technique'].items())[:5]:
            msg += "• " + tech + ": " + str(count) + "\n"

    # --- 5-TUPLE SECTION ---
    net_data = get_suricata_5tuples_for_art(report.get("recent_history", []))
    msg += "\n*🕸️ Network Footprint (Last 24h):*\n"
    if "error" in net_data: msg += "• ⚠️ Error: " + net_data['error'] + "\n"
    elif "info" in net_data: msg += "• ℹ️ " + net_data['info'] + "\n"
    else:
        msg += "• Unique Flows: *" + str(net_data['count']) + "*\n"
        if net_data['samples']:
            for s in net_data['samples']: msg += "  `" + s + "`\n"
    msg += "\n"
    # -----------------------

    if cov['by_tactic']:
        sorted_tactics = sorted(cov['by_tactic'].items(), key=lambda x: x[1]['coverage_pct'], reverse=True)[:3]
        msg += "*🏆 Top 3 tactic coverage:*\n"
        for tactic, stats in sorted_tactics:
            msg += "• " + tactic + ": " + str(stats['coverage_pct']) + "%\n"
    return msg

def send_art_report_telegram() -> bool:
    """Invia report ART via Telegram"""
    try:
        report = generate_art_report()
        message = format_art_report_telegram(report)
        
        try:
            from modules.telegram_sender import send_telegram_message
            send_telegram_message(message, parse_mode="Markdown")
            return True
        except ImportError:
            path = Path("data/art_weekly_report.md")
            path.parent.mkdir(exist_ok=True)
            path.write_text(message)
            return True
    except Exception as e:
        logger.error(f"[ART Report] Error: {e}")
        return False


# ============================================================
# ART CRON SCHEDULER
# ============================================================

def _load_art_cron_config() -> dict:
    """Carica config cron ART"""
    try:
        path = Path(ART_CRON_DB)
        if path.exists():
            with open(path) as f:
                return json.load(f)
    except:
        pass
    
    return {
        "enabled": True,
        "last_run": None,
        "scheduled_tests": [
            {
                "file": "data/atomic-red-team/atomics/T1059.004/T1059.004.yaml",
                "test_name": "Unix Shell (T1059.004)",
                "frequency": "daily",
                "hour": "04:00",
                "mode": "dry",
                "enabled": True
            },
            {
                "file": "data/atomic-red-team/atomics/T1046/T1046.yaml",
                "test_name": "Port Scan Nmap (T1046)",
                "frequency": "weekly",
                "day_of_week": 1,
                "hour": "03:00",
                "mode": "dry",
                "enabled": True
            }
        ]
    }


def _save_art_cron_config(config: dict):
    """Salva config cron ART"""
    try:
        with open(ART_CRON_DB, 'w') as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        logger.error(f"[ART Cron] Save error: {e}")


def get_art_cron_status() -> dict:
    """Stato cron ART"""
    config = _load_art_cron_config()
    return {
        "enabled": config.get("enabled", False),
        "last_run": config.get("last_run"),
        "scheduled_count": len(config.get("scheduled_tests", [])),
        "enabled_count": sum(1 for s in config.get("scheduled_tests", []) if s.get("enabled")),
        "schedules": config.get("scheduled_tests", [])
    }


def get_art_due_tests() -> list:
    """Test ART dovuti per esecuzione"""
    from datetime import datetime
    
    config = _load_art_cron_config()
    if not config.get("enabled"):
        return []
    
    now = datetime.now()
    last_run_str = config.get("last_run")
    last_run = datetime.fromisoformat(last_run_str) if last_run_str else datetime.min
    
    due = []
    for sched in config.get("scheduled_tests", []):
        if not sched.get("enabled"):
            continue
        
        freq = sched.get("frequency", "daily")
        hour_str = sched.get("hour", "04:00")
        try:
            hour, minute = map(int, hour_str.split(':'))
        except:
            continue
        
        is_due = False
        if freq == "daily":
            scheduled_time = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if last_run < scheduled_time <= now:
                is_due = True
        elif freq == "weekly":
            target_day = sched.get("day_of_week", 0)
            if now.weekday() == target_day:
                scheduled_time = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
                if last_run < scheduled_time <= now:
                    is_due = True
        
        if is_due:
            due.append(sched)
    
    return due


def run_art_scheduled_tests() -> dict:
    """Esegue test ART schedulati"""
    due = get_art_due_tests()
    if not due:
        return {"executed": 0, "results": []}
    
    results = []
    for sched in due:
        file_path = sched.get("file")
        mode = sched.get("mode", "dry")
        
        logger.info(f"[ART Cron] Running {sched.get('test_name')}")
        result = run_art_test(file_path, 0, mode=mode, run_cleanup=True)
        results.append({
            "test_name": sched.get("test_name"),
            "mode": mode,
            "success": result.get("success", False)
        })
    
    # Aggiorna last_run
    config = _load_art_cron_config()
    config["last_run"] = datetime.now().isoformat()
    _save_art_cron_config(config)
    
    return {
        "executed": len(results),
        "results": results,
        "timestamp": datetime.now().isoformat()
    }


def toggle_art_cron(enabled: bool) -> bool:
    """Attiva/disattiva cron ART"""
    config = _load_art_cron_config()
    config["enabled"] = enabled
    _save_art_cron_config(config)
    return True


def add_art_schedule(file: str, test_name: str, frequency: str = "daily",
                     hour: str = "04:00", mode: str = "dry") -> bool:
    """Aggiungi test allo scheduler ART"""
    config = _load_art_cron_config()
    config["scheduled_tests"].append({
        "file": file,
        "test_name": test_name,
        "frequency": frequency,
        "hour": hour,
        "mode": mode,
        "enabled": True
    })
    _save_art_cron_config(config)
    return True


# ============================================================
# CAMPAIGN MANAGER HOOK (FASE 34 integration)
# ============================================================

def get_test_for_campaign(technique: str) -> list:
    """
    Ritorna test disponibili per integrazione Campaign Manager.
    Placeholder per FASE 34.
    """
    importer = get_art_importer()
    tests = importer.list_available_tests(technique)
    
    return [{
        "technique_id": t["technique_id"],
        "test_name": t["test_name"],
        "platforms": t["platforms"],
        "file": t["file"],
        "campaign_ready": "linux" in (t.get("platforms") or [])
    } for t in tests]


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
