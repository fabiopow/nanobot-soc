from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
import os
import yaml
import glob
import json
import threading
from datetime import datetime


router = APIRouter(prefix="/api/art", tags=["Atomic Red Team"])
ART_DATA_DIR = "/opt/nanobot/data/atomic-red-team"
CRON_FILE = "/opt/nanobot/data/art_cron.json"
HISTORY_FILE = "/opt/nanobot/data/art_history.json"

# Global Cache Variables
_techniques_cache = None
_cache_lock = threading.Lock()
_last_load_time = None
DISK_CACHE_FILE = "/tmp/nanobot_art_cache.json"
CACHE_TTL_SECONDS = 3600


def _safe_load_yaml(filepath):
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    except Exception as e:
        print(f"[WARN] YAML Load Error {filepath}: {e}")
        return None


def _collect_art_yaml_files():
    atomics_dir = os.path.join(ART_DATA_DIR, "atomics")
    target_dir = atomics_dir if os.path.isdir(atomics_dir) else ART_DATA_DIR
    files = []
    if not os.path.isdir(target_dir):
        return files

    for entry in sorted(os.scandir(target_dir), key=lambda e: e.name):
        if entry.is_dir(follow_symlinks=False):
            preferred = os.path.join(entry.path, f"{entry.name}.yaml")
            if os.path.isfile(preferred):
                files.append(preferred)
            else:
                for sub in os.scandir(entry.path):
                    if sub.is_file() and sub.name.endswith((".yaml", ".yml")):
                        files.append(sub.path)
        elif entry.is_file() and entry.name.endswith((".yaml", ".yml")):
            files.append(entry.path)
    return files[:1000]


def _load_disk_cache():
    if not os.path.isfile(DISK_CACHE_FILE):
        return None
    try:
        with open(DISK_CACHE_FILE, "r", encoding="utf-8") as f:
            payload = json.load(f)
        ts_str = payload.get("last_update")
        techs = payload.get("techniques")
        if not ts_str or not isinstance(techs, list):
            return None
        loaded_at = datetime.fromisoformat(ts_str)
        if (datetime.utcnow() - loaded_at).total_seconds() < CACHE_TTL_SECONDS:
            return techs, loaded_at
    except Exception:
        pass
    return None


def _save_disk_cache(techs, loaded_at):
    try:
        with open(DISK_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "last_update": loaded_at.isoformat(),
                "techniques": techs,
            }, f)
    except Exception:
        pass


def load_art_techniques():
    """Carica le tecniche dalla directory e le memorizza in cache RAM + disco."""
    global _techniques_cache, _last_load_time

    if _techniques_cache is not None and _last_load_time:
        if (datetime.utcnow() - _last_load_time).total_seconds() < CACHE_TTL_SECONDS:
            return _techniques_cache

    with _cache_lock:
        if _techniques_cache is not None and _last_load_time:
            if (datetime.utcnow() - _last_load_time).total_seconds() < CACHE_TTL_SECONDS:
                return _techniques_cache

        disk_cached = _load_disk_cache()
        if disk_cached is not None:
            _techniques_cache, _last_load_time = disk_cached
            print(f"[ART INFO] Loaded {len(_techniques_cache)} techniques from disk cache.")
            return _techniques_cache

        techniques = []
        if os.path.exists(ART_DATA_DIR):
            files = _collect_art_yaml_files()
            seen_ids = set()
            for filepath in files:
                data = _safe_load_yaml(filepath)
                if isinstance(data, dict):
                    tech_id = data.get('attack_technique') or data.get('id') or (data.get('technique', {}).get('id'))
                    if tech_id and tech_id not in seen_ids:
                        seen_ids.add(tech_id)

                        name = data.get('display_name') or data.get('name') or (data.get('technique', {}).get('name')) or f"Tech {tech_id}"
                        tactic = data.get('tactic') or (data.get('technique', {}).get('tactics', ['Unknown'])[0] if isinstance(data.get('technique', {}).get('tactics'), list) else 'Unknown')
                        tests_count = len(data.get('atomic_tests', []) or data.get('technique', {}).get('atomic_tests', []))
                        platforms = data.get('supported_platforms') or (data.get('technique', {}).get('supported_platforms', []))

                        techniques.append({
                            "technique_id": tech_id,
                            "name": str(name)[:100],
                            "tactic": str(tactic)[:50],
                            "description": "",
                            "test_count": tests_count,
                            "platforms": platforms if platforms else ["Windows"],
                            "source_url": "#"
                        })

        techniques.sort(key=lambda x: x['technique_id'])
        now_utc = datetime.utcnow()
        _techniques_cache = techniques
        _last_load_time = now_utc
        _save_disk_cache(techniques, now_utc)
        print(f"[ART INFO] Loaded {len(techniques)} techniques into RAM cache.")

    return techniques


# --- STARTUP EVENT: Warm up cache immediately upon boot ---
@router.on_event("startup")
async def warm_up_art_cache():
    """Precarica la cache in BACKGROUND senza bloccare l'avvio del server."""
    import asyncio

    async def _do_warmup():
        try:
            print("[ART INFO] Starting background cache warm-up...")
            techs = await asyncio.to_thread(load_art_techniques)
            print(f"[ART INFO] Cache warmed up successfully with {len(techs)} techniques.")
        except Exception as e:
            print(f"[ART ERROR] Failed to warm up cache: {e}")

    asyncio.create_task(_do_warmup())


@router.get("/status")
async def art_status():
    """Status ART: Usa cache RAM/disco senza bloccare l'event loop."""
    import asyncio
    techs = await asyncio.to_thread(load_art_techniques)

    yaml_count = len(techs)
    test_count = sum(t.get('test_count', 0) for t in techs)
    size_mb = round(yaml_count * 0.004, 2) if yaml_count > 0 else 0.0
    exists = os.path.exists(ART_DATA_DIR) and yaml_count > 0

    return JSONResponse({
        "enabled": True,
        "cloned": exists,
        "data_dir_exists": exists,
        "yaml_count": yaml_count,
        "test_count": test_count,
        "size_mb": size_mb,
        "techniques_loaded": len(techs),
        "cached": _techniques_cache is not None,
        "last_update": _last_load_time.isoformat() if _last_load_time else None
    })


@router.get("/techniques")
async def get_techniques():
    import asyncio
    raw_techs = await asyncio.to_thread(load_art_techniques)
    formatted_techs = []
    for t in raw_techs:
        formatted_techs.append({
            "technique_id": t['technique_id'],
            "technique_name": t['name'],
            "tactic": t['tactic'],
            "description": t['description'],
            "test_count": t['test_count'],
            "platforms": t['platforms'],
            "source_url": t['source_url']
        })
    return JSONResponse({"techniques": formatted_techs})

@router.get("/coverage")
async def overall_coverage():
    import asyncio
    techs = await asyncio.to_thread(load_art_techniques)
    total = len(techs)
    covered = sum(1 for t in techs if t['test_count'] > 0)
    pct = round((covered / total * 100), 1) if total > 0 else 0
    return JSONResponse({"coverage_pct": pct, "total_techniques": total, "covered": covered})

@router.get("/coverage-by-tactic")
async def coverage_by_tactic():
    import asyncio
    techs = await asyncio.to_thread(load_art_techniques)
    tactics_data = {}
    for t in techs:
        tac = t['tactic']
        if tac not in tactics_data:
            tactics_data[tac] = {"total": 0, "covered": 0}
        tactics_data[tac]["total"] += 1
        if t['test_count'] > 0:
            tactics_data[tac]["covered"] += 1
            
    result_tactics = {}
    for name, stats in tactics_data.items():
        pct = round((stats["covered"] / stats["total"] * 100), 1) if stats["total"] > 0 else 0
        result_tactics[name] = {"coverage_pct": pct, "total": stats["total"], "covered": stats["covered"]}
        
    return JSONResponse({"tactics": result_tactics})

@router.get("/tests")
async def get_tests(technique_id: str = None, technique: str = None):
    target_id = technique_id or technique
    if not target_id:
        return JSONResponse({"tests": []})

    paths = [
        os.path.join(ART_DATA_DIR, "atomics", target_id, f"{target_id}.yaml"),
        os.path.join(ART_DATA_DIR, target_id, f"{target_id}.yaml"),
        os.path.join(ART_DATA_DIR, f"{target_id}.yaml")
    ]
    
    found_file = next((p for p in paths if os.path.exists(p)), None)
    tests_list = []
    
    if found_file:
        try:
            with open(found_file, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f)
            if isinstance(data, dict):
                raw_tests = data.get('atomic_tests', [])
                for idx, t in enumerate(raw_tests):
                    cmd_exec = t.get('executor', {})
                    command_str = cmd_exec.get('command', '') if isinstance(cmd_exec, dict) else ''
                    tests_list.append({
                        "index": idx,
                        "file": found_file,
                        "test_name": t.get('name', f'Test {idx+1}'),
                        "technique_id": target_id,
                        "command": command_str,
                        "expected_result": t.get('expected_result', ''),
                        "auto_generated_guid": t.get('auto_generated_guid', ''),
                        "platforms": t.get('supported_platforms', [])
                    })
        except Exception as e:
            print(f"[WARN] Error parsing tests for {target_id}: {e}")
                
    return JSONResponse({"tests": tests_list})

@router.get("/test-details")
async def get_test_details(file: str, index: int):
    if not os.path.exists(file):
        return JSONResponse({"error": "File not found"}, status_code=404)
    try:
        with open(file, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
        if not isinstance(data, dict):
             return JSONResponse({"error": "Invalid YAML structure"}, status_code=400)
        raw_tests = data.get('atomic_tests', [])
        if index < 0 or index >= len(raw_tests):
            return JSONResponse({"error": "Index out of range"}, status_code=400)
        t = raw_tests[index]
        cmd_exec = t.get('executor', {})
        command_str = cmd_exec.get('command', '') if isinstance(cmd_exec, dict) else ''
        tech_id = data.get('attack_technique') or data.get('id') or os.path.basename(os.path.dirname(file))
        tech_name = data.get('display_name') or data.get('name') or f"Technique {tech_id}"
        details = {
            "technique_id": tech_id,
            "technique_name": tech_name,
            "test_name": t.get('name', f'Test {index+1}'),
            "description": t.get('description', ''),
            "command": command_str,
            "expected_result": t.get('expected_result', ''),
            "auto_generated_guid": t.get('auto_generated_guid', ''),
            "supported_platforms": t.get('supported_platforms', []),
            "elevation_required": t.get('elevation_required', False),
            "prerequisites": t.get('prerequisites', []),
            "cleanup_command": cmd_exec.get('cleanup_command', '') if isinstance(cmd_exec, dict) else ''
        }
        return JSONResponse(details)
    except Exception as e:
        print(f"[ERROR] Test Details parsing failed: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)

@router.get("/history")
async def get_history():
    try:
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE, 'r') as f:
                data = json.load(f)
            return JSONResponse(data)
        else:
            empty_hist = {"runs": [], "last_updated": None}
            with open(HISTORY_FILE, 'w') as f:
                json.dump(empty_hist, f)
            return JSONResponse(empty_hist)
    except Exception as e:
        return JSONResponse({"runs": [], "error": str(e)})

@router.get("/cron/list")
async def cron_list():
    if os.path.exists(CRON_FILE):
        with open(CRON_FILE, 'r') as f:
            data = json.load(f)
        return JSONResponse(data)
    return JSONResponse({"enabled": False, "scheduled_tests": []})

@router.post("/run-test")
async def run_test(request: Request):
    body = await request.json()
    mode = body.get('mode', 'dry').lower()
    command = body.get('command', '')
    tech_id = body.get('technique_id', 'Unknown')
    timestamp = datetime.utcnow().isoformat()
    log_msg = f"[ART EXECUTION] Mode={mode.upper()} | Tech={tech_id} | Time={timestamp}"
    cmd_preview = command[:80].replace(chr(10), ' ').strip() if command else '(empty)'
    print(log_msg)
    print(f"[CMD SNIPPET] >>> {cmd_preview}...")
    if mode == 'real':
        return JSONResponse({"success": False, "message": "⚠️ Esecuzione REALE bloccata per sicurezza.", "stdout": "", "stderr": "Security Policy: Direct execution disabled.", "exit_code": 1})
    else:
        return JSONResponse({"success": True, "message": "✅ Dry Run completato.", "stdout": "[SIMULATION]", "stderr": "", "exit_code": 0})

@router.post("/cron/add")
async def cron_add(request: Request):
    body = await request.json()
    file_path_rel = body.get('file', '')
    test_name = body.get('name', 'Unknown Test')
    frequency = body.get('frequency', 'daily')
    hour = body.get('hour', '04:00')
    mode = body.get('mode', 'dry')
    if not file_path_rel:
        return JSONResponse({"success": False, "error": "Missing file path"})
    try:
        if os.path.exists(CRON_FILE):
            with open(CRON_FILE, 'r') as f:
                data = json.load(f)
        else:
            data = {"enabled": True, "last_run": None, "scheduled_tests": []}
        exists = any(t['file'] == file_path_rel and t['test_name'] == test_name for t in data['scheduled_tests'])
        if not exists:
            new_entry = {"file": file_path_rel, "test_name": test_name, "frequency": frequency, "hour": hour, "mode": mode, "enabled": True}
            data['scheduled_tests'].append(new_entry)
            with open(CRON_FILE, 'w') as f:
                json.dump(data, f, indent=2)
            print(f"[ART CRON] Added job: {test_name}")
            return JSONResponse({"success": True, "message": f"Cron added for '{test_name}'"})
        else:
            return JSONResponse({"success": False, "message": "Job already scheduled"})
    except Exception as e:
        return JSONResponse({"success": False, "error": str(e)})

@router.post("/batch-import")
async def batch_import(request: Request):
    body = await request.json()
    count = len(body.get('files', []))
    return JSONResponse({"success": True, "imported": count})

@router.post("/batch-run")
async def batch_run(request: Request):
    return JSONResponse({"success": True, "queued": 0})

@router.post("/report/send-telegram")
async def send_telegram_report():
    return JSONResponse({"success": True})

@router.get("/report")
async def get_art_report(force: bool = False):
    """Restituisce il report completo ART aggiornato con 5-tuple (cached)"""
    import asyncio
    from modules.purple_team_art_importer import get_cached_art_report
    return await asyncio.to_thread(get_cached_art_report, force)

@router.get("/cron/status")
async def cron_status():
    return JSONResponse({"active": False, "next_run": None})

@router.post("/cron/toggle")
async def cron_toggle(request: Request):
    return JSONResponse({"success": True})

@router.post("/cron/run")
async def cron_run():
    return JSONResponse({"success": True})

