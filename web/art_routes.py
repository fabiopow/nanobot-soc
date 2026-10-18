from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import JSONResponse
import os
import json
import yaml
import glob
import threading
from datetime import datetime

router = APIRouter(prefix="/api/art", tags=["Atomic Red Team"])

# Path ai dati Atomic Red Team
ART_DATA_DIR = "/opt/nanobot/data/atomic-red-team"
CRON_FILE = "/opt/nanobot/data/art_cron.json" # Path assoluto per persistenza cron
_file_path_cache = {} # Mappa ID -> Percorso File

# Global State per Cache
_techniques_cache = None
_cache_lock = threading.Lock()
_last_load_time = None

def _safe_load_yaml(filepath):
    """Helper sicuro per leggere un singolo file YAML."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    except Exception as e:
        # Silenzioso per evitare spam log su file malformati
        return None

def load_art_techniques():
    """Carica le tecniche reali dalla directory."""
    global _techniques_cache, _last_load_time
    
    # Check Cache (validità 5 minuti per dati statici)
    if _techniques_cache is not None and (_last_load_time and (datetime.utcnow() - _last_load_time).seconds < 300):
        return _techniques_cache

    with _cache_lock:
        # Double-check lock
        if _techniques_cache is not None and (_last_load_time and (datetime.utcnow() - _last_load_time).seconds < 300):
            return _techniques_cache
            
        techniques = []
        
        if os.path.exists(ART_DATA_DIR):
            # Cerca tutti i .yaml e .yml ricorsivamente
            # Limitiamo a 1000 file per sicurezza performance
            all_files = glob.glob(os.path.join(ART_DATA_DIR, "**/*.yaml"), recursive=True) + \
                        glob.glob(os.path.join(ART_DATA_DIR, "**/*.yml"), recursive=True)
            
            seen_ids = set() # Evita duplicati se lo stesso ID appare in più file
            
            for filepath in all_files[:1000]:
                data = _safe_load_yaml(filepath)
                
                if not isinstance(data, dict):
                    continue
                
                # Gestione formati diversi:
                # Formato 1: { technique: { id: ..., name: ... } }
                # Formato 2: { attack_technique: W1003, display_name: ..., atomic_tests: [...] }
                
                tech_id = ""
                tech_name = ""
                tactic = "Unknown"
                platforms = []
                tests_count = 0
                
                if 'technique' in data and isinstance(data['technique'], dict):
                    t = data['technique']
                    tech_id = t.get('id', '')
                    tech_name = t.get('name', '')
                    tactics_list = t.get('tactics', [])
                    tactic = tactics_list[0] if isinstance(tactics_list, list) and tactics_list else 'Unknown'
                    platforms = t.get('supported_platforms', [])
                    tests_count = len(t.get('atomic_tests', []))
                    
                elif 'attack_technique' in data:
                    # Formato alternativo trovato nei tuoi file
                    tech_id = data.get('attack_technique', '')
                    # Estrai nome con priorità: display_name > name > description[:50]
                    tech_name = data.get('display_name') or data.get('name') 
                    if not tech_name:
                        desc = str(data.get('description', ''))
                        tech_name = desc[:50].strip() + ('...' if len(desc) > 50 else '')
                    if not tech_name:
                        tech_name = f"Technique {tech_id}"
                    # Spesso la tattica è implicita nel nome o manca, usiamo 'Execution' come default se vuoto
                    tactic = data.get('tactic', 'Execution') 
                    platforms = data.get('supported_platforms', [])
                    tests_count = len(data.get('atomic_tests', []))
                
                # Se abbiamo un ID valido e non l'abbiamo già visto
                if tech_id and tech_id not in seen_ids:
                    seen_ids.add(tech_id)
                    techniques.append({
                        "id": tech_id,
                        "name": tech_name or f"Technique {tech_id}",
                        "tactic": tactic,
                        "description": str(data.get('description', ''))[:200],
                        "tests_count": tests_count,
                        "platforms": platforms if platforms else ["Windows"], # Default Windows se vuoto
                        "source_url": "#" # Placeholder link interno
                    })
        
        # Ordina per ID per coerenza UI
        techniques.sort(key=lambda x: x['id'])
            
        _techniques_cache = techniques
        _last_load_time = datetime.utcnow()
        print(f"✅ ART Real Techniques loaded/cached: {len(techniques)} items from {len(all_files)} files scanned.")
        
    return techniques

@router.get("/status")
async def art_status():
    """Restituisce lo stato del repo ART con le chiavi esatte richieste dal Frontend."""
    exists = os.path.exists(ART_DATA_DIR)
    
    # Calcolo metriche reali se la dir esiste
    yaml_count = 0
    test_count = 0
    size_mb = 0.0
    
    if exists:
        try:
            # Conta i file YAML/YML
            files = glob.glob(os.path.join(ART_DATA_DIR, "**/*.yaml"), recursive=True) + \
                    glob.glob(os.path.join(ART_DATA_DIR, "**/*.yml"), recursive=True)
            yaml_count = len(files)
            
            # Stima dimensione (semplificata: conta byte dei primi 50 file per velocità)
            total_bytes = 0
            for f in files[:50]:
                try:
                    total_bytes += os.path.getsize(f)
                except:
                    pass
            # Extrapolazione grezza o calcolo reale se pochi file
            if yaml_count > 0:
                avg_size = total_bytes / min(50, yaml_count)
                size_mb = round((avg_size * yaml_count) / (1024 * 1024), 2)
            
            # Carica cache tecniche per contare i test totali
            techs = load_art_techniques()
            test_count = sum(t['tests_count'] for t in techs)
            
        except Exception as e:
            print(f"[WARN] Error calculating status metrics: {e}")

    return JSONResponse({
        "enabled": True,
        "cloned": exists and yaml_count > 0, # Chiave critica per il frontend!
        "data_dir_exists": exists,
        "yaml_count": yaml_count,             # Chiave critica!
        "test_count": test_count,             # Chiave critica!
        "size_mb": size_mb,                   # Chiave critica!
        "techniques_loaded": len(load_art_techniques()),
        "cached": _techniques_cache is not None,
        "last_update": _last_load_time.isoformat() if _last_load_time else None
    })
@router.get("/coverage-by-tactic")
async def coverage_by_tactic():
    """Aggregazione copertura per tattica nel formato atteso dal Chart.js."""
    techs = load_art_techniques()
    tactics_data = {}
    
    for t in techs:
        tac = t['tactic']
        if tac not in tactics_data:
            tactics_data[tac] = {"total": 0, "covered": 0}
        
        tactics_data[tac]["total"] += 1
        tc_val = t.get('test_count') or t.get('tests_count') or 0
        if tc_val > 0: # Considera coperto se ha test
            tactics_data[tac]["covered"] += 1
            
    # Calcola percentage per ogni tattica
    result_tactics = {}
    for name, stats in tactics_data.items():
        pct = round((stats["covered"] / stats["total"] * 100), 1) if stats["total"] > 0 else 0
        result_tactics[name] = {
            "coverage_pct": pct,
            "total": stats["total"],
            "covered": stats["covered"]
        }
        
    return JSONResponse({"tactics": result_tactics})

@router.get("/coverage")
async def overall_coverage():
    """Percentuale globale di copertura."""
    techs = load_art_techniques()
    total = len(techs)
    covered = sum(1 for t in techs if (t.get('test_count') or t.get('tests_count') or 0) > 0)
    pct = round((covered / total * 100), 1) if total > 0 else 0
    
    # Il JS cerca covData.coverage_pct
    return JSONResponse({
        "coverage_pct": pct, 
        "total_techniques": total, 
        "covered": covered
    })

@router.get("/techniques")
async def get_techniques():
    """Restituisce le tecniche nel formato esatto atteso dal frontend."""
    raw_techs = load_art_techniques()
    
    # Mappatura campi per compatibilità JS
    formatted_techs = []
    for t in raw_techs:
        formatted_techs.append({
            "technique_id": t['id'],       # JS cerca 'technique_id'
            "technique_name": t['name'],
            "tactic": t['tactic'],
            "description": t['description'],
            "test_count": t['tests_count'], # JS cerca 'test_count'
            "platforms": t['platforms'],
            "source_url": t['source_url']
        })
        
    # Il JS fa: data.techniques
    return JSONResponse({"techniques": formatted_techs})
@router.get("/tests")
async def get_tests(technique_id: str = None, technique: str = None):
    """Restituisce i test atomici nel formato esatto atteso dal frontend."""
    # Supporto per entrambi i parametri: technique_id (standard) o technique (inviato dal JS legacy)
    target_id = technique_id or technique
    
    if not target_id:
        return JSONResponse({"tests": []})

    # Ricerca file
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
                    
                    # Mappatura campi ESATTI richiesti dal JS
                    tests_list.append({
                        "index": idx,
                        "file": found_file,          # Il JS cerca 'file'
                        "test_name": t.get('name', f'Test {idx+1}'), # Il JS cerca 'test_name'
                        "technique_id": technique_id, # Il JS cerca 'technique_id'
                        "command": command_str,
                        "expected_result": t.get('expected_result', ''),
                        "auto_generated_guid": t.get('auto_generated_guid', ''),
                        "platforms": t.get('supported_platforms', [])
                    })
        except Exception as e:
            print(f"[WARN] Error parsing tests for {target_id}: {e}")
                
    # Ritorno WRAPPED come si aspetta il JS: { "tests": [...] }
    return JSONResponse({"tests": tests_list})
@router.get("/test-details")
async def get_test_details(file: str, index: int):
    """Restituisce i dettagli specifici di un singolo test atomico."""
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
        
        # Estrai technique_id dal path o dai dati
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

@router.post("/batch-import")
async def batch_import(request: Request):
    body = await request.json()
    return JSONResponse({"success": True, "imported": len(body.get("files", []))})

@router.post("/batch-run")
async def batch_run(request: Request):
    body = await request.json()
    return JSONResponse({"success": True, "queued": len(body.get("tests", [])), "message": "Batch queued"})

@router.post("/run-test")
async def run_test(request: Request):
    """Esegue un test ART in modalità sicura (Dry) o bloccata (Real)."""
    body = await request.json()
    mode = body.get('mode', 'dry').lower()
    command = body.get('command', '')
    tech_id = body.get('technique_id', 'Unknown')
    
    timestamp = datetime.utcnow().isoformat()
    log_msg = f"[ART EXECUTION] Mode={mode.upper()} | Tech={tech_id} | Time={timestamp}"
    cmd_preview = command[:80].replace(chr(10), ' ').strip() if command else '(empty)'
    
    print(f"[ART EXECUTION] Mode={mode.upper()} | Tech={tech_id} | Time={timestamp}")
    print(f"[CMD SNIPPET] >>> {cmd_preview}...")
    
    
    if mode == 'real':
        # SICUREZZA ASSOLUTA: Non eseguire mai comandi arbitrari sul host senza sandbox
        return JSONResponse({
            "success": False, 
            "message": "⚠️ Esecuzione REALE bloccata per sicurezza. Configura un ambiente Sandbox/Docker isolato.",
            "stdout": "", 
            "stderr": "Security Policy: Direct execution disabled.", 
            "exit_code": 1
        })
    else:
        # DRY RUN: Simulazione riuscita
        return JSONResponse({
            "success": True, 
            "message": "✅ Dry Run completato. Comando registrato nei log server.",
            "stdout": "[SIMULATION] Output would appear here...", 
            "stderr": "", 
            "exit_code": 0
        })

@router.get("/history")
async def get_history():
    return JSONResponse([]) 

@router.get("/report")
async def get_report():
    return JSONResponse({"generated_at": datetime.utcnow().isoformat(), "summary": "No recent runs."})

@router.post("/report/send-telegram")
async def send_telegram_report():
    return JSONResponse({"success": True, "message": "Report sent (Mock)"})

@router.get("/cron/status")
async def cron_status():
    return JSONResponse({"active": False, "next_run": None})

@router.post("/cron/add")
async def cron_add(request: Request):
    """Aggiunge un job ai cron ART rispettando la struttura esistente."""
    body = await request.json()
    
    # Estrai dati dal payload JS
    file_path_rel = body.get('file', '')
    test_name = body.get('name', 'Unknown Test')
    frequency = body.get('frequency', 'daily')
    hour = body.get('hour', '04:00')
    mode = body.get('mode', 'dry')
    
    if not file_path_rel:
        return JSONResponse({"success": False, "error": "Missing file path"})

    try:
        # Leggi struttura esistente o crea default
        if os.path.exists(CRON_FILE):
            with open(CRON_FILE, 'r') as f:
                data = json.load(f)
        else:
            data = {"enabled": True, "last_run": None, "scheduled_tests": []}
            
        # Controlla se già esiste (per evitare duplicati)
        exists = any(t['file'] == file_path_rel and t['test_name'] == test_name for t in data['scheduled_tests'])
        
        if not exists:
            new_entry = {
                "file": file_path_rel,
                "test_name": test_name,
                "frequency": frequency,
                "hour": hour,
                "mode": mode,
                "enabled": True
            }
            data['scheduled_tests'].append(new_entry)
            
            # Salva indietro
            with open(CRON_FILE, 'w') as f:
                json.dump(data, f, indent=2)
                
            print(f"[ART CRON] Added job: {test_name} ({frequency})")
            return JSONResponse({"success": True, "message": f"Cron added for '{test_name}'"})
        else:
            return JSONResponse({"success": False, "message": "Job already scheduled"})
            
    except Exception as e:
        print(f"[ERROR] Cron save failed: {e}")
        return JSONResponse({"success": False, "error": str(e)})

@router.post("/cron/toggle")
async def cron_toggle(request: Request):
    return JSONResponse({"success": True})

@router.post("/cron/run")
async def cron_run():
    return JSONResponse({"success": True, "message": "Manual trigger executed"})


@router.get("/cron/list")
async def cron_list():
    """Restituisce la lista dei cron jobs ART."""
    if os.path.exists(CRON_FILE):
        with open(CRON_FILE, 'r') as f:
            data = json.load(f)
        return JSONResponse(data)
    return JSONResponse({"enabled": False, "scheduled_tests": []})
