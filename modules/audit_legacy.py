# Audit System v4.0 - Comprehensive Code & Infrastructure Analyzer
# Detects: unused imports, redefinitions, undefined names, infrastructure issues
# modules/audit_legacy.py
import os
import re
import json
import subprocess
from datetime import datetime, timedelta

# Analizziamo tutto il codice attivo
TARGET_PATHS = [
    "/opt/nanobot/nanobot.py",
    "/opt/nanobot/main_xdr.py",  # Script principale XDR
    "/opt/nanobot/modules",       # Tutti i moduli
    "/opt/nanobot/web",          # Dashboard e API
    "/opt/nanobot/scripts",      # Script utility
    "/opt/nanobot/tests",        # Test
    "/opt/nanobot/config"        # File di configurazione
]
REPORT_DIR = "/opt/nanobot/audit_system"
REPORT_FILE = os.path.join(REPORT_DIR, "legacy_report.txt")

# File di stato e configurazione da verificare
STATE_FILES = {
    "auto_hunt_state": "/opt/nanobot/data/auto_hunt_state.json",
    "threat_actor_memory": "/opt/nanobot/data/threat_actor_memory.json",
    "threat_actor_events": "/opt/nanobot/data/threat_actor_events.jsonl",
    "threat_campaigns": "/opt/nanobot/data/threat_campaigns.json"
}

# Servizi systemd da controllare
SYSTEMD_SERVICES = [
    "nanobot-dashboard.service",
    "nanobot-auto-hunter.timer",
    "nanobot-auto-hunter.service"
]

os.makedirs(REPORT_DIR, exist_ok=True)

# Pattern Regex ottimizzati
RE_UNUSED_IMPORT = re.compile(r"imported but unused|imported as _system_module")
RE_UNDEFINED = re.compile(r"undefined name")
RE_REDEF = re.compile(r"redefinition of unused")
RE_FSTRING = re.compile(r"f-string is missing placeholders")
RE_UNUSED_VAR = re.compile(r"assigned to but never used")
RE_SHADOW = re.compile(r"shadowed by")

def run_pyflakes():
    """Esegue pyflakes sui target attivi e unisce l'output."""
    raw_output = ""
    for target in TARGET_PATHS:
        if os.path.exists(target):
            stream = os.popen(f"pyflakes3 {target}")
            raw_output += stream.read()
    return raw_output

def parse_issues(raw):
    """Classifica i problemi in categorie pulite."""
    issues = {
        "undefined_names (CRITICI - CRASH SICURO)": [],
        "shadowing (GRAVI - CONFLITTI DI SCOPE)": [],
        "redefinitions (ANOMALIE - SOVRASCRITTURE)": [],
        "unused_imports (RAM SPRECATA)": [],
        "unused_vars (MEMORIA LOCALE)": [],
        "fstring_errors (ESTETICA / LOG)": [],
        "other": []
    }

    for line in raw.splitlines():
        if RE_UNDEFINED.search(line):
            issues["undefined_names (CRITICI - CRASH SICURO)"].append(line)
        elif RE_SHADOW.search(line):
            issues["shadowing (GRAVI - CONFLITTI DI SCOPE)"].append(line)
        elif RE_REDEF.search(line):
            issues["redefinitions (ANOMALIE - SOVRASCRITTURE)"].append(line)
        elif RE_UNUSED_IMPORT.search(line):
            issues["unused_imports (RAM SPRECATA)"].append(line)
        elif RE_UNUSED_VAR.search(line):
            issues["unused_vars (MEMORIA LOCALE)"].append(line)
        elif RE_FSTRING.search(line):
            issues["fstring_errors (ESTETICA / LOG)"].append(line)
        else:
            issues["other"].append(line)

    return issues

def audit_state_files():
    """Verifica integrità e coerenza dei file di stato."""
    issues = []
    
    # 1. Auto-Hunt State
    if os.path.exists(STATE_FILES["auto_hunt_state"]):
        try:
            with open(STATE_FILES["auto_hunt_state"], 'r') as f:
                state = json.load(f)
            if "seen_findings" not in state or "last_run" not in state:
                issues.append("auto_hunt_state.json: struttura invalida (missing keys)")
            if len(state.get("seen_findings", [])) > 5000:
                issues.append(f"auto_hunt_state.json: seen_findings troppo grande ({len(state['seen_findings'])} items)")
        except json.JSONDecodeError as e:
            issues.append(f"auto_hunt_state.json: JSON corrotto - {e}")
        except Exception as e:
            issues.append(f"auto_hunt_state.json: errore lettura - {e}")
    else:
        issues.append("auto_hunt_state.json: file non trovato")
    
    # 2. Threat Actor Memory
    if os.path.exists(STATE_FILES["threat_actor_memory"]):
        try:
            with open(STATE_FILES["threat_actor_memory"], 'r') as f:
                memory = json.load(f)
            for actor_id, data in memory.items():
                if not actor_id.startswith("TA-"):
                    issues.append(f"threat_actor_memory.json: ID attore invalido '{actor_id}'")
                if "max_risk" not in data or "known_techniques" not in data:
                    issues.append(f"threat_actor_memory.json: attore {actor_id} con struttura incompleta")
        except json.JSONDecodeError as e:
            issues.append(f"threat_actor_memory.json: JSON corrotto - {e}")
        except Exception as e:
            issues.append(f"threat_actor_memory.json: errore lettura - {e}")
    
    # 3. Threat Actor Events (JSONL)
    if os.path.exists(STATE_FILES["threat_actor_events"]):
        try:
            with open(STATE_FILES["threat_actor_events"], 'r') as f:
                lines = f.readlines()
            for i, line in enumerate(lines, 1):
                if line.strip():
                    try:
                        event = json.loads(line)
                        if "ip" not in event or "timestamp" not in event:
                            issues.append(f"threat_actor_events.jsonl: riga {i} con struttura incompleta")
                    except json.JSONDecodeError as e:
                        issues.append(f"threat_actor_events.jsonl: riga {i} JSON invalido - {e}")
        except Exception as e:
            issues.append(f"threat_actor_events.jsonl: errore lettura - {e}")
    
    # 4. Threat Campaigns
    if os.path.exists(STATE_FILES["threat_campaigns"]):
        try:
            with open(STATE_FILES["threat_campaigns"], 'r') as f:
                campaigns = json.load(f)
            for camp_id, data in campaigns.items():
                if "family" not in data or "members" not in data:
                    issues.append(f"threat_campaigns.json: campagna {camp_id} con struttura incompleta")
        except json.JSONDecodeError as e:
            issues.append(f"threat_campaigns.json: JSON corrotto - {e}")
        except Exception as e:
            issues.append(f"threat_campaigns.json: errore lettura - {e}")
    
    return issues

def audit_systemd_services():
    """Verifica stato dei servizi systemd critici."""
    issues = []
    
    # Servizi one-shot triggerati da timer (è normale che siano inactive)
    ONESHOT_SERVICES = ["nanobot-auto-hunter.service"]
    
    for service in SYSTEMD_SERVICES:
        try:
            result = subprocess.run(
                ["systemctl", "is-active", service],
                capture_output=True,
                text=True,
                timeout=5
            )
            status = result.stdout.strip()
            
            # Per servizi one-shot, verifica che il timer sia attivo invece
            if service in ONESHOT_SERVICES:
                timer_name = service.replace(".service", ".timer")
                timer_result = subprocess.run(
                    ["systemctl", "is-active", timer_name],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if timer_result.stdout.strip() == "active":
                    # Timer attivo, servizio one-shot OK anche se inactive
                    continue
                else:
                    issues.append(f"systemd: {timer_name} non attivo per servizio one-shot {service}")
            elif status not in ["active", "waiting"]:
                issues.append(f"systemd: {service} non attivo (stato: {status})")
        except subprocess.TimeoutExpired:
            issues.append(f"systemd: timeout controllo {service}")
        except Exception as e:
            issues.append(f"systemd: errore controllo {service} - {e}")
    
    # Verifica specifica timer auto-hunter
    try:
        result = subprocess.run(
            ["systemctl", "status", "nanobot-auto-hunter.timer", "--no-pager"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if "Trigger:" not in result.stdout:
            issues.append("systemd: nanobot-auto-hunter.timer non ha trigger configurato")
    except Exception as e:
        issues.append(f"systemd: errore verifica timer - {e}")
    
    return issues

# Sostituisci la funzione audit_new_modules esistente con questa:

def audit_new_modules():
    """Verifica sintassi e struttura di tutti i moduli presenti nella cartella modules/ in modo dinamico."""
    issues = []
    modules_dir = "/opt/nanobot/modules"

    if not os.path.exists(modules_dir):
        issues.append(f"directory moduli mancante: {modules_dir}")
        return issues

    # Trova dinamicamente tutti i file .py nella cartella modules (inclusi sottolivelli)
    for root, _, files in os.walk(modules_dir):
        for file in files:
            if file.endswith(".py"):
                module_path = os.path.join(root, file)
                
                # Verifica sintassi (compilazione byte-code)
                result = subprocess.run(
                    ["python3", "-m", "py_compile", module_path],
                    capture_output=True,
                    text=True
                )
                if result.returncode != 0:
                    issues.append(f"sintassi invalida: {module_path}")
                    continue

                # Controlli specifici basati sul nome del file (opzionali/personalizzabili)
                try:
                    with open(module_path, 'r', encoding='utf-8') as f:
                        content = f.read()

                    if "auto_hunter.py" in module_path:
                        if "def run_auto_hunt" not in content:
                            issues.append(f"{module_path}: funzione run_auto_hunt mancante")
                        if "send_telegram" not in content:
                            issues.append(f"{module_path}: funzione send_telegram mancante")

                    elif "hunt_campaign_integrator.py" in module_path:
                        if "def integrate_hunt_finding" not in content:
                            issues.append(f"{module_path}: funzione integrate_hunt_finding mancante")
                        if "enrich_ip_with_geoip" not in content:
                            issues.append(f"{module_path}: import enrich_ip_with_geoip mancante")

                    elif "hunt_playbook_trigger.py" in module_path:
                        if "def evaluate_and_respond" not in content:
                            issues.append(f"{module_path}: funzione evaluate_and_respond mancante")
                        if "ENGAGEMENT_RULES" not in content:
                            issues.append(f"{module_path}: dizionario ENGAGEMENT_RULES mancante")
                        if "queue_autoban" not in content:
                            issues.append(f"{module_path}: import queue_autoban mancante")

                except Exception as e:
                    issues.append(f"errore lettura file {module_path}: {e}")

    return issues

def audit_api_endpoints():
    """Verifica che gli endpoint API critici siano raggiungibili."""
    issues = []
    
    endpoints = [
        "http://192.168.1.155:8000/api/hunt/actors",
        "http://192.168.1.155:8000/threat-hunt"
    ]
    
    for endpoint in endpoints:
        try:
            result = subprocess.run(
                ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", endpoint],
                capture_output=True,
                text=True,
                timeout=10
            )
            status_code = result.stdout.strip()
            if status_code != "200":
                issues.append(f"API: {endpoint} restituisce HTTP {status_code}")
        except subprocess.TimeoutExpired:
            issues.append(f"API: timeout su {endpoint}")
        except Exception as e:
            issues.append(f"API: errore test {endpoint} - {e}")
    
    return issues

def audit_environment():
    """Verifica variabili d'ambiente critiche."""
    issues = []
    
    required_vars = ["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"]
    
    for var in required_vars:
        if not os.getenv(var):
            issues.append(f"env: variabile {var} non impostata")
    
    return issues

def write_report(code_issues, state_issues, systemd_issues, module_issues, api_issues, env_issues):
    """Scrive il report finale strutturato per priorità operativa."""
    with open(REPORT_FILE, "w") as f:
        f.write("===================================================\n")
        f.write("      NANOBOT COMPREHENSIVE AUDIT REPORT (v4.0)\n")
        f.write(f"      Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("===================================================\n\n")

        # Executive Summary
        f.write("=== EXECUTIVE SUMMARY ===\n")
        total_issues = 0
        
        f.write("\n[CODE QUALITY]\n")
        for category, items in code_issues.items():
            f.write(f"  [-] {category}: {len(items)}\n")
            total_issues += len(items)
        
        f.write("\n[STATE FILES INTEGRITY]\n")
        f.write(f"  [-] Problemi file di stato: {len(state_issues)}\n")
        total_issues += len(state_issues)
        
        f.write("\n[SYSTEMD SERVICES]\n")
        f.write(f"  [-] Problemi servizi: {len(systemd_issues)}\n")
        total_issues += len(systemd_issues)
        
        f.write("\n[NEW MODULES]\n")
        f.write(f"  [-] Problemi nuovi moduli: {len(module_issues)}\n")
        total_issues += len(module_issues)
        
        f.write("\n[API ENDPOINTS]\n")
        f.write(f"  [-] Problemi API: {len(api_issues)}\n")
        total_issues += len(api_issues)
        
        f.write("\n[ENVIRONMENT]\n")
        f.write(f"  [-] Problemi variabili d'ambiente: {len(env_issues)}\n")
        total_issues += len(env_issues)
        
        f.write(f"\n[!] Anomalie Totali Rilevate: {total_issues}\n")
        f.write("===================================================\n\n")

        # Dettaglio Code Quality
        f.write("\n=== CODE QUALITY DETAILS ===\n")
        for category, items in code_issues.items():
            if items:
                f.write(f"\n--- {category.upper()} ---\n")
                for item in items:
                    f.write(f"  {item}\n")

        # Dettaglio State Files
        if state_issues:
            f.write("\n=== STATE FILES ISSUES ===\n")
            for issue in state_issues:
                f.write(f"  {issue}\n")

        # Dettaglio Systemd
        if systemd_issues:
            f.write("\n=== SYSTEMD SERVICES ISSUES ===\n")
            for issue in systemd_issues:
                f.write(f"  {issue}\n")

        # Dettaglio New Modules
        if module_issues:
            f.write("\n=== NEW MODULES ISSUES ===\n")
            for issue in module_issues:
                f.write(f"  {issue}\n")

        # Dettaglio API
        if api_issues:
            f.write("\n=== API ENDPOINTS ISSUES ===\n")
            for issue in api_issues:
                f.write(f"  {issue}\n")

        # Dettaglio Environment
        if env_issues:
            f.write("\n=== ENVIRONMENT ISSUES ===\n")
            for issue in env_issues:
                f.write(f"  {issue}\n")

    print(f"[AUDIT] Completato. Report completo generato in: {REPORT_FILE}")

def run_audit():
    print("[AUDIT] Avvio scansione completa su codice e infrastruttura...")
    
    print("  [1/6] Analisi qualità codice (pyflakes)...")
    raw = run_pyflakes()
    code_issues = parse_issues(raw)
    
    print("  [2/6] Verifica integrità file di stato...")
    state_issues = audit_state_files()
    
    print("  [3/6] Controllo servizi systemd...")
    systemd_issues = audit_systemd_services()
    
    print("  [4/6] Audit nuovi moduli hunting...")
    module_issues = audit_new_modules()
    
    print("  [5/6] Test endpoint API...")
    api_issues = audit_api_endpoints()
    
    print("  [6/6] Verifica variabili d'ambiente...")
    env_issues = audit_environment()
    
    write_report(code_issues, state_issues, systemd_issues, module_issues, api_issues, env_issues)

if __name__ == "__main__":
    run_audit()
