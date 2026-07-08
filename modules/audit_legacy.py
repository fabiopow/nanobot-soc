# Audit System v3.0 - Code Quality Analyzer
# Detects: unused imports, redefinitions, undefined names
# modules/audit_legacy.py
import os
import re
from datetime import datetime

# Analizziamo solo il codice attivo, ignorando backup e legacy per non sporcare il report
TARGET_PATHS = ["/opt/nanobot/nanobot.py", "/opt/nanobot/modules", "/opt/nanobot/web", "/opt/nanobot/scripts", "/opt/nanobot/tests"]
REPORT_DIR = "/opt/nanobot/audit_system"
REPORT_FILE = os.path.join(REPORT_DIR, "legacy_report.txt")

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

def write_report(issues):
    """Scrive il report finale strutturato per priorità operativa."""
    with open(REPORT_FILE, "w") as f:
        f.write("===================================================\n")
        f.write("      NANOBOT CORE CODE AUDIT REPORT (v3.0)\n")
        f.write(f"      Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("===================================================\n\n")

        # Calcolo sommario rapido
        f.write("=== EXECUTIVE SUMMARY ===\n")
        total_issues = 0
        for category, items in issues.items():
            f.write(f"  [-] {category}: {len(items)}\n")
            total_issues += len(items)
        f.write(f"\n[!] Anomalie Totali Rilevate nel Core: {total_issues}\n")
        f.write("===================================================\n\n")

        # Dettaglio categorie
        for category, items in issues.items():
            if items: # Mostra la sezione solo se ci sono problemi effettivi
                f.write(f"\n--- {category.upper()} ---\n")
                for item in items:
                    f.write(f"  {item}\n")

    print(f"[AUDIT] Completato. Report strutturato generato in: {REPORT_FILE}")

def run_audit():
    print("[AUDIT] Avvio scansione mirata sul core di Nanobot...")
    raw = run_pyflakes()
    issues = parse_issues(raw)
    write_report(issues)

if __name__ == "__main__":
    run_audit()
