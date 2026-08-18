# Audit System v5.0 - NANOBOT FULL PROJECT AUDIT
# Analyzes: Code quality, Security, Database, API, Docker, Systemd, Performance
# modules/audit_legacy.py

import os
import re
import ast
import json
import sqlite3
import subprocess
from pathlib import Path
from datetime import datetime
from collections import defaultdict

PROJECT_ROOT = Path("/opt/nanobot")
REPORT_DIR = PROJECT_ROOT / "audit_system"
REPORT_FILE = REPORT_DIR / "legacy_report.txt"

REPORT_DIR.mkdir(exist_ok=True)


# Tabelle legacy/opzionali da non segnalare come issues
NON_CRITICAL_TABLES = [
    "brand_database",    # Legacy - ora usa brand_database.db separato
    "ml_models",         # Può essere vuota al primo avvio
    "baseline",          # Si popola solo con traffico DNS reale (baseline.db/ip_stats è la principale)
]

class FullAuditor:
    def __init__(self):
        self.issues = defaultdict(list)
        self.stats = {
            'py_files': 0,
            'lines_of_code': 0,
            'modules': 0,
            'api_endpoints': 0,
            'dashboard_pages': 0,
            'db_tables': 0,
            'docker_containers': 0,
        }
    
    def run_audit(self):
        """Esegui audit completo"""
        print("[AUDIT] Avvio scansione completa progetto NANOBOT...")
        
        # 1. Struttura progetto
        print("  [1/10] Analisi struttura progetto...")
        self.audit_project_structure()
        
        # 2. Code quality (pyflakes + AST)
        print("  [2/10] Analisi qualità codice...")
        self.audit_code_quality()
        
        # 3. Sicurezza
        print("  [3/10] Analisi sicurezza...")
        self.audit_security()
        
        # 4. Moduli Python
        print("  [4/10] Analisi moduli...")
        self.audit_modules()
        
        # 5. API endpoints
        print("  [5/10] Analisi API endpoints...")
        self.audit_api_endpoints()
        
        # 6. Database
        print("  [6/10] Analisi database...")
        self.audit_databases()
        
        # 7. Docker
        print("  [7/10] Analisi Docker...")
        self.audit_docker()
        
        # 8. Systemd
        print("  [8/10] Analisi systemd services...")
        self.audit_systemd()
        
        # 9. State files
        print("  [9/10] Analisi file di stato...")
        self.audit_state_files()
        
        # 10. Performance
        print("  [10/10] Analisi performance...")
        self.audit_performance()
        
        # Genera report
        self.generate_report()
    
    def audit_project_structure(self):
        """Verifica struttura progetto"""
        critical_dirs = ['modules', 'web', 'web/templates', 'data', 'config']
        
        for d in critical_dirs:
            path = PROJECT_ROOT / d
            if not path.exists():
                self.issues['structure'].append(f"❌ Directory mancante: {d}")
        
        # Conta file
        py_files = list(PROJECT_ROOT.rglob("*.py"))
        py_files = [f for f in py_files if '__pycache__' not in str(f) and '.git' not in str(f)]
        
        html_files = list((PROJECT_ROOT / 'web' / 'templates').glob("*.html"))
        
        self.stats['py_files'] = len(py_files)
        self.stats['lines_of_code'] = sum(len(f.read_text().splitlines()) for f in py_files)
        self.stats['dashboard_pages'] = len(html_files)
    
    def audit_code_quality(self):
        """Analisi qualità codice con pyflakes + AST"""
        # Pyflakes
        target_paths = [
            str(PROJECT_ROOT / "nanobot.py"),
            str(PROJECT_ROOT / "modules"),
            str(PROJECT_ROOT / "web"),
        ]
        
        raw_output = ""
        for target in target_paths:
            if os.path.exists(target):
                result = subprocess.run(
                    ["pyflakes3", target],
                    capture_output=True, text=True, timeout=30
                )
                raw_output += result.stdout
        
        # Parse pyflakes output
        for line in raw_output.splitlines():
            if "undefined name" in line:
                self.issues['code_critical'].append(line)
            elif "imported but unused" in line:
                self.issues['code_warning'].append(line)
            elif "redefinition" in line:
                self.issues['code_warning'].append(line)
        
        # AST analysis per file grandi
        py_files = [f for f in PROJECT_ROOT.rglob("*.py") 
                   if '__pycache__' not in str(f) and '.git' not in str(f)]
        
        for py_file in py_files:
            try:
                lines = len(py_file.read_text().splitlines())
                if lines > 2000:
                    self.issues['code_quality'].append(
                        f"⚠️ File troppo grande: {py_file.relative_to(PROJECT_ROOT)} ({lines} righe)"
                    )
            except:
                pass
    
    def audit_security(self):
        """Analisi sicurezza"""
        # Check secrets.env
        env_file = PROJECT_ROOT / 'config' / 'secrets.env'
        if env_file.exists():
            stat = env_file.stat()
            if stat.st_mode & 0o077:  # World readable
                self.issues['security'].append("🔴 secrets.env ha permessi troppo aperti")
        
        # Check hardcoded secrets
        py_files = [f for f in PROJECT_ROOT.rglob("*.py") 
                   if '__pycache__' not in str(f) and '.git' not in str(f)]
        
        secret_patterns = ['password\s*=\s*["\']', 'secret\s*=\s*["\']', 
                          'token\s*=\s*["\']', 'api_key\s*=\s*["\']']
        
        for py_file in py_files[:50]:  # Limit to first 50 files
            try:
                content = py_file.read_text()
                for pattern in secret_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        if 'os.environ' not in content and 'getenv' not in content:
                            self.issues['security'].append(
                                f"🔴 Possibile hardcoded secret: {py_file.name}"
                            )
                            break
            except:
                pass
    
    def audit_modules(self):
        """Analisi moduli Python"""
        modules_dir = PROJECT_ROOT / 'modules'
        if not modules_dir.exists():
            return
        
        module_files = list(modules_dir.glob('*.py'))
        self.stats['modules'] = len(module_files)
        
        # Verifica sintassi
        for module_file in module_files:
            result = subprocess.run(
                ["python3", "-m", "py_compile", str(module_file)],
                capture_output=True, text=True
            )
            if result.returncode != 0:
                self.issues['modules'].append(
                    f"❌ Errore sintassi: {module_file.name}"
                )
        
        # Check moduli non importati (dead code)
        for module_file in module_files[:20]:  # Limit check
            module_name = module_file.stem
            if module_name in ['__init__', 'audit_legacy']:
                continue
            
            # Cerca import del modulo
            found = False
            for py_file in PROJECT_ROOT.rglob('*.py'):
                if '__pycache__' in str(py_file) or py_file == module_file:
                    continue
                try:
                    content = py_file.read_text()
                    if f'from modules.{module_name}' in content or f'import modules.{module_name}' in content:
                        found = True
                        break
                except:
                    pass
            
            if not found:
                self.issues['dead_code'].append(
                    f"💀 Modulo non importato: {module_name}.py"
                )
    
    def audit_api_endpoints(self):
        """Analisi API endpoints"""
        routes_files = list((PROJECT_ROOT / 'web').glob('*_routes.py'))
        
        endpoints = []
        for routes_file in routes_files:
            try:
                content = routes_file.read_text()
                # Estrai endpoints
                endpoint_pattern = r'@router\.(get|post|put|delete)\(["\']([^"\']+)["\']'
                matches = re.findall(endpoint_pattern, content)
                endpoints.extend([f"{m[0].upper()} {m[1]}" for m in matches])
            except:
                pass
        
        self.stats['api_endpoints'] = len(endpoints)
        
        # Check endpoints senza auth (verifica presenza auth check nel codice)
        sensitive_patterns = ['/admin', '/config', '/secrets', '/delete']
        
        for routes_file in routes_files:
            try:
                file_content = routes_file.read_text()
                
                for endpoint in endpoints:
                    endpoint_path = endpoint.split()[-1] if ' ' in endpoint else endpoint
                    
                    for pattern in sensitive_patterns:
                        if pattern in endpoint_path.lower():
                            # Cerca se l'endpoint ha auth check nel file
                            has_auth = (
                                'X-Admin-Token' in file_content or
                                'admin_token' in file_content or
                                'auth' in endpoint_path.lower()
                            )
                            
                            if not has_auth:
                                self.issues['security'].append(
                                    f"🔴 Endpoint sensibile senza auth: {endpoint}"
                                )
                            break
            except:
                pass
    
    def audit_databases(self):
        """Analisi database SQLite"""
        db_files = list((PROJECT_ROOT / 'data').glob('*.db'))
        
        for db_file in db_files:
            try:
                conn = sqlite3.connect(db_file)
                cursor = conn.cursor()
                
                # Lista tabelle
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = cursor.fetchall()
                self.stats['db_tables'] += len(tables)
                
                # Check tabelle vuote
                for table in tables:
                    table_name = table[0]
                    try:
                        cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
                        count = cursor.fetchone()[0]
                        
                        if count == 0 and table_name not in NON_CRITICAL_TABLES:
                            self.issues['database'].append(
                                f"⚠️ Tabella vuota: {db_file.name}/{table_name}"
                            )
                    except:
                        pass
                
                conn.close()
            except Exception as e:
                self.issues['database'].append(f"❌ Errore DB {db_file.name}: {e}")
    
    def audit_docker(self):
        """Analisi Docker containers"""
        try:
            result = subprocess.run(
                ['docker', 'ps', '--format', '{{.Names}}:{{.Status}}'],
                capture_output=True, text=True, timeout=10
            )
            
            containers = result.stdout.strip().split('\n')
            containers = [c for c in containers if c]
            self.stats['docker_containers'] = len(containers)
            
            # Check unhealthy
            unhealthy = [c for c in containers if 'unhealthy' in c.lower()]
            for c in unhealthy:
                self.issues['docker'].append(f"🔴 Container unhealthy: {c}")
            
            # Check docker-compose.yml
            compose_file = PROJECT_ROOT / 'docker-compose.yml'
            if not compose_file.exists():
                self.issues['docker'].append("❌ docker-compose.yml mancante")
                
        except Exception as e:
            self.issues['docker'].append(f"⚠️ Errore Docker: {e}")
    
    def audit_systemd(self):
        """Analisi systemd services"""
        service_files = list(Path('/etc/systemd/system').glob('nanobot*.service'))
        timer_files = list(Path('/etc/systemd/system').glob('nanobot*.timer'))
        
        for service_file in service_files:
            service_name = service_file.stem
            
            try:
                # nanobot-dashboard è obsoleto (usa Docker)
                if service_name == 'nanobot-dashboard':
                    result = subprocess.run(
                        ['systemctl', 'is-enabled', service_name],
                        capture_output=True, text=True, timeout=5
                    )
                    if result.stdout.strip() == 'enabled':
                        self.issues['systemd'].append(
                            f"⚠️ {service_name} dovrebbe essere disabilitato (usa Docker)"
                        )
                    continue
                
                # Altri servizi
                result = subprocess.run(
                    ['systemctl', 'is-active', service_name],
                    capture_output=True, text=True, timeout=5
                )
                active = result.stdout.strip()
                
                if active not in ['active', 'inactive']:
                    self.issues['systemd'].append(
                        f"⚠️ {service_name} stato anomalo: {active}"
                    )
            except Exception as e:
                self.issues['systemd'].append(f"⚠️ Errore check {service_name}: {e}")
        
        # Check timers
        for timer_file in timer_files:
            timer_name = timer_file.stem
            try:
                result = subprocess.run(
                    ['systemctl', 'is-active', timer_name],
                    capture_output=True, text=True, timeout=5
                )
                status = result.stdout.strip()
                # Timer validi: active (in esecuzione), waiting (in attesa trigger), inactive (tra esecuzioni)
                if status not in ['active', 'waiting', 'inactive']:
                    self.issues['systemd'].append(
                        f"⚠️ Timer non attivo: {timer_name} (stato: {status})"
                    )
            except:
                pass
    
    def audit_state_files(self):
        """Verifica file di stato JSON"""
        state_files = {
            "auto_hunt_state": PROJECT_ROOT / "data" / "auto_hunt_state.json",
            "threat_actor_memory": PROJECT_ROOT / "data" / "threat_actor_memory.json",
            "threat_campaigns": PROJECT_ROOT / "data" / "threat_campaigns.json",
        }
        
        for name, path in state_files.items():
            if path.exists():
                try:
                    with open(path) as f:
                        data = json.load(f)
                    
                    # Check size
                    size_kb = path.stat().st_size / 1024
                    if size_kb > 1024:  # > 1MB
                        self.issues['state_files'].append(
                            f"⚠️ {name} troppo grande: {size_kb:.1f} KB"
                        )
                except json.JSONDecodeError:
                    self.issues['state_files'].append(f"❌ {name} JSON corrotto")
                except Exception as e:
                    self.issues['state_files'].append(f"❌ {name} errore: {e}")
    
    def audit_performance(self):
        """Analisi performance"""
        # Check log files
        log_files = list(PROJECT_ROOT.rglob('*.log'))
        for log_file in log_files:
            try:
                size_mb = log_file.stat().st_size / (1024 * 1024)
                if size_mb > 100:
                    self.issues['performance'].append(
                        f"⚠️ Log troppo grande: {log_file.name} ({size_mb:.1f} MB)"
                    )
            except:
                pass
        
        # Check DB size
        db_files = list((PROJECT_ROOT / 'data').glob('*.db'))
        for db_file in db_files:
            try:
                size_mb = db_file.stat().st_size / (1024 * 1024)
                if size_mb > 500:
                    self.issues['performance'].append(
                        f"⚠️ Database troppo grande: {db_file.name} ({size_mb:.1f} MB)"
                    )
            except:
                pass
    
    def generate_report(self):
        """Genera report finale"""
        total_issues = sum(len(issues) for issues in self.issues.values())
        
        with open(REPORT_FILE, 'w') as f:
            f.write("=" * 70 + "\n")
            f.write("      NANOBOT COMPREHENSIVE AUDIT REPORT (v5.0)\n")
            f.write(f"      Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 70 + "\n\n")
            
            # Statistics
            f.write("=== PROJECT STATISTICS ===\n")
            f.write(f"  Python Files: {self.stats['py_files']}\n")
            f.write(f"  Lines of Code: {self.stats['lines_of_code']:,}\n")
            f.write(f"  Modules: {self.stats['modules']}\n")
            f.write(f"  API Endpoints: {self.stats['api_endpoints']}\n")
            f.write(f"  Dashboard Pages: {self.stats['dashboard_pages']}\n")
            f.write(f"  Database Tables: {self.stats['db_tables']}\n")
            f.write(f"  Docker Containers: {self.stats['docker_containers']}\n")
            f.write("\n")
            
            # Executive Summary
            f.write("=== EXECUTIVE SUMMARY ===\n\n")
            
            categories = [
                ('code_critical', '❌ CRITICAL CODE ISSUES'),
                ('security', '🔴 SECURITY ISSUES'),
                ('code_warning', '⚠️ CODE WARNINGS'),
                ('code_quality', '📝 CODE QUALITY'),
                ('modules', '📦 MODULE ISSUES'),
                ('dead_code', '💀 DEAD CODE'),
                ('database', '💾 DATABASE ISSUES'),
                ('docker', '🐳 DOCKER ISSUES'),
                ('systemd', '⚙️ SYSTEMD ISSUES'),
                ('state_files', '📄 STATE FILE ISSUES'),
                ('performance', '⚡ PERFORMANCE ISSUES'),
                ('structure', '🏗️ STRUCTURE ISSUES'),
            ]
            
            for category, label in categories:
                count = len(self.issues[category])
                symbol = '✓' if count == 0 else '!'
                f.write(f"  [{symbol}] {label}: {count}\n")
            
            f.write(f"\n[!] TOTAL ISSUES: {total_issues}\n")
            f.write("=" * 70 + "\n\n")
            
            # Details
            if total_issues > 0:
                f.write("=== ISSUES DETAILS ===\n\n")
                
                for category, label in categories:
                    issues = self.issues[category]
                    if issues:
                        f.write(f"--- {label} ({len(issues)}) ---\n")
                        for issue in issues[:20]:  # Max 20 per category
                            f.write(f"  {issue}\n")
                        if len(issues) > 20:
                            f.write(f"  ... and {len(issues) - 20} more\n")
                        f.write("\n")
        
        print(f"[AUDIT] Completato. Report: {REPORT_FILE}")
        print(f"[AUDIT] Total issues: {total_issues}")


def run_audit():
    """Entry point chiamata dal dispatcher /audith"""
    auditor = FullAuditor()
    auditor.run_audit()


if __name__ == "__main__":
    run_audit()
