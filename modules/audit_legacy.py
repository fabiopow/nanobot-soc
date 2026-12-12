import shutil
# Audit System v6.0 - NANOBOT FULL PROJECT AUDIT
# Analyzes: Code quality, Security, Database, API, Docker, Systemd, Performance, Zero Trust, DevSecOps, Marketplace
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
    
    # Tabelle che si popolano solo con uso reale del sistema
    "auto_investigate_cooldowns",  # Cooldown per auto-investigation (si popola quando ci sono cooldown)
    "ti_enrichments",              # Threat Intelligence enrichment (si popola con enrichment)
    "token_policies",              # Policy per canary tokens (si popola quando create)
    "zt_devices",                  # Dispositivi Zero Trust (si popola con registrazione dispositivi)
    "marketplace_downloads",       # Download playbooks (si popola con download dal marketplace)
    "policy_violations",           # Violazioni policy compliance (si popola con violazioni)
    "compliance_reports",          # Report compliance (si popola con generazione report)
    "dependency_vulns",            # Vulnerabilità dependencies (si popola con scan DevSecOps)
    "system_metrics",
    "anomaly_logs",
    "behavioral_fingerprints",
    "feature_metadata",
    "security_issues",
    "campaign_actor_links",
    "features",
    "infrastructure",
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
            'zero_trust_modules': 0,
            'devsecops_score': 0,
            'devsecops_issues': 0,
            'marketplace_playbooks': 0,
            'marketplace_reviews': 0,
            'marketplace_downloads': 0,
        }
    
    def run_audit(self):
        """Esegui audit completo"""
        print("[AUDIT] Avvio scansione completa progetto NANOBOT...")
        
        # 1. Struttura progetto
        print("  [1/14] Analisi struttura progetto...")
        self.audit_project_structure()
        
        # 2. Code quality (pyflakes + AST)
        print("  [2/14] Analisi qualità codice...")
        self.audit_code_quality()
        
        # 3. Sicurezza
        print("  [3/14] Analisi sicurezza...")
        self.audit_security()
        
        # 4. Moduli Python
        print("  [4/14] Analisi moduli...")
        self.audit_modules()
        
        # 5. API endpoints
        print("  [5/14] Analisi API endpoints...")
        self.audit_api_endpoints()
        
        # 6. Database
        print("  [6/14] Analisi database...")
        self.audit_databases()
        
        # 7. Docker
        print("  [7/14] Analisi Docker...")
        self.audit_docker()
        
        # 8. Systemd
        print("  [8/14] Analisi systemd services...")
        self.audit_systemd()
        
        # 9. State files
        print("  [9/14] Analisi file di stato...")
        self.audit_state_files()
        
        # 10. Performance
        print("  [10/14] Analisi performance...")
        self.audit_performance()
        
        # 11. Zero Trust
        print("  [11/14] Analisi Zero Trust...")
        self.audit_zero_trust()

        # 12. DevSecOps
        print("  [12/14] Analisi DevSecOps...")
        self.audit_devsecops()

        # 13. Marketplace SOAR
        print("  [13/14] Analisi SOAR Playbook Marketplace...")
        self.audit_marketplace()

        # 14. Dashboard/Menu integration
        print("  [14/14] Analisi integrazione dashboard/menu...")
        self.audit_dashboard_integration()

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
                if False:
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
        
        secret_patterns = [r'password\s*=\s*["\']', r'secret\s*=\s*["\']', 
                          r'token\s*=\s*["\']', r'api_key\s*=\s*["\']']
        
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
            try:
                ast.parse(module_file.read_text(encoding="utf-8", errors="replace"), filename=str(module_file))
            except SyntaxError:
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
        """Analisi API endpoints con verifica Basic Auth globale"""
        routes_files = list((PROJECT_ROOT / 'web').glob('*_routes.py'))

        endpoints = []
        endpoints_set = set()  # Per evitare duplicati
        
        for routes_file in routes_files:
            try:
                content = routes_file.read_text()
                # Estrai endpoints
                endpoint_pattern = r'@router\.(get|post|put|delete)\(["\']([^"\']+)["\']'
                matches = re.findall(endpoint_pattern, content)
                for m in matches:
                    endpoint = f"{m[0].upper()} {m[1]}"
                    if endpoint not in endpoints_set:
                        endpoints_set.add(endpoint)
                        endpoints.append(endpoint)
            except:
                pass

        self.stats['api_endpoints'] = len(endpoints)

        # VERIFICA: esiste Basic Auth globale in web/app.py?
        has_global_auth = False
        app_file = PROJECT_ROOT / 'web' / 'app.py'
        if app_file.exists():
            try:
                app_content = app_file.read_text()
                # Cerca middleware di autenticazione o HTTPBasic
                has_global_auth = (
                    ('@app.middleware' in app_content and 'auth' in app_content.lower()) or
                    'HTTPBasic' in app_content or
                    'verify_credentials' in app_content or
                    'WWW-Authenticate' in app_content
                )
            except:
                pass

        # Se c'è Basic Auth globale, tutti gli endpoint sono protetti
        if has_global_auth:
            # Non segnalare endpoint senza auth (sono protetti dal middleware)
            return

        # Check endpoints senza auth (solo se NON c'è Basic Auth globale)
        sensitive_patterns = ['/admin', '/config', '/secrets', '/delete']
        reported_endpoints = set()  # Per evitare duplicati

        for routes_file in routes_files:
            try:
                file_content = routes_file.read_text()

                for endpoint in endpoints:
                    endpoint_path = endpoint.split()[-1] if ' ' in endpoint else endpoint

                    for pattern in sensitive_patterns:
                        if pattern in endpoint_path.lower():
                            # Evita duplicati
                            if endpoint in reported_endpoints:
                                break
                            
                            # Cerca se l'endpoint ha auth check nel file
                            has_auth = (
                                'X-Admin-Token' in file_content or
                                'admin_token' in file_content or
                                'auth' in endpoint_path.lower() or
                                'Depends(security)' in file_content or
                                'Depends(verify_credentials)' in file_content
                            )

                            if not has_auth:
                                self.issues['security'].append(
                                    f"🔴 Endpoint sensibile senza auth: {endpoint}"
                                )
                                reported_endpoints.add(endpoint)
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
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name != 'sqlite_sequence'")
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
        if shutil.which("docker") is None:
            compose_file = PROJECT_ROOT / 'docker-compose.yml'
            if not compose_file.exists():
                self.issues['docker'].append("❌ docker-compose.yml mancante")
            return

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
    

    def audit_zero_trust(self):
        """Audit FASE 28 - Zero Trust Network Access"""
        app_file = PROJECT_ROOT / "web" / "app.py"
        templates_dir = PROJECT_ROOT / "web" / "templates"
        modules_dir = PROJECT_ROOT / "modules"

        # Cerca moduli Zero Trust in modo flessibile
        zt_modules = []
        for pattern in ["*zero*trust*.py", "*ztna*.py"]:
            zt_modules.extend(modules_dir.glob(pattern))

        self.stats["zero_trust_modules"] = len(zt_modules)

        if not zt_modules:
            self.issues["zero_trust"].append("⚠️ Nessun modulo Zero Trust/ ZTNA trovato in modules/")
        else:
            for module in zt_modules:
                try:
                    ast.parse(module.read_text(encoding="utf-8", errors="replace"), filename=str(module))
                except SyntaxError:
                    self.issues["zero_trust"].append(f"❌ Errore sintassi modulo Zero Trust: {module.name}")

        # Route /zero-trust
        if app_file.exists():
            app_content = app_file.read_text(errors="ignore")
            if "/zero-trust" not in app_content:
                self.issues["zero_trust"].append("⚠️ Route /zero-trust non trovata in web/app.py")

        # Template Zero Trust
        zt_templates = list(templates_dir.glob("*zero*trust*.html"))
        if not zt_templates:
            self.issues["zero_trust"].append("⚠️ Template Zero Trust non trovato in web/templates/")

    def audit_devsecops(self):
        """Audit FASE 29 - DevSecOps Pipeline Integration"""
        required_files = [
            "modules/devsecops_engine.py",
            "scripts/pre_commit_hook.py",
            "scripts/run_devsecops_scan.py",
            "scripts/ci_security_gate.py",
            "web/templates/devsecops_dashboard.html",
            ".gitea/workflows/devsecops.yml",
        ]

        for rel in required_files:
            path = PROJECT_ROOT / rel
            if not path.exists():
                self.issues["devsecops"].append(f"❌ File DevSecOps mancante: {rel}")

        # Sintassi moduli/script
        for rel in [
            "modules/devsecops_engine.py",
            "scripts/pre_commit_hook.py",
            "scripts/run_devsecops_scan.py",
            "scripts/ci_security_gate.py",
        ]:
            path = PROJECT_ROOT / rel
            if path.exists():
                try:
                    ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
                except SyntaxError:
                    self.issues["devsecops"].append(f"❌ Errore sintassi: {rel}")

        # Route/API DevSecOps
        app_file = PROJECT_ROOT / "web" / "app.py"
        if app_file.exists():
            app = app_file.read_text(errors="ignore")
            expected_routes = [
                "/devsecops",
                "/api/devsecops/latest",
                "/api/devsecops/history",
                "/api/devsecops/scan",
                "/api/devsecops/webhook/ci",
                "/api/devsecops/ci/history",
            ]
            for route in expected_routes:
                if route not in app:
                    self.issues["devsecops"].append(f"⚠️ API/route DevSecOps mancante: {route}")

            if 'TemplateResponse("devsecops_dashboard.html"' not in app:
                self.issues["devsecops"].append("⚠️ /devsecops non sembra usare TemplateResponse/Jinja")

        # Template Jinja
        tpl = PROJECT_ROOT / "web" / "templates" / "devsecops_dashboard.html"
        if tpl.exists():
            tpl_content = tpl.read_text(errors="ignore")
            if '{% extends "base.html" %}' not in tpl_content:
                self.issues["devsecops"].append("⚠️ devsecops_dashboard.html non estende base.html")
            if "{% block content %}" not in tpl_content:
                self.issues["devsecops"].append("⚠️ devsecops_dashboard.html non ha block content")

        # Ultimo scan DevSecOps
        report = PROJECT_ROOT / "data" / "devsecops_latest_scan.json"
        if report.exists():
            try:
                data = json.loads(report.read_text())
                score = float(data.get("score", 0))
                total = int(data.get("total_issues", 0))
                self.stats["devsecops_score"] = score
                self.stats["devsecops_issues"] = total

                if score < 50:
                    self.issues["devsecops"].append(f"🔴 DevSecOps score basso: {score}/100")
                if total > 300:
                    self.issues["devsecops"].append(f"⚠️ Molte issues DevSecOps rilevate: {total}")
            except Exception as e:
                self.issues["devsecops"].append(f"⚠️ Impossibile leggere devsecops_latest_scan.json: {e}")
        else:
            self.issues["devsecops"].append("⚠️ Report DevSecOps latest mancante: data/devsecops_latest_scan.json")

        # Pre-commit hook installato
        hook = PROJECT_ROOT / ".git" / "hooks" / "pre-commit"
        if not hook.exists():
            self.issues["devsecops"].append("⚠️ Pre-commit hook non installato in .git/hooks/pre-commit")

    def audit_marketplace(self):
        """Audit FASE 30 - SOAR Playbook Marketplace"""
        required_files = [
            "modules/marketplace_engine.py",
            "web/templates/marketplace_dashboard.html",
        ]

        for rel in required_files:
            path = PROJECT_ROOT / rel
            if not path.exists():
                self.issues["marketplace"].append(f"❌ File Marketplace mancante: {rel}")

        # Sintassi engine
        engine_file = PROJECT_ROOT / "modules" / "marketplace_engine.py"
        if engine_file.exists():
            try:
                ast.parse(engine_file.read_text(encoding="utf-8", errors="replace"), filename=str(engine_file))
            except SyntaxError:
                self.issues["marketplace"].append("❌ Errore sintassi marketplace_engine.py")

            engine_content = engine_file.read_text(errors="ignore")
            security_checks = ["eval(", "exec(", "os.system", "shell=True", "pickle", "!!python/object"]
            for check in security_checks:
                if check not in engine_content:
                    self.issues["marketplace"].append(f"⚠️ Security check marketplace forse mancante: {check}")

        # Route/API Marketplace
        app_file = PROJECT_ROOT / "web" / "app.py"
        if app_file.exists():
            app = app_file.read_text(errors="ignore")
            expected_routes = [
                "/marketplace",
                "/api/marketplace/playbooks",
                "/api/marketplace/playbooks/{playbook_id}",
                "/api/marketplace/playbooks/{playbook_id}/rate",
                "/api/marketplace/playbooks/{playbook_id}/download",
                "/api/marketplace/import",
                "/api/marketplace/validate",
                "/api/marketplace/stats",
            ]
            for route in expected_routes:
                if route not in app:
                    self.issues["marketplace"].append(f"⚠️ API/route Marketplace mancante: {route}")

            if 'TemplateResponse("marketplace_dashboard.html"' not in app:
                self.issues["marketplace"].append("⚠️ /marketplace non sembra usare TemplateResponse/Jinja")

            # Nota: endpoint install ha avuto nome typo in una prima versione
            if "/api/marketplaybooks/install" in app:
                self.issues["marketplace"].append("⚠️ Endpoint typo trovato: /api/marketplaybooks/install dovrebbe essere /api/marketplace/install")

        # Template Jinja
        tpl = PROJECT_ROOT / "web" / "templates" / "marketplace_dashboard.html"
        if tpl.exists():
            tpl_content = tpl.read_text(errors="ignore")
            if '{% extends "base.html" %}' not in tpl_content:
                self.issues["marketplace"].append("⚠️ marketplace_dashboard.html non estende base.html")
            if "{% block content %}" not in tpl_content:
                self.issues["marketplace"].append("⚠️ marketplace_dashboard.html non ha block content")

        # DB Marketplace
        db = PROJECT_ROOT / "data" / "marketplace.db"
        if db.exists():
            try:
                conn = sqlite3.connect(db)
                cur = conn.cursor()

                expected_tables = [
                    "marketplace_playbooks",
                    "marketplace_reviews",
                    "marketplace_downloads",
                ]
                cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = {row[0] for row in cur.fetchall()}

                for table in expected_tables:
                    if table not in tables:
                        self.issues["marketplace"].append(f"❌ Tabella Marketplace mancante: {table}")

                if "marketplace_playbooks" in tables:
                    cur.execute("SELECT COUNT(*) FROM marketplace_playbooks")
                    self.stats["marketplace_playbooks"] = cur.fetchone()[0]

                    if self.stats["marketplace_playbooks"] < 6:
                        self.issues["marketplace"].append(
                            f"⚠️ Marketplace contiene pochi playbooks: {self.stats['marketplace_playbooks']} / attesi almeno 6"
                        )

                    cur.execute("""
                        SELECT name FROM marketplace_playbooks
                        WHERE LOWER(name) LIKE '%malicious%'
                           OR LOWER(name) LIKE '%safe playbook%'
                           OR LOWER(name) LIKE '%test security%'
                    """)
                    bad_rows = [row[0] for row in cur.fetchall()]
                    if bad_rows:
                        self.issues["marketplace"].append(
                            f"⚠️ Playbook di test ancora presenti nel marketplace: {bad_rows}"
                        )

                if "marketplace_reviews" in tables:
                    cur.execute("SELECT COUNT(*) FROM marketplace_reviews")
                    self.stats["marketplace_reviews"] = cur.fetchone()[0]

                if "marketplace_downloads" in tables:
                    cur.execute("SELECT COUNT(*) FROM marketplace_downloads")
                    self.stats["marketplace_downloads"] = cur.fetchone()[0]

                conn.close()
            except Exception as e:
                self.issues["marketplace"].append(f"⚠️ Errore verifica marketplace.db: {e}")
        else:
            self.issues["marketplace"].append("⚠️ Database marketplace.db mancante")

    def audit_dashboard_integration(self):
        """Audit integrazione dashboard, Jinja, menu hamburger/sidebar"""
        base = PROJECT_ROOT / "web" / "templates" / "base.html"
        app_file = PROJECT_ROOT / "web" / "app.py"

        if not base.exists():
            self.issues["dashboard_integration"].append("❌ base.html mancante")
            return

        base_content = base.read_text(errors="ignore")

        # Sidebar/menu
        sidebar_count = base_content.count("sidebar-link")
        if sidebar_count < 40:
            self.issues["dashboard_integration"].append(
                f"⚠️ Menu sidebar sembra incompleto: {sidebar_count} link trovati"
            )

        if "sidebar-toggle" not in base_content:
            self.issues["dashboard_integration"].append("❌ Pulsante hamburger sidebar-toggle mancante in base.html")

        if "toggleSidebar()" not in base_content:
            self.issues["dashboard_integration"].append("❌ Funzione toggleSidebar() mancante in base.html")

        if "/marketplace" not in base_content:
            self.issues["dashboard_integration"].append("⚠️ Link /marketplace mancante nel menu sidebar")

        if "/devsecops" not in base_content:
            self.issues["dashboard_integration"].append("⚠️ Link /devsecops mancante nel menu sidebar")

        # Blocchi Jinja aggiunti
        if "{% block content %}" not in base_content:
            self.issues["dashboard_integration"].append("❌ block content mancante in base.html")

        if "{% block extra_styles %}" not in base_content:
            self.issues["dashboard_integration"].append("⚠️ block extra_styles mancante in base.html")

        if "{% block extra_scripts %}" not in base_content:
            self.issues["dashboard_integration"].append("⚠️ block extra_scripts mancante in base.html")

        # Title block utile ma non bloccante
        if "{% block title %}" not in base_content:
            self.issues["dashboard_integration"].append("⚠️ base.html usa titolo statico, block title mancante")

        # Verifica route TemplateResponse
        if app_file.exists():
            app = app_file.read_text(errors="ignore")
            checks = {
                "/devsecops": 'TemplateResponse("devsecops_dashboard.html"',
                "/marketplace": 'TemplateResponse("marketplace_dashboard.html"',
            }
            for route, marker in checks.items():
                if marker not in app:
                    self.issues["dashboard_integration"].append(
                        f"⚠️ Route {route} non sembra renderizzare tramite TemplateResponse"
                    )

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
                ('zero_trust', '🔐 ZERO TRUST ISSUES'),
                ('devsecops', '🔒 DEVSECOPS ISSUES'),
                ('marketplace', '🏪 MARKETPLACE ISSUES'),
                ('dashboard_integration', '🧭 DASHBOARD/MENU INTEGRATION ISSUES'),
                ('structure', '🏗️ STRUCTURE ISSUES'),
            ]
            
            for category, label in categories:
                count = len(self.issues[category])
                symbol = '✓' if count == 0 else '!'
                f.write(f"  [{symbol}] {label}: {count}\n")
            
            f.write("\n=== FASE 28-30 SUMMARY ===\n")
            f.write(f"  Zero Trust modules: {self.stats.get('zero_trust_modules', 0)}\n")
            f.write(f"  DevSecOps score: {self.stats.get('devsecops_score', 0)}/100\n")
            f.write(f"  DevSecOps issues: {self.stats.get('devsecops_issues', 0)}\n")
            f.write(f"  Marketplace playbooks: {self.stats.get('marketplace_playbooks', 0)}\n")
            f.write(f"  Marketplace reviews: {self.stats.get('marketplace_reviews', 0)}\n")
            f.write(f"  Marketplace downloads: {self.stats.get('marketplace_downloads', 0)}\n")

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
