"""
DevSecOps Engine - FASE 29 (Step 1)

Engine per security scanning pipeline:
- SAST (Static Application Security Testing)
- Dependency vulnerability scanning
- Secrets detection avanzato
- Docker security scanning
- Security score calcolato

Estende audit_legacy.py con check DevSecOps specifici.

Database: SQLite /opt/nanobot/data/devsecops.db
"""

import sqlite3
import json
import logging
import re
import subprocess
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger("devsecops_engine")

DB_PATH = "/opt/nanobot/data/devsecops.db"
PROJECT_ROOT = Path("/opt/nanobot")

# Severity levels
SEVERITY = {
    'CRITICAL': 15,
    'HIGH': 10,
    'MEDIUM': 5,
    'LOW': 0.2,
    'INFO': 0
}

# Cap massimo di penalità per categoria (evita che code style issues azzerino lo score)
CATEGORY_CAPS = {
    'sast': 20,
    'secrets': 40,
    'dependency': 30,
    'docker': 20,
    'code_quality': 10
}

# Patterns per secrets detection
SECRET_PATTERNS = {
    'api_key': r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
    'password': r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']+)["\']?',
    'secret': r'(?i)(secret|secret_key)\s*[:=]\s*["\']?([^\s"\']+)["\']?',
    'token': r'(?i)(token|auth_token|access_token)\s*[:=]\s*["\']?([^\s"\']+)["\']?',
    'aws_key': r'AKIA[0-9A-Z]{16}',
    'private_key': r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
    'jwt': r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*',
    'slack_webhook': r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+',
    'github_token': r'ghp_[a-zA-Z0-9]{36}',
    'stripe_key': r'sk_(live|test)_[a-zA-Z0-9]{24,}',
}

# CVE patterns per dependency scanning
CVE_PATTERN = r'CVE-\d{4}-\d{4,}'


class DevSecOpsEngine:
    """Engine per DevSecOps pipeline security scanning"""

    def __init__(self):
        self.db_path = DB_PATH
        self._init_db()

    def _init_db(self):
        """Inizializza database con tabelle necessarie"""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Tabella security_scans (risultati scan)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                scan_target TEXT NOT NULL,
                score REAL DEFAULT 0.0,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                total_issues INTEGER DEFAULT 0,
                scan_data TEXT DEFAULT '{}',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabella security_issues (issues dettagliate)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_issues (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                file_path TEXT,
                line_number INTEGER,
                code_snippet TEXT,
                remediation TEXT,
                cve_ids TEXT DEFAULT '[]',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES security_scans(id)
            )
        """)

        # Tabella dependency_vulns (vulnerabilità dipendenze)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS dependency_vulns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                package_version TEXT,
                cve_id TEXT,
                severity TEXT,
                description TEXT,
                fixed_version TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabella security_metrics (metriche storiche)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                metric_date TEXT NOT NULL,
                avg_score REAL,
                total_scans INTEGER,
                total_issues INTEGER,
                critical_issues INTEGER,
                high_issues INTEGER,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Indici per performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_type ON security_scans(scan_type)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON security_scans(created_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_issues_severity ON security_issues(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_issues_scan ON security_issues(scan_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_deps_package ON dependency_vulns(package_name)")

        conn.commit()
        conn.close()
        logger.info("[DEVSECOPS] Database inizializzato")

    # ═══════════════════════════════════════════════════════════════
    # Full Pipeline Scan
    # ═══════════════════════════════════════════════════════════════

    def run_full_scan(self) -> Dict[str, Any]:
        """
        Esegue scansione completa DevSecOps.
        
        Returns:
            dict con risultati completi
        """
        logger.info("[DEVSECOPS] Avvio scansione completa")
        
        # Esegui tutti i check
        sast_results = self.scan_sast()
        dependency_results = self.scan_dependencies()
        secrets_results = self.scan_secrets()
        docker_results = self.scan_docker()
        
        # Calcola score totale
        all_issues = (
            sast_results.get('issues', []) +
            dependency_results.get('issues', []) +
            secrets_results.get('issues', []) +
            docker_results.get('issues', [])
        )
        
        score = self._calculate_score(all_issues)
        
        # Salva scan nel DB
        scan_id = self._save_scan(
            scan_type='full',
            scan_target='project',
            score=score,
            issues=all_issues
        )
        
        # Aggiorna metriche
        self._update_metrics()
        
        result = {
            'scan_id': scan_id,
            'score': score,
            'total_issues': len(all_issues),
            'sast': sast_results,
            'dependencies': dependency_results,
            'secrets': secrets_results,
            'docker': docker_results,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        logger.info(f"[DEVSECOPS] Scansione completata: score={score}, issues={len(all_issues)}")
        return result

    # ═══════════════════════════════════════════════════════════════
    # SAST (Static Application Security Testing)
    # ═══════════════════════════════════════════════════════════════

    def scan_sast(self) -> Dict[str, Any]:
        """Esegue SAST con pyflakes + custom checks"""
        issues = []
        
        # 1. Pyflakes (syntax + undefined)
        pyflakes_issues = self._run_pyflakes()
        issues.extend(pyflakes_issues)
        
        # 2. Custom SAST checks
        custom_issues = self._custom_sast_checks()
        issues.extend(custom_issues)
        
        return {
            'scan_type': 'sast',
            'issues': issues,
            'total': len(issues)
        }

    def _run_pyflakes(self) -> List[Dict]:
        """Esegue pyflakes e parsa output"""
        issues = []
        
        try:
            result = subprocess.run(
                ['pyflakes3', str(PROJECT_ROOT / 'modules')],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            for line in result.stdout.splitlines():
                if 'undefined name' in line:
                    issues.append(self._create_issue(
                        severity='HIGH',
                        category='sast',
                        title='Undefined name',
                        description=line,
                        file_path=self._extract_file_path(line)
                    ))
                elif 'imported but unused' in line:
                    issues.append(self._create_issue(
                        severity='LOW',
                        category='sast',
                        title='Unused import',
                        description=line,
                        file_path=self._extract_file_path(line)
                    ))
        
        except Exception as e:
            logger.error(f"[DEVSECOPS] Errore pyflakes: {e}")
        
        return issues

    def _custom_sast_checks(self) -> List[Dict]:
        """Check SAST custom (eval, exec, subprocess shell=True)"""
        issues = []
        
        dangerous_patterns = [
            (r'(?<![\'\"\\])\beval\s*\(', 'HIGH', 'Use of eval()', 'eval() può eseguire codice arbitrario'),
            (r'(?<![\'\"\\])\bexec\s*\(', 'HIGH', 'Use of exec()', 'exec() può eseguire codice arbitrario'),
            (r'subprocess\.[\w]+\([^)]*shell\s*=\s*True', 'MEDIUM', 'Subprocess with shell=True', 'shell=True è vulnerabile a command injection'),
            (r'(?<![\'\"\\])\b__import__\s*\(\s*[\"\'](?!(modules\.))', 'MEDIUM', 'Dynamic import', '__import__() può caricare moduli arbitrari'),
            (r'pickle\.loads?\s*\(', 'HIGH', 'Pickle deserialization', 'Pickle può eseguire codice arbitrario durante deserializzazione'),
        ]
        
        py_files = list(PROJECT_ROOT.rglob("*.py"))
        py_files = [f for f in py_files if '__pycache__' not in str(f) and '.git' not in str(f)]
        
        for py_file in py_files[:100]:  # Limita a 100 file
            try:
                content = py_file.read_text()
                lines = content.splitlines()
                
                for line_num, line in enumerate(lines, 1):
                    for pattern, severity, title, description in dangerous_patterns:
                        if re.search(pattern, line):
                            issues.append(self._create_issue(
                                severity=severity,
                                category='sast',
                                title=title,
                                description=description,
                                file_path=str(py_file.relative_to(PROJECT_ROOT)),
                                line_number=line_num,
                                code_snippet=line.strip()[:100]
                            ))
            
            except Exception as e:
                logger.debug(f"[DEVSECOPS] Errore lettura {py_file}: {e}")
        
        return issues

    # ═══════════════════════════════════════════════════════════════
    # Dependency Scanning
    # ═══════════════════════════════════════════════════════════════

    def scan_dependencies(self) -> Dict[str, Any]:
        """Scansione vulnerabilità dipendenze"""
        issues = []
        
        # Parse requirements.txt
        requirements_file = PROJECT_ROOT / 'requirements.txt'
        if not requirements_file.exists():
            return {'scan_type': 'dependencies', 'issues': [], 'total': 0}
        
        try:
            content = requirements_file.read_text()
            dependencies = self._parse_requirements(content)
            
            # Check per vulnerabilità note (placeholder - in futuro integrare con CVE database)
            known_vulns = self._check_known_vulnerabilities(dependencies)
            issues.extend(known_vulns)
            
            # Check per versioni outdated (placeholder)
            outdated_issues = self._check_outdated_packages(dependencies)
            issues.extend(outdated_issues)
        
        except Exception as e:
            logger.error(f"[DEVSECOPS] Errore dependency scan: {e}")
        
        return {
            'scan_type': 'dependencies',
            'issues': issues,
            'total': len(issues),
            'dependencies_count': len(dependencies) if 'dependencies' in locals() else 0
        }

    def _parse_requirements(self, content: str) -> List[Dict]:
        """Parsa requirements.txt"""
        dependencies = []
        
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            # Parse package==version
            if '==' in line:
                parts = line.split('==')
                dependencies.append({
                    'name': parts[0].strip(),
                    'version': parts[1].strip().split('#')[0].strip()
                })
            elif '>=' in line:
                parts = line.split('>=')
                dependencies.append({
                    'name': parts[0].strip(),
                    'version': parts[1].strip().split('#')[0].strip()
                })
            else:
                # Package senza versione
                dependencies.append({
                    'name': line.split('#')[0].strip(),
                    'version': 'latest'
                })
        
        return dependencies

    def _get_installed_version(self, package_name: str) -> str:
        """Recupera versione installata di un pacchetto"""
        try:
            import importlib.metadata
            return importlib.metadata.version(package_name)
        except Exception:
            return None

    def _check_known_vulnerabilities(self, dependencies: List[Dict]) -> List[Dict]:
        """Check vulnerabilità note confrontando con versioni installate"""
        issues = []

        # Database CVE noti con versioni fixate
        known_vulns = {
            'urllib3': {
                'cve': 'CVE-2023-43804',
                'severity': 'HIGH',
                'description': 'Cookie leaking vulnerability',
                'fixed_version': '2.0.7'
            },
            'requests': {
                'cve': 'CVE-2024-35195',
                'severity': 'MEDIUM',
                'description': 'Unintended leak of Proxy-Authorization header',
                'fixed_version': '2.32.0'
            },
            'cryptography': {
                'cve': 'CVE-2023-49083',
                'severity': 'HIGH',
                'description': 'NULL pointer dereference in PKCS12 parsing',
                'fixed_version': '41.0.6'
            }
        }

        for dep in dependencies:
            name = dep.get('name', '')
            if name not in known_vulns:
                continue

            vuln = known_vulns[name]
            fixed = vuln['fixed_version']

            # Recupera versione installata
            installed = self._get_installed_version(name)
            if not installed:
                continue

            # Confronta versioni
            try:
                from packaging import version as pkg_version
                if pkg_version.parse(installed) < pkg_version.parse(fixed):
                    issues.append(self._create_issue(
                        severity=vuln['severity'],
                        category='dependency',
                        title=f"Vulnerabilità in {name}",
                        description=f"{vuln['description']} (installed: {installed}, fixed: {fixed})",
                        cve_ids=[vuln['cve']],
                        remediation=f"Aggiorna a {name}>={fixed}"
                    ))
            except Exception:
                continue

        return issues



    def _check_outdated_packages(self, dependencies: List[Dict]) -> List[Dict]:
        """Check pacchetti outdated (placeholder)"""
        # Placeholder - in futuro integrare con pip list --outdated
        return []

    # ═══════════════════════════════════════════════════════════════
    # Secrets Detection
    # ═══════════════════════════════════════════════════════════════


    def _is_false_positive_secret(self, line: str) -> bool:
        """
        Rileva falsi positivi nella scansione secrets.
        Ritorna True se la riga è un falso positivo (da ignorare).
        """
        line_stripped = line.strip()
        line_lower = line.lower()
        
        # 1. Commenti
        if line_stripped.startswith('#'):
            return True
        
        # 2. Parametri di funzione (def func(token: str), def verify(...secret: str))
        if 'def ' in line and (': str' in line or ': bytes' in line or ': dict' in line or '->' in line):
            return True
        
        # 3. Chiamate a funzioni che leggono secrets (get_telegram_token(), get_wazuh_password())
        getter_patterns = ['get_', 'fetch_', 'load_', 'read_', 'os.environ', 'getenv']
        secret_words = ['token', 'secret', 'password', 'key', 'credential']
        for getter in getter_patterns:
            for secret in secret_words:
                if getter in line_lower and secret in line_lower and '(' in line:
                    return True
        
        # 4. Lettura da config/dict (config.get('token'), config['token'])
        if ('.get(' in line or '[' in line) and any(w in line_lower for w in ['token', 'secret', 'password', 'key']):
            return True
        
        # 5. Inizializzazioni a None (self.token = None)
        if '= None' in line and any(w in line_lower for w in ['token', 'secret', 'password', 'key']):
            return True
        
        # 6. Assegnazioni da JSON (r.json().get('token'))
        if '.json()' in line and '.get(' in line:
            return True
        
        # 7. Regex patterns (pattern = r'...TOKEN...')
        if 'pattern' in line_lower and ("r'" in line or 'r"' in line):
            return True
        
        # 8. Assegnazioni da parametri (self.bot_token = bot_token)
        import re as re_module
        if re_module.search(r'self\.[\w_]*(token|secret|password|key)[\w_]*\s*=\s*[a-z_]\w*\s*$', line, re_module.I):
            return True
        
        # 9. Stringhe di test/example/assert
        test_keywords = ['example', 'test', 'fake', 'dummy', 'sample', 'assertin', 'assertequal']
        if any(kw in line_lower for kw in test_keywords):
            return True
        
        # 10. Assegnazioni che chiamano funzioni (token = generator_method())
        if re_module.search(r'(token|secret|password|key)[\w_]*\s*=\s*[\w_]+\(', line, re_module.I):
            return True
        
        # 11. Stringhe di log/messaggi
        if any(kw in line for kw in ['print(', 'logger.', 'self.assertIn', 'self.assertEqual']):
            return True
        
        return False

    def scan_secrets(self) -> Dict[str, Any]:
        """Scansione segreti hardcoded"""
        issues = []
        
        py_files = list(PROJECT_ROOT.rglob("*.py"))
        py_files = [f for f in py_files if '__pycache__' not in str(f) and '.git' not in str(f)]
        
        for py_file in py_files[:100]:
            try:
                content = py_file.read_text()
                lines = content.splitlines()
                
                for line_num, line in enumerate(lines, 1):
                    for secret_type, pattern in SECRET_PATTERNS.items():
                        matches = re.finditer(pattern, line)
                        for match in matches:
                            # Skip falsi positivi usando funzione helper
                            if self._is_false_positive_secret(line):
                                continue

                            issues.append(self._create_issue(
                                severity='CRITICAL',
                                category='secrets',
                                title=f'Hardcoded {secret_type}',
                                description=f'Trovato {secret_type} hardcoded nel codice',
                                file_path=str(py_file.relative_to(PROJECT_ROOT)),
                                line_number=line_num,
                                code_snippet=line.strip()[:100],
                                remediation='Usa variabili d\'ambiente o secret manager'
                            ))
            
            except Exception as e:
                logger.debug(f"[DEVSECOPS] Errore lettura {py_file}: {e}")
        
        # Check permessi file sensibili
        sensitive_files = [
            PROJECT_ROOT / 'config' / 'secrets.env',
            PROJECT_ROOT / '.env',
        ]
        
        for file_path in sensitive_files:
            if file_path.exists():
                stat = file_path.stat()
                if stat.st_mode & 0o077:  # World readable
                    issues.append(self._create_issue(
                        severity='HIGH',
                        category='secrets',
                        title=f'Permessi file troppo aperti',
                        description=f'{file_path.name} è leggibile da tutti',
                        file_path=str(file_path.relative_to(PROJECT_ROOT)),
                        remediation='Esegui: chmod 600 ' + str(file_path)
                    ))
        
        return {
            'scan_type': 'secrets',
            'issues': issues,
            'total': len(issues)
        }

    # ═══════════════════════════════════════════════════════════════
    # Docker Security
    # ═══════════════════════════════════════════════════════════════

    def scan_docker(self) -> Dict[str, Any]:
        """Scansione sicurezza Dockerfile"""
        issues = []
        
        dockerfile = PROJECT_ROOT / 'Dockerfile'
        if not dockerfile.exists():
            return {'scan_type': 'docker', 'issues': [], 'total': 0}
        
        try:
            content = dockerfile.read_text()
            lines = content.splitlines()
            
            # Check 1: USER non-root
            has_user_instruction = any(line.strip().startswith('USER') for line in lines)
            if not has_user_instruction:
                issues.append(self._create_issue(
                    severity='HIGH',
                    category='docker',
                    title='Container eseguito come root',
                    description='Dockerfile non specifica USER non-root',
                    file_path='Dockerfile',
                    remediation='Aggiungi: USER appuser (crea utente non-root)'
                ))
            
            # Check 2: Secrets in ENV
            for line_num, line in enumerate(lines, 1):
                if line.strip().startswith('ENV'):
                    if any(keyword in line.lower() for keyword in ['password', 'secret', 'token', 'key']):
                        issues.append(self._create_issue(
                            severity='CRITICAL',
                            category='docker',
                            title='Secret in ENV variable',
                            description='Secrets non dovrebbero essere in ENV (visibili in docker inspect)',
                            file_path='Dockerfile',
                            line_number=line_num,
                            code_snippet=line.strip(),
                            remediation='Usa Docker secrets o mount file'
                        ))
            
            # Check 3: Latest tag
            for line_num, line in enumerate(lines, 1):
                if line.strip().startswith('FROM') and ':latest' in line:
                    issues.append(self._create_issue(
                        severity='MEDIUM',
                        category='docker',
                        title='Base image con tag :latest',
                        description='Usa tag specifici per riproducibilità',
                        file_path='Dockerfile',
                        line_number=line_num,
                        code_snippet=line.strip(),
                        remediation='Usa tag specifici (es. python:3.12-slim)'
                    ))
            
            # Check 4: HEALTHCHECK
            has_healthcheck = any(line.strip().startswith('HEALTHCHECK') for line in lines)
            if not has_healthcheck:
                issues.append(self._create_issue(
                    severity='LOW',
                    category='docker',
                    title='Nessun HEALTHCHECK definito',
                    description='HEALTHCHECK aiuta orchestrazione container',
                    file_path='Dockerfile',
                    remediation='Aggiungi HEALTHCHECK instruction'
                ))
        
        except Exception as e:
            logger.error(f"[DEVSECOPS] Errore Docker scan: {e}")
        
        return {
            'scan_type': 'docker',
            'issues': issues,
            'total': len(issues)
        }

    # ═══════════════════════════════════════════════════════════════
    # Helper Methods
    # ═══════════════════════════════════════════════════════════════

    def _create_issue(self, severity: str, category: str, title: str,
                     description: str = "", file_path: str = "",
                     line_number: int = None, code_snippet: str = "",
                     remediation: str = "", cve_ids: List[str] = None) -> Dict:
        """Crea issue strutturata"""
        return {
            'severity': severity,
            'category': category,
            'title': title,
            'description': description,
            'file_path': file_path,
            'line_number': line_number,
            'code_snippet': code_snippet,
            'remediation': remediation,
            'cve_ids': cve_ids or []
        }

    def _extract_file_path(self, pyflakes_line: str) -> str:
        """Estrae file path da output pyflakes"""
        # Formato: /path/to/file.py:line:col: message
        parts = pyflakes_line.split(':')
        if len(parts) >= 3:
            return parts[0].replace(str(PROJECT_ROOT) + '/', '')
        return ""

    def _calculate_score(self, issues: List[Dict]) -> float:
        """
        Calcola security score (0-100) con formula migliorata.
        
        - Pesi severity: CRITICAL=15, HIGH=10, MEDIUM=5, LOW=0.2
        - Cap per categoria: evita che issues di code style (SAST) azzerino lo score
        - Score riflette meglio la sicurezza reale
        """
        if not issues:
            return 100.0

        # Raggruppa penalità per categoria
        category_penalties = {}
        for issue in issues:
            severity = issue.get('severity', 'LOW')
            category = issue.get('category', 'unknown')
            
            penalty = SEVERITY.get(severity, 0)
            category_penalties[category] = category_penalties.get(category, 0) + penalty

        # Applica caps per categoria
        total_penalty = 0
        for category, penalty in category_penalties.items():
            cap = CATEGORY_CAPS.get(category, 50)  # Default cap 50
            total_penalty += min(penalty, cap)

        # Score = 100 - penalty (min 0)
        score = max(0, 100 - total_penalty)
        return round(score, 1)


    def _save_scan(self, scan_type: str, scan_target: str, score: float,
                  issues: List[Dict]) -> int:
        """Salva scan nel database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Conta issues per severity
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for issue in issues:
            severity = issue.get('severity', 'LOW')
            counts[severity] = counts.get(severity, 0) + 1
        
        # Inserisci scan
        cursor.execute("""
            INSERT INTO security_scans 
            (scan_type, scan_target, score, critical_count, high_count, 
             medium_count, low_count, info_count, total_issues, scan_data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_type, scan_target, score,
            counts['CRITICAL'], counts['HIGH'], counts['MEDIUM'],
            counts['LOW'], counts['INFO'], len(issues),
            json.dumps({'issues': issues})
        ))
        
        scan_id = cursor.lastrowid
        
        # Inserisci issues dettagliate
        for issue in issues:
            cursor.execute("""
                INSERT INTO security_issues 
                (scan_id, severity, category, title, description, file_path,
                 line_number, code_snippet, remediation, cve_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id, issue['severity'], issue['category'], issue['title'],
                issue.get('description', ''), issue.get('file_path', ''),
                issue.get('line_number'), issue.get('code_snippet', ''),
                issue.get('remediation', ''),
                json.dumps(issue.get('cve_ids', []))
            ))
        
        conn.commit()
        conn.close()
        
        return scan_id

    def _update_metrics(self):
        """Aggiorna metriche giornaliere"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        today = datetime.now(timezone.utc).strftime('%Y-%m-%d')
        
        # Calcola metriche per oggi
        cursor.execute("""
            SELECT AVG(score), COUNT(*), SUM(total_issues),
                   SUM(critical_count), SUM(high_count)
            FROM security_scans
            WHERE DATE(created_at) = DATE('now')
        """)
        
        row = cursor.fetchone()
        avg_score, total_scans, total_issues, critical, high = row
        
        # Upsert metriche
        cursor.execute("""
            INSERT OR REPLACE INTO security_metrics 
            (metric_date, avg_score, total_scans, total_issues, 
             critical_issues, high_issues)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (today, avg_score or 0, total_scans or 0, total_issues or 0,
              critical or 0, high or 0))
        
        conn.commit()
        conn.close()

    def get_latest_scan(self) -> Optional[Dict]:
        """Recupera ultimo scan"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, scan_type, scan_target, score, critical_count, high_count,
                   medium_count, low_count, total_issues, created_at, scan_data
            FROM security_scans
            ORDER BY created_at DESC
            LIMIT 1
        """)
        
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return None
        
        return {
            'id': row[0], 'scan_type': row[1], 'scan_target': row[2],
            'score': row[3], 'critical_count': row[4], 'high_count': row[5],
            'medium_count': row[6], 'low_count': row[7], 'total_issues': row[8],
            'created_at': row[9], 'scan_data': json.loads(row[10]) if row[10] else {}
        }

    def get_scan_history(self, days: int = 30) -> List[Dict]:
        """Recupera storico scan"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        
        cursor.execute("""
            SELECT id, scan_type, score, total_issues, critical_count, high_count, created_at
            FROM security_scans
            WHERE created_at >= ?
            ORDER BY created_at DESC
        """, (cutoff,))
        
        history = []
        for row in cursor.fetchall():
            history.append({
                'id': row[0], 'scan_type': row[1], 'score': row[2],
                'total_issues': row[3], 'critical_count': row[4],
                'high_count': row[5], 'created_at': row[6]
            })
        
        conn.close()
        return history

    def get_issues_by_severity(self, scan_id: int = None) -> Dict[str, List[Dict]]:
        """Recupera issues raggruppate per severity"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        query = """
            SELECT id, severity, category, title, description, file_path,
                   line_number, code_snippet, remediation, cve_ids
            FROM security_issues
        """
        params = []
        
        if scan_id:
            query += " WHERE scan_id = ?"
            params.append(scan_id)
        
        query += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END"
        
        cursor.execute(query, params)
        
        issues_by_severity = {'CRITICAL': [], 'HIGH': [], 'MEDIUM': [], 'LOW': [], 'INFO': []}
        
        for row in cursor.fetchall():
            issue = {
                'id': row[0], 'severity': row[1], 'category': row[2],
                'title': row[3], 'description': row[4], 'file_path': row[5],
                'line_number': row[6], 'code_snippet': row[7],
                'remediation': row[8], 'cve_ids': json.loads(row[9]) if row[9] else []
            }
            issues_by_severity[row[1]].append(issue)
        
        conn.close()
        return issues_by_severity


# Singleton
_devsecops_engine = None

def get_devsecops_engine():
    """Ritorna istanza singleton del DevSecOps engine"""
    global _devsecops_engine
    if _devsecops_engine is None:
        _devsecops_engine = DevSecOpsEngine()
    return _devsecops_engine


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    
    engine = get_devsecops_engine()

    print("🔒 DevSecOps Engine - Test")
    print("=" * 60)

    # Esegui scansione completa
    print("\n🔍 Esecuzione scansione completa...")
    result = engine.run_full_scan()
    
    print(f"\n✅ Scan ID: {result['scan_id']}")
    print(f"📊 Security Score: {result['score']}/100")
    print(f"🚨 Total Issues: {result['total_issues']}")
    
    print(f"\n📋 SAST Issues: {result['sast']['total']}")
    print(f"📦 Dependencies Issues: {result['dependencies']['total']}")
    print(f"🔑 Secrets Issues: {result['secrets']['total']}")
    print(f"🐳 Docker Issues: {result['docker']['total']}")
    
    # Mostra prime 5 issues
    all_issues = (
        result['sast']['issues'] +
        result['dependencies']['issues'] +
        result['secrets']['issues'] +
        result['docker']['issues']
    )
    
    if all_issues:
        print(f"\n🔝 Top 5 Issues:")
        for i, issue in enumerate(all_issues[:5], 1):
            print(f"   {i}. [{issue['severity']}] {issue['title']}")
            print(f"      {issue['description'][:80]}")
    
    # Recupera ultimo scan
    print(f"\n📊 Ultimo scan dal DB:")
    latest = engine.get_latest_scan()
    if latest:
        print(f"   Score: {latest['score']}, Issues: {latest['total_issues']}")
    
    print("\n✅ Test completato")
