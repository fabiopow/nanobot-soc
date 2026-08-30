#!/usr/bin/env python3
"""
Pre-commit Hook - FASE 29 (Step 2)

Hook Git pre-commit per security checks automatici:
- Syntax check (Python compilation)
- Secrets detection (hardcoded credentials)
- File size check (evita file troppo grandi)
- Dangerous patterns (eval, exec, shell=True)

Installazione:
    cp scripts/pre_commit_hook.py .git/hooks/pre-commit
    chmod +x .git/hooks/pre-commit

Oppure:
    python3 scripts/pre_commit_hook.py --install
"""

import sys
import os
import re
import subprocess
import json
from pathlib import Path
from typing import List, Dict

# Patterns per secrets detection (versione ridotta per pre-commit)
SECRET_PATTERNS = {
    'api_key': r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
    'password': r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']+)["\']?',
    'secret': r'(?i)(secret|secret_key)\s*[:=]\s*["\']?([^\s"\']+)["\']?',
    'aws_key': r'AKIA[0-9A-Z]{16}',
    'private_key': r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
    'github_token': r'ghp_[a-zA-Z0-9]{36}',
}


# Whitelist patterns per evitare falsi positivi
FALSE_POSITIVE_PATTERNS = [
    r"r['\"].*\\b(eval|exec)\\s\*\\(",  # Regex patterns
    r"username,\s*password\s*=\s*credentials\.split",  # Basic Auth parsing
    r"secrets\.compare_digest\(credentials\.password",  # Password comparison
]


# File da escludere (contengono regex patterns per detection, non uso reale)
EXCLUDE_FILES = [
    'modules/devsecops_engine.py',
    'scripts/pre_commit_hook.py',
    'modules/audit_legacy.py',  # Contiene pattern check simili
]

# Patterns pericolosi
DANGEROUS_PATTERNS = [
    (r'\beval\s*\(', 'CRITICAL', 'eval() può eseguire codice arbitrario'),
    (r'\bexec\s*\(', 'CRITICAL', 'exec() può eseguire codice arbitrario'),
    (r'subprocess\.[\w]+\([^)]*shell\s*=\s*True', 'HIGH', 'shell=True vulnerabile a command injection'),
]

# Max file size (500KB)
MAX_FILE_SIZE = 500 * 1024


def get_staged_files() -> List[str]:
    """Recupera lista file staged (da commitare)"""
    try:
        result = subprocess.run(
            ['git', 'diff', '--cached', '--name-only', '--diff-filter=ACM'],
            capture_output=True,
            text=True,
            check=True
        )
        return [f.strip() for f in result.stdout.splitlines() if f.strip()]
    except subprocess.CalledProcessError:
        return []


def check_syntax(file_path: str) -> List[Dict]:
    """Verifica sintassi Python"""
    issues = []
    
    if not file_path.endswith('.py'):
        return issues
    
    try:
        result = subprocess.run(
            ['python3', '-m', 'py_compile', file_path],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode != 0:
            issues.append({
                'severity': 'CRITICAL',
                'file': file_path,
                'message': f'Syntax error: {result.stderr.strip()}'
            })
    
    except Exception as e:
        issues.append({
            'severity': 'HIGH',
            'file': file_path,
            'message': f'Errore check sintassi: {e}'
        })
    
    return issues



def is_false_positive(line: str) -> bool:
    """Verifica se la riga è un falso positivo"""
    for pattern in FALSE_POSITIVE_PATTERNS:
        if re.search(pattern, line, re.IGNORECASE):
            return True
    return False

def check_secrets(file_path: str) -> List[Dict]:
    """Verifica presenza di segreti hardcoded"""
    issues = []
    
    if not file_path.endswith('.py'):
        return issues
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        
        for line_num, line in enumerate(lines, 1):
            # Skip commenti
            if line.strip().startswith('#'):
                continue
            
            # Skip se usa env vars
            if 'os.environ' in line or 'getenv' in line:
                continue
            
            for secret_type, pattern in SECRET_PATTERNS.items():
                if re.search(pattern, line):
                    # Skip se è un falso positivo
                    if is_false_positive(line):
                        continue
                    issues.append({
                        'severity': 'CRITICAL',
                        'file': file_path,
                        'line': line_num,
                        'message': f'Hardcoded {secret_type} trovato',
                        'code': line.strip()[:80]
                    })
    
    except Exception as e:
        issues.append({
            'severity': 'LOW',
            'file': file_path,
            'message': f'Errore lettura file: {e}'
        })
    
    return issues


def check_file_size(file_path: str) -> List[Dict]:
    """Verifica dimensione file"""
    issues = []
    
    try:
        size = os.path.getsize(file_path)
        if size > MAX_FILE_SIZE:
            issues.append({
                'severity': 'WARNING',
                'file': file_path,
                'message': f'File troppo grande: {size/1024:.1f}KB (max {MAX_FILE_SIZE/1024:.0f}KB)'
            })
    
    except Exception as e:
        issues.append({
            'severity': 'LOW',
            'file': file_path,
            'message': f'Errore check size: {e}'
        })
    
    return issues


def check_dangerous_patterns(file_path: str) -> List[Dict]:
    """Verifica pattern pericolosi"""
    issues = []
    
    if not file_path.endswith('.py'):
        return issues
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        
        for line_num, line in enumerate(lines, 1):
            # Skip commenti
            if line.strip().startswith('#'):
                continue
            
            for pattern, severity, message in DANGEROUS_PATTERNS:
                if re.search(pattern, line):
                    # Skip se è un falso positivo
                    if is_false_positive(line):
                        continue
                    issues.append({
                        'severity': severity,
                        'file': file_path,
                        'line': line_num,
                        'message': message,
                        'code': line.strip()[:80]
                    })
    
    except Exception as e:
        issues.append({
            'severity': 'LOW',
            'file': file_path,
            'message': f'Errore check patterns: {e}'
        })
    
    return issues


def install_hook():
    """Installa hook in .git/hooks/pre-commit"""
    hook_path = Path('.git/hooks/pre-commit')
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    
    hook_content = '''#!/bin/bash
# Pre-commit hook generato da FASE 29 DevSecOps
python3 scripts/pre_commit_hook.py
'''
    
    hook_path.write_text(hook_content)
    hook_path.chmod(0o755)
    
    print("✅ Pre-commit hook installato in .git/hooks/pre-commit")
    print("   Per disinstallare: rm .git/hooks/pre-commit")


def main():
    """Main pre-commit check"""
    if len(sys.argv) > 1 and sys.argv[1] == '--install':
        install_hook()
        return 0
    
    print("🔍 Pre-commit security checks...")
    
    staged_files = get_staged_files()
    
    if not staged_files:
        print("✅ Nessun file staged, skip checks")
        return 0
    
    print(f"📋 Checking {len(staged_files)} staged files...")
    
    all_issues = []
    
    for file_path in staged_files:
        # Skip se file non esiste più (deleted)
        if not os.path.exists(file_path):
            continue
        
        # Skip file nella lista exclude (contengono regex patterns per detection)
        if any(excl in file_path for excl in EXCLUDE_FILES):
            print(f"  ⏭️  Skipping {file_path} (DevSecOps engine file)")
            continue
        
        # Esegui tutti i check
        all_issues.extend(check_syntax(file_path))
        all_issues.extend(check_secrets(file_path))
        all_issues.extend(check_file_size(file_path))
        all_issues.extend(check_dangerous_patterns(file_path))
    
    # Report issues
    if all_issues:
        print(f"\n🚨 Found {len(all_issues)} issues:")
        
        critical_count = sum(1 for i in all_issues if i['severity'] == 'CRITICAL')
        high_count = sum(1 for i in all_issues if i['severity'] == 'HIGH')
        
        for issue in all_issues[:10]:  # Max 10 issues
            severity_icon = '🔴' if issue['severity'] == 'CRITICAL' else '🟠' if issue['severity'] == 'HIGH' else '🟡'
            print(f"  {severity_icon} [{issue['severity']}] {issue['file']}")
            print(f"     {issue['message']}")
            if 'code' in issue:
                print(f"     Code: {issue['code']}")
            print()
        
        if len(all_issues) > 10:
            print(f"  ... and {len(all_issues) - 10} more issues")
        
        # Blocca commit se ci sono CRITICAL o HIGH
        if critical_count > 0 or high_count > 0:
            print(f"\n❌ Commit bloccato: {critical_count} CRITICAL, {high_count} HIGH issues")
            print("   Fixa le issues o usa: git commit --no-verify per forzare")
            return 1
        else:
            print(f"\n⚠️  {len(all_issues)} WARNING issues trovate (commit permesso)")
            return 0
    else:
        print("✅ Tutti i check passati!")
        return 0


if __name__ == '__main__':
    sys.exit(main())
