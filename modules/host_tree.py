#!/usr/bin/env python3
"""
Modulo host_tree.py - Visualizzazione lineage processi con analisi rischio
"""
import subprocess
import re
from typing import List, Dict, Tuple

# Pattern per processi sospetti
SUSPICIOUS_PATTERNS = {
    'shell_from_web': {
        'pattern': r'(bash|sh|zsh|csh).*www-data|apache|nginx|httpd',
        'risk': 85,
        'desc': 'Shell lanciata da servizio web'
    },
    'script_from_tmp': {
        'pattern': r'(python|perl|ruby|php|bash).*(/tmp/|/dev/shm/|/var/tmp/)',
        'risk': 90,
        'desc': 'Script eseguito da directory temporanea'
    },
    'reverse_shell': {
        'pattern': r'(nc|netcat|socat|bash\s+-i|python.*socket)',
        'risk': 95,
        'desc': 'Possibile reverse shell'
    },
    'download_execute': {
        'pattern': r'(curl|wget).*\|\s*(bash|sh|python)',
        'risk': 88,
        'desc': 'Download ed esecuzione pipeline'
    },
    'encoded_command': {
        'pattern': r'(base64|eval|exec|\\x[0-9a-f]{2})',
        'risk': 80,
        'desc': 'Comando offuscato/encoded'
    }
}

def get_process_tree(limit: int = 30) -> List[str]:
    """
    Ottiene l'albero dei processi usando pstree.
    """
    try:
        # pstree -p -a mostra PID e argomenti completi
        result = subprocess.run(
            ['pstree', '-p', '-a', '-s'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode != 0:
            # Fallback a ps se pstree fallisce
            result = subprocess.run(
                ['ps', '-ejH', '--width=200'],
                capture_output=True,
                text=True,
                timeout=5
            )
            lines = result.stdout.strip().split('\n')
            return lines[1:limit+1]  # Salta header
        
        lines = result.stdout.strip().split('\n')
        return lines[:limit]
        
    except Exception as e:
        return [f"Errore: {str(e)}"]

def analyze_suspicious(cmdline: str) -> Tuple[bool, int, str]:
    """
    Analizza una command line per pattern sospetti.
    Ritorna: (is_suspicious, risk_score, description)
    """
    cmdline_lower = cmdline.lower()
    
    for name, config in SUSPICIOUS_PATTERNS.items():
        if re.search(config['pattern'], cmdline_lower, re.IGNORECASE):
            return True, config['risk'], config['desc']
    
    return False, 0, ""

def format_tree_for_telegram(lines: List[str]) -> str:
    """
    Formatta l'albero dei processi per Telegram con evidenziazione sospetti.
    """
    if not lines or lines[0].startswith("Errore"):
        return "❌ Impossibile ottenere l'albero dei processi"
    
    output = ["🌳 **HOST PROCESS TREE**\n"]
    output.append("```")
    
    suspicious_count = 0
    
    for line in lines:
        # Controlla se la linea contiene pattern sospetti
        is_suspicious, risk, desc = analyze_suspicious(line)
        
        if is_suspicious:
            suspicious_count += 1
            # Evidenzia con emoji e aggiungi nota
            output.append(f"⚠️  {line}")
            output.append(f"   ↳ Risk: {risk}/100 - {desc}")
        else:
            output.append(line)
    
    output.append("```")
    
    if suspicious_count > 0:
        output.append(f"\n🔥 **{suspicious_count} processi sospetti rilevati**")
    else:
        output.append("\n✅ Nessun pattern sospetto rilevato")
    
    return "\n".join(output)

def host_tree_handler(parts: List[str]) -> str:
    """
    Handler per il comando /host_tree.
    Uso: /host_tree [N] (default: 30 processi)
    """
    # Parsing parametro opzionale
    limit = 30
    if len(parts) > 1:
        try:
            limit = int(parts[1])
            limit = max(10, min(limit, 100))  # Clamp tra 10 e 100
        except ValueError:
            pass
    
    # Ottieni l'albero
    tree_lines = get_process_tree(limit)
    
    # Formatta per Telegram
    return format_tree_for_telegram(tree_lines)

if __name__ == "__main__":
    # Test standalone
    print(host_tree_handler(["/host_tree"]))
