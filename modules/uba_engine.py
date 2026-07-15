#!/usr/bin/env python3
"""
UBA Engine v1.1
Analizza /var/log/auth.log per rilevare:
1. Brute Force SSH (tentativi falliti concentrati)
2. Anomalie Sudo (escalation di privilegi)
Supporta formato timestamp ISO 8601 (systemd/journald)
"""

import re
import json
import os
from datetime import datetime
from collections import defaultdict

LOG_FILE = "/var/log/auth.log"
OUTPUT_FILE = "/opt/nanobot/data/uba_alerts.json"
MAX_ALERTS = 100

# Regex aggiornate per formato: 2026-07-15T07:30:01.591754+02:00 host sudo: ...
RE_FAILED_SSH = re.compile(r'(\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+) from (\S+) port')
RE_SUDO = re.compile(r'(\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})\s+\S+\s+sudo:\s+.*COMMAND=(.+)')
RE_SUDO_USER = re.compile(r'(\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})\s+\S+\s+sudo:\s+(?:\s*\S+\s+:\s+)?(?:PWD=[^;]+;\s+)?USER=(\S+)')

def analyze_auth_log():
    alerts = []
    failed_attempts = defaultdict(list)

    if not os.path.exists(LOG_FILE):
        print(f"[UBA] Errore: {LOG_FILE} non trovato.")
        return

    try:
        with open(LOG_FILE, 'r') as f:
            lines = f.readlines()[-5000:]
            
            for line in lines:
                # 1. Controllo Failed SSH
                match_ssh = RE_FAILED_SSH.search(line)
                if match_ssh:
                    ts_str, user, ip = match_ssh.groups()
                    failed_attempts[ip].append({"user": user, "ts": ts_str})
                    continue
                
                # 2. Controllo Sudo
                match_sudo = RE_SUDO.search(line)
                if match_sudo:
                    ts_str, command = match_sudo.groups()
                    
                    # Tentativo di estrarre l'utente
                    user_match = RE_SUDO_USER.search(line)
                    user = user_match.group(2) if user_match else "unknown"
                    
                    alerts.append({
                        "timestamp": ts_str,
                        "type": "SUDO_EXECUTION",
                        "severity": "INFO",
                        "user": user.strip(),
                        "details": f"Eseguito comando come root: {command.strip()}",
                        "source_ip": "localhost"
                    })

        # 3. Analisi Brute Force (>= 5 tentativi falliti dallo stesso IP)
        for ip, attempts in failed_attempts.items():
            if len(attempts) >= 5:
                attempts.sort(key=lambda x: x["ts"])
                first_ts = attempts[0]["ts"]
                last_ts = attempts[-1]["ts"]
                users_targeted = list(set(a["user"] for a in attempts))
                
                alerts.append({
                    "timestamp": last_ts,
                    "type": "SSH_BRUTE_FORCE",
                    "severity": "HIGH",
                    "source_ip": ip,
                    "details": f"{len(attempts)} tentativi falliti. Utenti mirati: {', '.join(users_targeted)}",
                    "user": ", ".join(users_targeted)
                })

        # 4. Ordina gli alert per timestamp (più recenti prima)
        alerts.sort(key=lambda x: x["timestamp"], reverse=True)
        
        # 5. Tronca per mantenere il file leggero
        final_alerts = alerts[:MAX_ALERTS]

        # 6. Salva su JSON
        with open(OUTPUT_FILE, 'w') as f:
            json.dump({"last_update": datetime.now().isoformat(), "alerts": final_alerts}, f, indent=2)
            
        print(f"[UBA] Analisi completata. Generati {len(final_alerts)} alert in {OUTPUT_FILE}")

    except Exception as e:
        print(f"[UBA] Errore durante l'analisi: {e}")

if __name__ == "__main__":
    analyze_auth_log()
