#!/usr/bin/env python3
"""
UBA Engine v2.1
Motore di analisi comportamentale con baseline, anomaly detection, risk scoring e correlation.
"""

import re
import json
import os
from datetime import datetime
from collections import defaultdict

import sys
sys.path.insert(0, '/opt/nanobot')
from modules.uba_profiles import get_profile, update_profile
from modules.uba_anomaly import detect_sudo_anomalies
from modules.uba_risk import calculate_risk_level
from modules.uba_correlation import enrich_alert_context

LOG_FILE = "/var/log/auth.log"
OUTPUT_FILE = "/opt/nanobot/data/uba_alerts.json"
MAX_ALERTS = 100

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
                # 1. Controllo Failed SSH (Brute Force)
                match_ssh = RE_FAILED_SSH.search(line)
                if match_ssh:
                    ts_str, user, ip = match_ssh.groups()
                    failed_attempts[ip].append({"user": user, "ts": ts_str})
                    continue
                
                # 2. Controllo Sudo con Baseline, Anomalie, Risk e Correlation
                match_sudo = RE_SUDO.search(line)
                if match_sudo:
                    ts_str, command = match_sudo.groups()
                    user_match = RE_SUDO_USER.search(line)
                    username = user_match.group(2).strip() if user_match else "unknown"
                    
                    try:
                        hour = int(ts_str.split('T')[1].split(':')[0])
                    except Exception:
                        hour = 0

                    profile = get_profile(username)
                    anomalies = detect_sudo_anomalies(username, hour, command.strip(), "localhost", profile)
                    
                    if anomalies:
                        total_weight = sum(a["weight"] for a in anomalies)
                        risk_info = calculate_risk_level(total_weight)
                        context = enrich_alert_context("localhost", username)
                        
                        alerts.append({
                            "timestamp": ts_str,
                            "type": "SUDO_ANOMALY",
                            "severity": risk_info["level"],
                            "risk_score": risk_info["score"],
                            "risk_icon": risk_info["icon"],
                            "user": username,
                            "details": " | ".join([a["details"] for a in anomalies]),
                            "source_ip": "localhost",
                            "command": command.strip(),
                            "correlation": context
                        })
                    
                    update_profile(username, hour, command.strip(), "localhost")

        # 3. Analisi Brute Force
        for ip, attempts in failed_attempts.items():
            if len(attempts) >= 5:
                attempts.sort(key=lambda x: x["ts"])
                last_ts = attempts[-1]["ts"]
                users_targeted = list(set(a["user"] for a in attempts))
                risk_info = calculate_risk_level(80) # Peso fisso per brute force
                context = enrich_alert_context(ip, ", ".join(users_targeted))
                
                alerts.append({
                    "timestamp": last_ts,
                    "type": "SSH_BRUTE_FORCE",
                    "severity": risk_info["level"],
                    "risk_score": risk_info["score"],
                    "risk_icon": risk_info["icon"],
                    "source_ip": ip,
                    "details": f"{len(attempts)} tentativi falliti. Utenti mirati: {', '.join(users_targeted)}",
                    "user": ", ".join(users_targeted),
                    "correlation": context
                })

        # 4. Ordina e tronca
        alerts.sort(key=lambda x: x["timestamp"], reverse=True)
        final_alerts = alerts[:MAX_ALERTS]

        # 5. Salva su JSON
        with open(OUTPUT_FILE, 'w') as f:
            json.dump({"last_update": datetime.now().isoformat(), "alerts": final_alerts}, f, indent=2)
            
        print(f"[UBA v2.1] Analisi completata. Generati {len(final_alerts)} alert arricchiti con Risk Score e Correlazione.")

    except Exception as e:
        print(f"[UBA] Errore durante l'analisi: {e}")

if __name__ == "__main__":
    analyze_auth_log()
