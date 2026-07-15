#!/usr/bin/env python3
"""
UBA Engine v3.0
Motore di analisi comportamentale con baseline, anomaly detection (Sudo + SSH Login), risk scoring e correlation.
"""

import re
import json
import os
from datetime import datetime
from collections import defaultdict

import sys
sys.path.insert(0, '/opt/nanobot')
from modules.uba_profiles import get_profile, update_profile
from modules.uba_anomaly import detect_sudo_anomalies, detect_login_anomalies
from modules.uba_risk import calculate_risk_level
from modules.uba_correlation import enrich_alert_context

LOG_FILE = "/var/log/auth.log"
OUTPUT_FILE = "/opt/nanobot/data/uba_alerts.json"
MAX_ALERTS = 100

# Regex per Failed SSH (Brute Force)
RE_FAILED_SSH = re.compile(r'(\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+) from (\S+) port')

# Regex per Successful SSH Login
RE_ACCEPTED_SSH = re.compile(r'(\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)\s+port')

# Regex per Sudo Command
RE_SUDO_CMD = re.compile(r'(\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})\s+\S+\s+sudo:\s+(\S+)\s+:\s+.*COMMAND=(.+)')

def analyze_auth_log():
    alerts = []
    failed_attempts = defaultdict(list)

    if not os.path.exists(LOG_FILE):
        print(f"[UBA] Errore: {LOG_FILE} non trovato.")
        return

    try:
        with open(LOG_FILE, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()[-5000:]
            
            for line in lines:
                # 1. Controllo Failed SSH (Brute Force)
                match_ssh = RE_FAILED_SSH.search(line)
                if match_ssh:
                    ts_str, user, ip = match_ssh.groups()
                    failed_attempts[ip].append({"user": user, "ts": ts_str})
                    continue
                
                # 2. Controllo Successful SSH Login (Anomaly Detection)
                match_accepted = RE_ACCEPTED_SSH.search(line)
                if match_accepted:
                    ts_str, username, ip = match_accepted.groups()
                    try:
                        hour = int(ts_str.split('T')[1].split(':')[0])
                    except Exception:
                        hour = 0

                    profile = get_profile(username)
                    anomalies = detect_login_anomalies(username, hour, ip, profile)
                    
                    if anomalies:
                        total_weight = sum(a["weight"] for a in anomalies)
                        risk_info = calculate_risk_level(total_weight)
                        context = enrich_alert_context(ip, username)
                        
                        alerts.append({
                            "timestamp": ts_str,
                            "type": "SSH_LOGIN_ANOMALY",
                            "severity": risk_info["level"],
                            "risk_score": risk_info["score"],
                            "risk_icon": risk_info["icon"],
                            "user": username,
                            "details": " | ".join([a["details"] for a in anomalies]),
                            "source_ip": ip,
                            "correlation": context
                        })
                    
                    # Aggiorna baseline (impara il nuovo IP e orario se legittimo)
                    update_profile(username, hour, None, ip)
                    continue

                # 3. Controllo Sudo con Baseline, Anomalie, Risk e Correlation
                match_sudo = RE_SUDO_CMD.search(line)
                if match_sudo:
                    ts_str, executor_user, command = match_sudo.groups()
                    username = executor_user.strip()
                    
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

        # 4. Analisi Brute Force (>= 5 tentativi falliti dallo stesso IP)
        for ip, attempts in failed_attempts.items():
            if len(attempts) >= 5:
                attempts.sort(key=lambda x: x["ts"])
                last_ts = attempts[-1]["ts"]
                users_targeted = list(set(a["user"] for a in attempts))
                risk_info = calculate_risk_level(80)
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

        # 5. Ordina e tronca
        alerts.sort(key=lambda x: x["timestamp"], reverse=True)
        final_alerts = alerts[:MAX_ALERTS]

        # 6. Salva su JSON
        with open(OUTPUT_FILE, 'w') as f:
            json.dump({"last_update": datetime.now().isoformat(), "alerts": final_alerts}, f, indent=2)
            
        print(f"[UBA v3.0] Analisi completata. Generati {len(final_alerts)} alert.")
        
        # Statistiche rapide
        sudo_count = sum(1 for a in final_alerts if a.get("type") == "SUDO_ANOMALY")
        login_count = sum(1 for a in final_alerts if a.get("type") == "SSH_LOGIN_ANOMALY")
        brute_count = sum(1 for a in final_alerts if a.get("type") == "SSH_BRUTE_FORCE")
        print(f"[UBA v3.0] Dettaglio: {sudo_count} Sudo, {login_count} Login Anomalo, {brute_count} Brute Force")

    except Exception as e:
        print(f"[UBA] Errore durante l'analisi: {e}")

if __name__ == "__main__":
    analyze_auth_log()
