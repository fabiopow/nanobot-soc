#!/usr/bin/env python3
"""
UBA Engine v3.2
Integrazione con Persona Engine: il risk score UBA viene aumentato se l'IP ha un PSI basso.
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
from modules import threat_logger

LOG_FILE = os.environ.get("NANOBOT_AUTH_LOG", "/var/log/auth.log")
OUTPUT_FILE = "/opt/nanobot/data/uba_alerts.json"
MAX_ALERTS = 100

RE_FAILED_SSH = re.compile(r'((?:\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+) from (\S+) port')
RE_ACCEPTED_SSH = re.compile(r'((?:\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+\S+\s+sshd\[\d+\]:\s+Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)\s+port')
RE_SUDO_CMD = re.compile(r'((?:\d{4}-\d{2}-\d{2}T[\d:\.]+\+\d{2}:\d{2})|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+\S+\s+sudo:\s+(\S+)\s+:\s+.*COMMAND=(.+)')

def parse_ts(ts_str: str) -> datetime:
    try:
        return datetime.fromisoformat(ts_str)
    except Exception:
        return datetime.now()

def calculate_combined_risk(uba_weight: int, persona_psi: int) -> dict:
    """
    Calcola un risk score combinato:
    - Se l'IP ha un PSI basso (< 70), aggiungi +20 al peso UBA
    - Se l'IP ha un PSI medio (70-90), aggiungi +10 al peso UBA
    """
    adjusted_weight = uba_weight
    
    if persona_psi is not None:
        if persona_psi < 70:
            adjusted_weight += 20  # IP instabile = più sospetto
        elif persona_psi < 90:
            adjusted_weight += 10  # IP moderatamente stabile
    
    return calculate_risk_level(adjusted_weight)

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
                # 1. Controllo Failed SSH
                match_ssh = RE_FAILED_SSH.search(line)
                if match_ssh:
                    ts_str, user, ip = match_ssh.groups()
                    failed_attempts[ip].append({"user": user, "ts": ts_str})
                    continue
                
                # 2. Controllo Successful SSH Login
                match_accepted = RE_ACCEPTED_SSH.search(line)
                if match_accepted:
                    ts_str, username, ip = match_accepted.groups()
                    hour = parse_ts(ts_str).hour

                    profile = get_profile(username)
                    anomalies = detect_login_anomalies(username, hour, ip, profile)
                    
                    if anomalies:
                        total_weight = sum(a["weight"] for a in anomalies)
                        context = enrich_alert_context(ip, username)
                        
                        # Calcola risk score combinato (UBA + Persona)
                        risk_info = calculate_combined_risk(total_weight, context.get("persona_psi"))
                        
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
                    
                    update_profile(username, hour, None, ip)
                    continue

                # 3. Controllo Sudo
                match_sudo = RE_SUDO_CMD.search(line)
                if match_sudo:
                    ts_str, executor_user, command = match_sudo.groups()
                    username = executor_user.strip()
                    hour = parse_ts(ts_str).hour

                    profile = get_profile(username)
                    anomalies = detect_sudo_anomalies(username, hour, command.strip(), "localhost", profile)
                    
                    if anomalies:
                        total_weight = sum(a["weight"] for a in anomalies)
                        context = enrich_alert_context("localhost", username)
                        risk_info = calculate_combined_risk(total_weight, context.get("persona_psi"))
                        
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

        # 4. Analisi Brute Force con finestra 60s
        for ip, attempts in failed_attempts.items():
            attempts.sort(key=lambda x: parse_ts(x["ts"]))
            
            is_brute_force = False
            targeted_users = set()
            last_ts = None
            
            for i in range(len(attempts) - 4):
                t1 = parse_ts(attempts[i]["ts"])
                t2 = parse_ts(attempts[i+4]["ts"])
                
                if (t2 - t1).total_seconds() <= 60:
                    is_brute_force = True
                    # Estende la cattura a TUTTI i tentativi che rientrano
                    # ancora nella finestra di 60s dal primo tentativo del
                    # gruppo trovato, non solo i primi 5 (prima venivano
                    # persi utenti/tentativi aggiuntivi oltre il quinto)
                    j = i
                    while j < len(attempts) and (parse_ts(attempts[j]["ts"]) - t1).total_seconds() <= 60:
                        targeted_users.add(attempts[j]["user"])
                        last_ts = attempts[j]["ts"]
                        j += 1
                    break
            
            if is_brute_force:
                users_targeted = list(targeted_users)
                context = enrich_alert_context(ip, ", ".join(users_targeted))
                
                # Brute force ha peso base 80, aggiungi bonus se IP instabile
                risk_info = calculate_combined_risk(80, context.get("persona_psi"))
                
                alerts.append({
                    "timestamp": last_ts,
                    "type": "SSH_BRUTE_FORCE",
                    "severity": risk_info["level"],
                    "risk_score": risk_info["score"],
                    "risk_icon": risk_info["icon"],
                    "source_ip": ip,
                    "details": f"ATTACCO BRUTE FORCE: {len(targeted_users)} utente/i mirati in <60s. Totale tentativi: {len(attempts)}. Utenti: {', '.join(users_targeted)}",
                    "user": ", ".join(users_targeted),
                    "correlation": context
                })
                
                # Log dell'evento Threat Actor
                threat_logger.log_threat_event({
                    "ip": ip,
                    "type": "SSH_BRUTE_FORCE",
                    "risk": risk_info["score"],
                    "severity": risk_info["level"],
                    "details": f"{len(targeted_users)} utenti mirati in <60s",
                    "user": ", ".join(users_targeted)
                })

        # 5. Ordina e tronca
        alerts.sort(key=lambda x: x["timestamp"], reverse=True)
        final_alerts = alerts[:MAX_ALERTS]

        # 6. Salva su JSON e mantieni lo storico
        try:
            old_alerts = []
            if os.path.exists(OUTPUT_FILE):
                with open(OUTPUT_FILE, 'r') as old_f:
                    old_data = json.load(old_f)
                    old_alerts = old_data.get('alerts', [])

            all_alerts = (old_alerts + alerts)[-50:]

            with open(OUTPUT_FILE, 'w') as f:
                json.dump({"last_update": datetime.now().isoformat(), "alerts": all_alerts}, f, indent=2)

            print(f"[UBA v3.2] Analisi completata. Generati {len(final_alerts)} alert con correlazione Persona Engine.")

        except Exception as e:
            print(f"[UBA] Errore durante il salvataggio: {e}")

    except Exception as e:
        print(f"[UBA] Errore generale durante l'analisi: {e}")

if __name__ == "__main__":
    analyze_auth_log()
