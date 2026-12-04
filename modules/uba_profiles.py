"""
UBA Profiles v1.0
Gestisce la baseline comportamentale degli utenti (orari, comandi, IP).
"""
import json
import os
from datetime import datetime

PROFILE_FILE = "/opt/nanobot/data/uba_profiles.json"

def _ensure_file():
    if not os.path.exists(PROFILE_FILE):
        with open(PROFILE_FILE, 'w') as f:
            json.dump({}, f)

def get_profile(username: str) -> dict:
    """Restituisce il profilo di un utente o uno vuoto se non esiste."""
    _ensure_file()
    try:
        with open(PROFILE_FILE, 'r') as f:
            profiles = json.load(f)
        return profiles.get(username, {
            "usual_hours": [],
            "usual_commands": [],
            "usual_ips": [],
            "total_events": 0,
            "last_seen": None
        })
    except Exception:
        return {"usual_hours": [], "usual_commands": [], "usual_ips": [], "total_events": 0, "last_seen": None}

def update_profile(username: str, hour: int, command: str = None, ip: str = None):
    """Aggiorna la baseline dell'utente con nuovi dati comportamentali."""
    _ensure_file()
    try:
        with open(PROFILE_FILE, 'r') as f:
            profiles = json.load(f)
    except Exception:
        profiles = {}

    if username not in profiles:
        profiles[username] = {"usual_hours": [], "usual_commands": [], "usual_ips": [], "total_events": 0, "last_seen": None}

    profile = profiles[username]
    profile["total_events"] += 1
    profile["last_seen"] = datetime.now().isoformat()

    # Apprendimento incrementale (manteniamo un massimo di 20 elementi per lista per evitare bloat)
    if hour not in profile["usual_hours"]:
        profile["usual_hours"].append(hour)
        profile["usual_hours"].sort()
    
    if command and command not in profile["usual_commands"]:
        profile["usual_commands"].append(command)
        if len(profile["usual_commands"]) > 20:
            profile["usual_commands"] = profile["usual_commands"][-20:] # Mantieni gli ultimi 20

    if ip and ip not in profile["usual_ips"]:
        profile["usual_ips"].append(ip)
        if len(profile["usual_ips"]) > 10:
            profile["usual_ips"] = profile["usual_ips"][-10:]

    with open(PROFILE_FILE, 'w') as f:
        json.dump(profiles, f, indent=2)
