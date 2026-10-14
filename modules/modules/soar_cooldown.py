import json
import os
import time
from datetime import datetime, timedelta

COOLDOWN_FILE = "/opt/nanobot/data/soar_cooldown.json"

def _load_cooldowns():
    if os.path.exists(COOLDOWN_FILE):
        try:
            with open(COOLDOWN_FILE, 'r') as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def _save_cooldowns(data):
    try:
        with open(COOLDOWN_FILE, 'w') as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"[SOAR COOLDOWN] Errore salvataggio: {e}")

def check_and_set_cooldown(ip: str, action_type: str, cooldown_minutes: int = 10) -> bool:
    """
    Controlla se un'azione è in cooldown per un IP.
    Se NON è in cooldown, la registra e restituisce False (procedi).
    Se È in cooldown, restituisce True (blocca).
    """
    cooldowns = _load_cooldowns()
    key = f"{ip}_{action_type}"
    now = time.time()
    
    if key in cooldowns:
        last_action = cooldowns[key]
        elapsed_minutes = (now - last_action) / 60
        
        if elapsed_minutes < cooldown_minutes:
            remaining = int(cooldown_minutes - elapsed_minutes)
            print(f"[SOAR COOLDOWN] 🛑 Azione '{action_type}' bloccata per {ip}. Attendi {remaining} min.")
            return True  # Cooldown attivo, blocca l'azione
            
    # Registra la nuova azione
    cooldowns[key] = now
    
    # Pulizia vecchi record (più vecchi di 24h) per evitare che il file cresca all'infinito
    cutoff = now - (24 * 60 * 60)
    cooldowns = {k: v for k, v in cooldowns.items() if v > cutoff}
    
    _save_cooldowns(cooldowns)
    print(f"[SOAR COOLDOWN] ✅ Azione '{action_type}' registrata per {ip}. Cooldown: {cooldown_minutes} min.")
    return False  # Nessun cooldown, procedi con l'azione

# ============================================================
# COOLDOWN MANAGEMENT (JSON-based)
# ============================================================

def cooldown_get(ip: str, action_type: str):
    """
    Ritorna il timestamp dell'ultima azione registrata per un IP/azione.
    """
    try:
        cooldowns = _load_cooldowns()
        key = f"{ip}_{action_type}"
        return cooldowns.get(key)
    except Exception as e:
        print(f"[SOAR COOLDOWN] Errore cooldown_get: {e}")
        return None


def cooldown_set(ip: str, action_type: str, minutes: int):
    """
    Imposta manualmente un cooldown per un IP/azione.
    """
    try:
        cooldowns = _load_cooldowns()
        key = f"{ip}_{action_type}"
        now = time.time()
        cooldowns[key] = now

        _save_cooldowns(cooldowns)
        return now
    except Exception as e:
        print(f"[SOAR COOLDOWN] Errore cooldown_set: {e}")
        return None


def cooldown_clear(ip: str, action_type: str):
    """
    Rimuove il cooldown per un IP/azione.
    Utile per test o reset manuali.
    """
    try:
        cooldowns = _load_cooldowns()
        key = f"{ip}_{action_type}"

        if key in cooldowns:
            del cooldowns[key]
            _save_cooldowns(cooldowns)
            print(f"[SOAR COOLDOWN] 🔄 Cooldown rimosso per {ip} ({action_type})")
            return True

        return False
    except Exception as e:
        print(f"[SOAR COOLDOWN] Errore cooldown_clear: {e}")
        return False
