"""
Actor Intelligence Engine - FASE 7
Gestisce il Naming degli attori, la mappatura MITRE ATT&CK e la memoria a lungo termine.
"""
import json
import os
import hashlib
from datetime import datetime

MEMORY_FILE = "/opt/nanobot/data/threat_actor_memory.json"

# Mappatura Tipo Evento -> MITRE ATT&CK
MITRE_MAP = {
    "SSH_BRUTE_FORCE": {
        "tactic": "Credential Access",
        "technique": "T1110.001",
        "name": "Brute Force: Password Guessing"
    },
    "SSH_LOGIN_ANOMALY": {
        "tactic": "Initial Access",
        "technique": "T1078",
        "name": "Valid Accounts"
    },
    "JA3_SUSPICIOUS": {
        "tactic": "Command and Control",
        "technique": "T1573",
        "name": "Encrypted Channel"
    },
    "TOR_EXIT_NODE": {
        "tactic": "Defense Evasion",
        "technique": "T1090.003",
        "name": "Proxy: Multi-hop Proxy"
    },
    "PERSONA_ANOMALY": {
        "tactic": "Exfiltration",
        "technique": "T1048",
        "name": "Exfiltration Over Alternative Protocol"
    },
    "RISK_ENGINE": {
        "tactic": "Reconnaissance",
        "technique": "T1595",
        "name": "Active Scanning"
    }
}

def get_mitre_mapping(event_type: str) -> dict:
    """Restituisce la mappatura MITRE per un tipo di evento."""
    return MITRE_MAP.get(event_type, {
        "tactic": "Unknown",
        "technique": "T0000",
        "name": "Unknown Technique"
    })

def generate_actor_name(ip: str, geo: str, asn: str) -> str:
    """
    Genera un nome univoco per l'attore malevolo.
    Formato: TA-[PAESE]-[ASN_NUM]-[HASH 4 char]
    Esempio: TA-NL-14576-A3F9
    """
    country = (geo or "XX").upper()[:2]
    
    # Estrai solo i numeri dall'ASN (es. "AS14576" -> "14576")
    asn_num = "".join(filter(str.isdigit, str(asn))) or "0000"
    
    # Hash dei primi 8 caratteri dell'IP per unicità
    ip_hash = hashlib.md5(ip.encode()).hexdigest()[:4].upper()
    
    return f"TA-{country}-{asn_num}-{ip_hash}"

def load_actor_memory() -> dict:
    """Carica la memoria degli attori dal file JSON."""
    if os.path.exists(MEMORY_FILE):
        try:
            with open(MEMORY_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_actor_memory(memory: dict):
    """Salva la memoria degli attori nel file JSON."""
    try:
        with open(MEMORY_FILE, 'w') as f:
            json.dump(memory, f, indent=2)
    except Exception as e:
        print(f"[ACTOR INTEL] Errore salvataggio memoria: {e}")

def update_actor_memory(actor_name: str, event: dict):
    """Aggiorna il profilo di un attore con un nuovo evento."""
    memory = load_actor_memory()
    
    now = datetime.now().isoformat()
    event_type = event.get("type", "UNKNOWN")
    mitre = get_mitre_mapping(event_type)
    technique = mitre.get("technique", "T0000")
    
    if actor_name not in memory:
        memory[actor_name] = {
            "name": actor_name,
            "first_seen": now,
            "last_seen": now,
            "campaigns_count": 1,
            "total_events": 1,
            "known_ips": set(),
            "known_countries": set(),
            "known_asns": set(),
            "known_techniques": set(),
            "max_risk": event.get("risk", 0)
        }
    
    actor = memory[actor_name]
    actor["last_seen"] = now
    actor["total_events"] += 1
    
    # Aggiorna insiemi (convertiamo da/towards list per JSON serialization dopo)
    if isinstance(actor["known_ips"], list):
        actor["known_ips"] = set(actor["known_ips"])
    if isinstance(actor["known_countries"], list):
        actor["known_countries"] = set(actor["known_countries"])
    if isinstance(actor["known_asns"], list):
        actor["known_asns"] = set(actor["known_asns"])
    if isinstance(actor["known_techniques"], list):
        actor["known_techniques"] = set(actor["known_techniques"])
        
    actor["known_ips"].add(event.get("ip", "Unknown"))
    actor["known_countries"].add(event.get("geo", "Unknown"))
    actor["known_asns"].add(event.get("asn", "Unknown"))
    actor["known_techniques"].add(technique)
    
    if event.get("risk", 0) > actor["max_risk"]:
        actor["max_risk"] = event.get("risk", 0)
        
    # Converti set in list per la serializzazione JSON
    actor["known_ips"] = list(actor["known_ips"])
    actor["known_countries"] = list(actor["known_countries"])
    actor["known_asns"] = list(actor["known_asns"])
    actor["known_techniques"] = list(actor["known_techniques"])
    
    save_actor_memory(memory)

def enrich_event_with_intelligence(event: dict) -> dict:
    """Arricchisce un evento con dati MITRE e Actor Naming, e aggiorna la memoria."""
    event_type = event.get("type", "UNKNOWN")
    
    # 1. Aggiungi mappatura MITRE
    event["mitre"] = get_mitre_mapping(event_type)
    
    # 2. Genera e assegna Actor Name
    actor_name = generate_actor_name(
        event.get("ip", "0.0.0.0"),
        event.get("geo", "XX"),
        event.get("asn", "AS0")
    )
    event["actor_name"] = actor_name
    
    # 3. Aggiorna la memoria a lungo termine
    try:
        update_actor_memory(actor_name, event)
    except Exception as e:
        print(f"[ACTOR INTEL] Errore aggiornamento memoria per {actor_name}: {e}")
        
    return event
