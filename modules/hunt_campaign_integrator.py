"""
Hunt Campaign Integrator - STEP 5
Collega i finding dell'Auto-Hunting al Campaign Engine per creare/aggiornare attori e campagne.
"""
import os
import json
import uuid
from datetime import datetime

# Importa la funzione di arricchimento esistente
try:
    from modules.correlation_engine import enrich_ip_with_geoip
except ImportError:
    enrich_ip_with_geoip = None

MEMORY_FILE = "/opt/nanobot/data/threat_actor_memory.json"
EVENTS_FILE = "/opt/nanobot/data/threat_actor_events.jsonl"

# Mappatura ipotesi di caccia -> Tecniche MITRE ATT&CK
HYPOTHESIS_TO_MITRE = {
    "📡 C2 Beaconing": "T1573",  # Encrypted Channel
    "🕸️ Movimento Laterale": "T1021",  # Remote Services
    "📤 Esfiltrazione Dati": "T1048",  # Exfiltration Over Alternative Protocol
    "c2_beaconing": "T1573",
    "lateral_movement": "T1021",
    "data_exfiltration": "T1048"
}

def get_or_create_actor(ip, country, asn):
    """Restituisce l'ID dell'attore esistente o ne crea uno nuovo."""
    if not os.path.exists(MEMORY_FILE):
        return None, {}
    
    try:
        with open(MEMORY_FILE, 'r') as f:
            memory = json.load(f)
    except:
        memory = {}
        
    # 1. Cerca se l'IP è già noto in qualche attore
    for actor_id, data in memory.items():
        if ip in data.get("known_ips", []):
            return actor_id, data
            
    # 2. Crea un nuovo attore
    asn_short = str(asn).replace("AS", "").strip() if asn and str(asn).startswith("AS") else "UNK"
    country_code = str(country).upper().strip()[:2] if country else "XX"
    actor_id = f"TA-{country_code}-{asn_short}-{uuid.uuid4().hex[:4].upper()}"
    
    memory[actor_id] = {
        "name": actor_id,
        "first_seen": datetime.now().isoformat(),
        "last_seen": datetime.now().isoformat(),
        "campaigns_count": 0,
        "total_events": 0,
        "known_ips": [ip],
        "known_countries": [country] if country else [],
        "known_asns": [str(asn)] if asn else [],
        "known_techniques": [],
        "max_risk": 0
    }
    return actor_id, memory[actor_id]

def update_actor_and_log(actor_id, actor_data, finding, geo_data):
    """Aggiorna la memoria dell'attore e registra l'evento."""
    now = datetime.now().isoformat()
    
    # Aggiorna metriche
    actor_data["last_seen"] = now
    actor_data["total_events"] += 1
    actor_data["campaigns_count"] += 1
    
    ip = finding.get("source_ip")
    if ip and ip not in actor_data["known_ips"]:
        actor_data["known_ips"].append(ip)
        
    country = geo_data.get("country", "N/A")
    if country != "N/A" and country not in actor_data["known_countries"]:
        actor_data["known_countries"].append(country)
        
    asn = geo_data.get("asn", "N/A")
    if asn != "N/A" and asn not in actor_data["known_asns"]:
        actor_data["known_asns"].append(asn)
        
    hunt_type = finding.get("_hunt_type", finding.get("hypothesis", "Unknown"))
    technique = HYPOTHESIS_TO_MITRE.get(hunt_type, "T0000")
    if technique not in actor_data["known_techniques"]:
        actor_data["known_techniques"].append(technique)
        
    risk = finding.get("risk_score", finding.get("risk", 50))
    if risk > actor_data["max_risk"]:
        actor_data["max_risk"] = risk
        
    # Salva memoria aggiornata
    try:
        with open(MEMORY_FILE, 'r') as f:
            memory = json.load(f)
        memory[actor_id] = actor_data
        with open(MEMORY_FILE, 'w') as f:
            json.dump(memory, f, indent=4)
    except Exception as e:
        print(f"⚠️ Errore salvataggio memoria attori: {e}")
        
    # Registra l'evento nel file JSONL
    event = {
        "ip": ip,
        "type": hunt_type.replace(" ", "_").replace("📡", "").replace("🕸️", "").replace("📤", "").strip().upper(),
        "risk": risk,
        "details": finding.get("details", ""),
        "timestamp": now,
        "severity": finding.get("severity", "MEDIUM"),
        "geo": country,
        "lat": geo_data.get("lat"),
        "lon": geo_data.get("lon"),
        "asn": asn,
        "actor_name": actor_id,
        "technique": technique,
        "source": "AUTO_HUNTING"
    }
    
    try:
        with open(EVENTS_FILE, 'a') as f:
            f.write(json.dumps(event) + "\n")
    except Exception as e:
        print(f"⚠️ Errore scrittura evento: {e}")
        
    return actor_id

def integrate_hunt_finding(finding):
    """Punto di ingresso principale per integrare un finding."""
    ip = finding.get("source_ip")
    if not ip:
        return None
        
    # Arricchimento
    if enrich_ip_with_geoip:
        geo_data = enrich_ip_with_geoip(ip)
    else:
        geo_data = {"country": "N/A", "asn": "N/A", "lat": None, "lon": None}
        
    # Gestione attore
    actor_id, actor_data = get_or_create_actor(ip, geo_data.get("country"), geo_data.get("asn"))
    
    if actor_id:
        final_actor_id = update_actor_and_log(actor_id, actor_data, finding, geo_data)
        print(f"🧠 Integrato finding per {ip} nell'attore {final_actor_id}")
        return final_actor_id
        
    return None
