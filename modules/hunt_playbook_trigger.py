"""
Hunt Playbook Trigger - STEP 6
Valuta i finding dell'Auto-Hunting e scatena risposte automatiche (SOAR) per minacce HIGH/CRITICAL.
"""
import os
import json
from datetime import datetime

# Importa la funzione di ban esistente e sicura
try:
    from modules.ban_manager import queue_autoban
    BAN_AVAILABLE = True
except ImportError:
    BAN_AVAILABLE = False
    print("⚠️ Avviso: ban_manager non trovato. Le azioni di blocco saranno simulate.")

EVENTS_FILE = "/opt/nanobot/data/threat_actor_events.jsonl"

# Regole di ingaggio (Rules of Engagement) per l'Auto-Hunting
ENGAGEMENT_RULES = {
    "c2_beaconing": {
        "HIGH": {"action": "ban", "duration": "24h", "reason": "Auto-Hunting: C2 Beaconing pattern confermato (HIGH)"},
        "CRITICAL": {"action": "ban", "duration": "72h", "reason": "Auto-Hunting: C2 Beaconing critico, isolamento immediato"}
    },
    "lateral_movement": {
        "HIGH": {"action": "ban", "duration": "12h", "reason": "Auto-Hunting: Movimento laterale sospetto rilevato"},
        "CRITICAL": {"action": "ban", "duration": "48h", "reason": "Auto-Hunting: Movimento laterale aggressivo, host isolato"}
    },
    "data_exfiltration": {
        "HIGH": {"action": "ban", "duration": "24h", "reason": "Auto-Hunting: Possibile esfiltrazione dati in corso"},
        "CRITICAL": {"action": "ban", "duration": "72h", "reason": "Auto-Hunting: Esfiltrazione dati massiva confermata"}
    }
}

def evaluate_and_respond(finding):
    """Valuta il finding e scatena la risposta automatica se necessario."""
    ip = finding.get("source_ip")
    severity = finding.get("severity", "MEDIUM").upper()
    hunt_type = finding.get("_hunt_type", "").lower()
    
    # Mappatura dei tipi di caccia alle regole
    rule_key = None
    for key in ENGAGEMENT_RULES.keys():
        if key in hunt_type or hunt_type in key:
            rule_key = key
            break
            
    if not rule_key or severity not in ["HIGH", "CRITICAL"]:
        return False # Nessuna azione automatica per MEDIUM/LOW o tipi non mappati
        
    rule = ENGAGEMENT_RULES[rule_key][severity]
    
    print(f"🚨 PLAYBOOK TRIGGERED: {severity} {rule_key} per IP {ip}")
    
    # Esegui l'azione
    action_taken = False
    if rule["action"] == "ban":
        if BAN_AVAILABLE:
            try:
                # queue_autoban gestisce già la coda e i duplicati in modo sicuro
                queue_autoban(
                    ip=ip,
                    reason=rule["reason"],
                    severity=severity,
                    source="AUTO_HUNTING_SOAR",
                    duration=rule["duration"]
                )
                action_taken = True
                print(f"✅ IP {ip} aggiunto alla coda di blocco ({rule['duration']}).")
            except Exception as e:
                print(f"❌ Errore durante il blocco di {ip}: {e}")
        else:
            print(f"⚠️ [SIMULAZIONE] Blocco di {ip} per {rule['duration']} (ban_manager non disponibile)")
            action_taken = True

    # Registra l'azione nel log degli eventi dell'attore
    if action_taken:
        log_soar_action(finding, rule)
        
    return action_taken

def log_soar_action(finding, rule):
    """Registra l'azione SOAR nel file degli eventi dell'attore."""
    event = {
        "ip": finding.get("source_ip"),
        "type": "SOAR_AUTO_RESPONSE",
        "risk": finding.get("risk_score", finding.get("risk", 50)),
        "details": f"Azione automatica: {rule['reason']}",
        "timestamp": datetime.now().isoformat(),
        "severity": finding.get("severity", "MEDIUM"),
        "geo": finding.get("geo", "N/A"),
        "asn": finding.get("asn", "N/A"),
        "source": "AUTO_HUNTING_SOAR",
        "action_taken": rule["action"],
        "duration": rule.get("duration", "N/A")
    }
    
    try:
        with open(EVENTS_FILE, 'a') as f:
            f.write(json.dumps(event) + "\n")
    except Exception as e:
        print(f"⚠️ Errore scrittura evento SOAR: {e}")
