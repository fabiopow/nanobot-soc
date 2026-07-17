#!/usr/bin/env python3
"""
Inietta 3 eventi multi-vettore per simulare un attacco complesso.
Triggera la Difesa Autonoma al prossimo ciclo di cron.
"""

import json
import sys
from datetime import datetime

sys.path.insert(0, '/opt/nanobot')

from modules.threat_logger import log_threat_event

def inject_test_attack():
    """Inietta 3 eventi correlati per lo stesso IP."""
    
    test_ip = "203.0.113.99"
    
    print(f"🎯 Iniezione attacco multi-vettore per IP: {test_ip}")
    print("=" * 60)
    
    # Evento 1: Suricata Alert (severity HIGH)
    event1 = {
        "ip": test_ip,
        "type": "SURICATA_ALERT",
        "risk": 85,
        "severity": "HIGH",
        "geo": "RU",
        "asn": "AS12345",
        "details": "ET EXPLOIT Attempted Administrator Privilege Gain",
        "mitre": {
            "tactic": "Privilege Escalation",
            "technique": "T1068",
            "name": "Exploitation for Privilege Escalation"
        },
        "actor_name": "TA-TEST-MULTI-VECTOR"
    }
    
    # Evento 2: JA3 Suspicious (severity CRITICAL)
    event2 = {
        "ip": test_ip,
        "type": "JA3_SUSPICIOUS",
        "risk": 95,
        "severity": "CRITICAL",
        "geo": "RU",
        "asn": "AS12345",
        "details": "Malware C2 JA3 fingerprint detected",
        "mitre": {
            "tactic": "Command and Control",
            "technique": "T1573",
            "name": "Encrypted Channel"
        },
        "actor_name": "TA-TEST-MULTI-VECTOR"
    }
    
    # Evento 3: DNS Anomaly (severity HIGH)
    event3 = {
        "ip": test_ip,
        "type": "DNS_ANOMALY",
        "risk": 75,
        "severity": "HIGH",
        "geo": "RU",
        "asn": "AS12345",
        "details": "Suspicious DNS query to known malicious domain",
        "mitre": {
            "tactic": "Command and Control",
            "technique": "T1071",
            "name": "Application Layer Protocol"
        },
        "actor_name": "TA-TEST-MULTI-VECTOR"
    }
    
    # Inietta i 3 eventi
    events = [event1, event2, event3]
    
    for i, event in enumerate(events, 1):
        success = log_threat_event(event)
        if success:
            print(f"✅ Evento {i}/3 iniettato: {event['type']} (risk: {event['risk']})")
        else:
            print(f"❌ Errore iniezione evento {i}")
            return False
    
    print("=" * 60)
    print(f"✅ Tutti e 3 gli eventi iniettati con successo!")
    print(f"⏱️  La Difesa Autonoma scatterà al prossimo ciclo di cron (max 2 minuti)")
    print(f"📋 Monitora i log con: tail -f /opt/nanobot/logs/autonomous_defense.log")
    
    return True

if __name__ == "__main__":
    inject_test_attack()
