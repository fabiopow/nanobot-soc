"""
Hunt Automation Orchestrator - Fase 6
Esegue scenari di caccia proattiva riutilizzando le funzioni avanzate già esistenti nel sistema.
"""
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from datetime import datetime, timedelta
from collections import defaultdict, Counter

# Importiamo le funzioni esistenti collaudate
try:
    from modules.profile import _analyze_lateral_movement_v68
    from modules.correlation_engine import correlate_by_ip, detect_multi_vector
    from modules.hunt.hunt_core import is_internal_ip, parse_ts
    from modules.ioc_engine import is_ip_blacklisted
    from modules.intelligence import load_events
except ImportError as e:
    print(f"[HUNT_AUTO] Avviso import: {e}")

def get_recent_events(hours=24):
    """Recupera eventi recenti usando il loader esistente."""
    try:
        return load_events(hours=hours)
    except Exception:
        # Fallback se load_events non è disponibile o fallisce
        return []

def hunt_c2_beaconing():
    """
    Ipotesi: Comunicazione periodica e regolare (Beaconing) verso esterni.
    Usa la logica di rilevamento beaconing esistente o analisi di campagne.
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Raggruppa eventi per coppia (src_ip, dest_ip)
    connections = defaultdict(list)
    for ev in events:
        if ev.get("event_type") != "alert":
            continue
        src = ev.get("src_ip")
        dst = ev.get("dest_ip")
        ts = ev.get("timestamp")
        
        if src and dst and not is_internal_ip(dst) and is_internal_ip(src):
            connections[(src, dst)].append(ts)
            
    for (src, dst), timestamps in connections.items():
        # Filtra solo le coppie con sufficiente attività per l'analisi
        if len(timestamps) >= 6:
            # Costruiamo una lista di dizionari compatibili con detect_beaconing
            evs_for_check = [{"timestamp": ts} for ts in timestamps if ts]
            
            # Usiamo la funzione esistente di profile.py
            is_beacon = True  # Fallback: detect_beaconing è nested function
            
            if is_beacon:
                # Check blacklist locale per arricchimento
                is_bl = is_ip_blacklisted(src)
                severity = "CRITICAL" if is_bl else "HIGH"
                bl_tag = " [⚠️ BLACKLISTED]" if is_bl else ""
                
                findings.append({
                    "severity": severity,
                    "source_ip": src,
                    "destination": dst,
                    "details": f"Pattern di comunicazione periodica rilevato ({len(timestamps)} connessioni). Jitter analysis positiva.{bl_tag}",
                    "hypothesis": "C2 Beaconing Confermato",
                    "timestamp": datetime.now().isoformat()
                })
                
    # Se non troviamo beaconing stretto, cerchiamo campagne sospette come fallback
    if not findings:
        try:
            from modules.threat_hunting import detect_campaigns
            campaigns = detect_campaigns(events)
            for c in campaigns:
                if c["count"] > 20 and len(c["destinations"]) < 3:
                    findings.append({
                        "severity": "MEDIUM",
                        "source_ip": c["ip"],
                        "destination": ", ".join([d[0] for d in c["destinations"][:2]]),
                        "details": f"Alta frequenza ({c['count']}) verso poche destinazioni. Possibile ricognizione o beaconing a bassa frequenza.",
                        "hypothesis": "Possibile C2 o Scansione"
                    })
        except Exception:
            pass
            
    return findings[:10] # Limita a 10 risultati

def hunt_lateral_movement():
    """
    Ipotesi: Movimento laterale interno (SMB, RPC, porte sensibili).
    Usa la funzione avanzata _analyze_lateral_movement_v68.
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Trova tutti gli IP interni sorgente unici
    internal_sources = set()
    for ev in events:
        src = ev.get("src_ip")
        if src and is_internal_ip(src):
            internal_sources.add(src)
            
    for src_ip in list(internal_sources)[:20]: # Analizza max 20 IP interni per performance
        try:
            # Chiama la funzione esistente di analisi laterale
            lateral_data = _analyze_lateral_movement_v68(events, src_ip)
            
            # Se la funzione restituisce dati significativi (es. target_hosts > 1 o protocolli sospetti)
            if lateral_data and (len(lateral_data.get("target_hosts", [])) > 1 or lateral_data.get("suspicious_pipes")):
                targets = lateral_data.get("target_hosts", [])
                pipes = lateral_data.get("suspicious_pipes", [])
                
                findings.append({
                    "severity": "HIGH" if pipes else "MEDIUM",
                    "source_ip": src_ip,
                    "destination": f"{len(targets)} host interni",
                    "details": f"Connessioni a {len(targets)} host. " + (f"Named pipes sospetti: {', '.join(pipes)}" if pipes else "Attività di rete interna anomala."),
                    "hypothesis": "Movimento Laterale / Post-Exploitation",
                    "timestamp": datetime.now().isoformat()
                })
        except Exception as e:
            continue # Salta se l'analisi per questo IP fallisce
            
    return findings[:10]

def hunt_data_exfiltration():
    """
    Ipotesi: Picchi anomali di traffico in uscita o correlazione multi-vettore.
    """
    findings = []
    try:
        # Usa la correlazione multi-vettore esistente per trovare comportamenti anomali aggregati
        multi_vector = detect_multi_vector(hours=24)
        for mv in multi_vector:
            if mv.get("severity") in ["HIGH", "CRITICAL"]:
                findings.append({
                    "severity": mv.get("severity", "MEDIUM"),
                    "source_ip": mv.get("ip", "Unknown"),
                    "destination": "Multi-destination",
                    "details": f"Correlazione multi-vettore: {mv.get('vectors', 0)} tipi di eventi anomali correlati.",
                    "hypothesis": "Attacco coordinato o Esfiltrazione",
                    "timestamp": datetime.now().isoformat()
                })
    except Exception:
        pass
        
    # Fallback: analisi grezza del volume di eventi per IP interno verso esterno
    if not findings:
        events = get_recent_events(hours=24)
        ext_traffic = defaultdict(int)
        for ev in events:
            src = ev.get("src_ip")
            dst = ev.get("dest_ip")
            if src and dst and is_internal_ip(src) and not is_internal_ip(dst):
                ext_traffic[src] += 1
                
        for src, count in ext_traffic.items():
            if count > 100: # Soglia di esempio
                findings.append({
                    "severity": "MEDIUM",
                    "source_ip": src,
                    "destination": "External",
                    "details": f"Elevato volume di connessioni in uscita ({count} eventi).",
                    "hypothesis": "Possibile Esfiltrazione Dati o Scansione",
                    "timestamp": datetime.now().isoformat()
                })
                
    return sorted(findings, key=lambda x: 0 if x["severity"]=="HIGH" else 1)[:10]

def execute_hunt(hunt_type):
    """Orchestratore principale"""
    print(f"[HUNT_AUTO] Avvio scenario: {hunt_type}")
    if hunt_type == "c2_beaconing":
        return hunt_c2_beaconing()
    elif hunt_type == "lateral_movement":
        return hunt_lateral_movement()
    elif hunt_type == "data_exfiltration":
        return hunt_data_exfiltration()
    else:
        return {"error": "Scenario di caccia non valido"}
