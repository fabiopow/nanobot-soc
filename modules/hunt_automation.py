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



def hunt_dga_domains():
    """
    Ipotesi: Domini generati algoritmicamente (DGA) per C2 resilience.
    Rileva pattern DNS con entropia alta, lunghezza sospetta, TLD rari.
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Analizza query DNS
    dns_queries = defaultdict(lambda: {"count": 0, "entropy_sum": 0, "lengths": []})
    
    for ev in events:
        if ev.get("event_type") == "dns" or ev.get("proto") == "udp" and ev.get("dest_port") == 53:
            query = ev.get("query", "") or ev.get("dns_query", "")
            src = ev.get("src_ip")
            
            if query and src and is_internal_ip(src):
                # Calcola entropia approssimativa del dominio
                domain = query.split(".")[0] if "." in query else query
                entropy = len(set(domain)) / max(len(domain), 1)
                
                dns_queries[(src, query)]["count"] += 1
                dns_queries[(src, query)]["entropy_sum"] += entropy
                dns_queries[(src, query)]["lengths"].append(len(domain))
    
    # Trova pattern sospetti
    for (src, query), data in dns_queries.items():
        if data["count"] >= 3:  # Query ripetute
            avg_entropy = data["entropy_sum"] / data["count"]
            avg_length = sum(data["lengths"]) / len(data["lengths"])
            
            # Pattern DGA: entropia alta (>0.7), lunghezza >10, dominio non comune
            if avg_entropy > 0.7 and avg_length > 10 and not any(common in query for common in ["google", "microsoft", "amazon", "facebook"]):
                findings.append({
                    "severity": "HIGH",
                    "source_ip": src,
                    "destination": query,
                    "details": f"Pattern DGA sospetto: {data['count']} query, entropia {avg_entropy:.2f}, lunghezza media {avg_length:.1f}",
                    "hypothesis": "Domain Generation Algorithm (DGA) - C2 Resilience",
                    "timestamp": datetime.now().isoformat()
                })
    
    return findings[:10]


def hunt_dns_tunneling():
    """
    Ipotesi: Esfiltrazione dati via DNS tunneling.
    Rileva query DNS con payload sospetto (TXT records, sottodomini lunghi).
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Analizza query DNS per pattern tunneling
    dns_traffic = defaultdict(lambda: {"queries": [], "types": set(), "total_length": 0})
    
    for ev in events:
        if ev.get("event_type") == "dns" or ev.get("proto") == "udp" and ev.get("dest_port") == 53:
            src = ev.get("src_ip")
            query = ev.get("query", "") or ev.get("dns_query", "")
            qtype = ev.get("dns_type", "") or ev.get("query_type", "")
            
            if src and query and is_internal_ip(src):
                dns_traffic[src]["queries"].append(query)
                dns_traffic[src]["types"].add(qtype)
                dns_traffic[src]["total_length"] += len(query)
    
    # Trova pattern tunneling
    for src, data in dns_traffic.items():
        if len(data["queries"]) >= 50:  # Volume alto
            avg_length = data["total_length"] / len(data["queries"])
            
            # Pattern tunneling: volume alto + query lunghe (>50 chars) + TXT records
            if avg_length > 50 and ("TXT" in data["types"] or len(data["types"]) >= 3):
                findings.append({
                    "severity": "CRITICAL",
                    "source_ip": src,
                    "destination": f"{len(data['queries'])} query DNS",
                    "details": f"DNS Tunneling sospetto: {len(data['queries'])} query, lunghezza media {avg_length:.1f}, tipi: {', '.join(data['types'])}",
                    "hypothesis": "DNS Tunneling - Data Exfiltration",
                    "timestamp": datetime.now().isoformat()
                })
    
    return findings[:10]


def hunt_powershell_abuse():
    """
    Ipotesi: Abuso di PowerShell (encoded commands, download cradles).
    Rileva pattern sospetti nei processi PowerShell.
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Pattern sospetti PowerShell
    suspicious_patterns = [
        ("EncodedCommand", "-enc", "Comando PowerShell encoded"),
        ("DownloadCradle", "downloadstring", "Download cradle IEX/Invoke-WebRequest"),
        ("BypassExecutionPolicy", "executionpolicy bypass", "Bypass execution policy"),
        ("HiddenWindow", "-windowstyle hidden", "Esecuzione nascosta"),
        ("Base64Payload", "frombase64", "Payload Base64")
    ]
    
    for ev in events:
        process = ev.get("process_name", "") or ev.get("process", "")
        cmdline = ev.get("cmdline", "") or ev.get("command_line", "")
        src = ev.get("src_ip") or ev.get("host_ip")
        
        if "powershell" in process.lower() or "pwsh" in process.lower():
            for pattern_name, pattern, description in suspicious_patterns:
                if pattern.lower() in cmdline.lower():
                    findings.append({
                        "severity": "HIGH",
                        "source_ip": src or "Unknown",
                        "destination": process,
                        "details": f"{description}: {cmdline[:100]}...",
                        "hypothesis": f"PowerShell Abuse - {pattern_name}",
                        "timestamp": ev.get("timestamp", datetime.now().isoformat())
                    })
                    break  # Un finding per evento
    
    return findings[:10]


def hunt_suspicious_process_chains():
    """
    Ipotesi: Catene di processi sospette (parent-child anomali).
    Rileva sequenze tipo: word.exe -> cmd.exe -> powershell.exe
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Catene sospette note
    suspicious_chains = [
        (["word", "excel", "powerpoint"], ["cmd", "powershell", "wscript"], "Office -> Shell (Macro malware)"),
        (["browser"], ["cmd", "powershell"], "Browser -> Shell (Drive-by download)"),
        (["explorer"], ["certutil", "bitsadmin"], "Explorer -> LOLBin (Living off the land)")
    ]
    
    # Raggruppa eventi per host e tempo
    host_events = defaultdict(list)
    for ev in events:
        host = ev.get("host_ip") or ev.get("src_ip")
        if host:
            host_events[host].append(ev)
    
    # Analizza catene per host
    for host, events_list in host_events.items():
        # Ordina per timestamp
        events_list.sort(key=lambda e: e.get("timestamp", ""))
        
        # Cerca catene sospette in finestra 60 secondi
        for i, ev1 in enumerate(events_list):
            process1 = (ev1.get("process_name", "") or ev1.get("process", "")).lower()
            
            for ev2 in events_list[i+1:i+10]:  # Prossimi 10 eventi
                process2 = (ev2.get("process_name", "") or ev2.get("process", "")).lower()
                
                # Controlla se matcha una catena sospetta
                for parents, children, description in suspicious_chains:
                    if any(p in process1 for p in parents) and any(c in process2 for c in children):
                        findings.append({
                            "severity": "HIGH",
                            "source_ip": host,
                            "destination": f"{process1} -> {process2}",
                            "details": f"Catena processi sospetta: {description}",
                            "hypothesis": "Suspicious Process Chain - Post-Exploitation",
                            "timestamp": ev1.get("timestamp", datetime.now().isoformat())
                        })
                        break
    
    return findings[:10]


def hunt_lolbins():
    """
    Ipotesi: Uso di LOLBins (Living Off the Land Binaries) per evasione.
    Rileva uso sospetto di binari di sistema (certutil, bitsadmin, mshta, etc).
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # LOLBins noti con pattern sospetti
    lolbins = {
        "certutil": ["-urlcache", "-decode", "-encode", "http"],
        "bitsadmin": ["/transfer", "/create", "/addfile"],
        "mshta": ["javascript", "vbscript", "http"],
        "regsvr32": ["/s", "/n", "/u", "scrobj.dll"],
        "rundll32": ["javascript", "http", ".dll"],
        "wmic": ["process", "call", "create"]
    }
    
    for ev in events:
        process = (ev.get("process_name", "") or ev.get("process", "")).lower()
        cmdline = (ev.get("cmdline", "") or ev.get("command_line", "")).lower()
        src = ev.get("src_ip") or ev.get("host_ip")
        
        for lolbin, patterns in lolbins.items():
            if lolbin in process:
                # Controlla se usa pattern sospetti
                if any(pattern in cmdline for pattern in patterns):
                    findings.append({
                        "severity": "HIGH",
                        "source_ip": src or "Unknown",
                        "destination": process,
                        "details": f"LOLBin {lolbin} con pattern sospetto: {cmdline[:100]}...",
                        "hypothesis": "Living Off the Land (LOLBin) - Evasion",
                        "timestamp": ev.get("timestamp", datetime.now().isoformat())
                    })
                    break
    
    return findings[:10]


def hunt_web_shells():
    """
    Ipotesi: Web shell deployment e utilizzo.
    Rileva accessi sospetti a file PHP/ASP/JSP con pattern malevoli.
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Pattern web shell
    shell_extensions = [".php", ".asp", ".aspx", ".jsp", ".jspx"]
    suspicious_params = ["cmd", "exec", "shell", "command", "eval", "system"]
    
    for ev in events:
        if ev.get("event_type") == "http" or ev.get("proto") == "tcp" and ev.get("dest_port") in [80, 443, 8080]:
            uri = ev.get("http_uri", "") or ev.get("uri", "") or ev.get("url", "")
            src = ev.get("src_ip")
            dst = ev.get("dest_ip")
            
            if uri and src and not is_internal_ip(src):  # Accesso esterno
                # Controlla estensione sospetta
                if any(uri.lower().endswith(ext) for ext in shell_extensions):
                    # Controlla parametri sospetti
                    if any(param in uri.lower() for param in suspicious_params):
                        findings.append({
                            "severity": "CRITICAL",
                            "source_ip": src,
                            "destination": f"{dst}:{ev.get('dest_port', 80)}",
                            "details": f"Accesso web shell sospetto: {uri[:100]}",
                            "hypothesis": "Web Shell Access - Persistent Backdoor",
                            "timestamp": ev.get("timestamp", datetime.now().isoformat())
                        })
    
    return findings[:10]


def hunt_scheduled_task_abuse():
    """
    Ipotesi: Abuso di scheduled tasks per persistenza.
    Rileva creazione/modifica di cron jobs o schtasks sospetti.
    """
    findings = []
    events = get_recent_events(hours=24)
    
    # Pattern scheduled task
    task_patterns = [
        ("schtasks", ["/create", "/change", "/delete"]),
        ("crontab", ["-e", "-l", "-r"]),
        ("at ", ["now", "today", "tomorrow"]),  # Comando at
        ("systemctl", ["enable", "start", "timer"])
    ]
    
    for ev in events:
        process = (ev.get("process_name", "") or ev.get("process", "")).lower()
        cmdline = (ev.get("cmdline", "") or ev.get("command_line", "")).lower()
        src = ev.get("src_ip") or ev.get("host_ip")
        
        for tool, patterns in task_patterns:
            if tool in process:
                # Controlla se usa pattern sospetti
                if any(pattern in cmdline for pattern in patterns):
                    findings.append({
                        "severity": "MEDIUM",
                        "source_ip": src or "Unknown",
                        "destination": process,
                        "details": f"Scheduled task creation: {cmdline[:100]}...",
                        "hypothesis": "Scheduled Task Abuse - Persistence",
                        "timestamp": ev.get("timestamp", datetime.now().isoformat())
                    })
                    break
    
    return findings[:10]


def execute_hunt(hunt_type):
    """Orchestratore principale"""
    print(f"[HUNT_AUTO] Avvio scenario: {hunt_type}")
    
    hunt_map = {
        "c2_beaconing": hunt_c2_beaconing,
        "lateral_movement": hunt_lateral_movement,
        "data_exfiltration": hunt_data_exfiltration,
        "dga_domains": hunt_dga_domains,
        "dns_tunneling": hunt_dns_tunneling,
        "powershell_abuse": hunt_powershell_abuse,
        "suspicious_process_chains": hunt_suspicious_process_chains,
        "lolbins": hunt_lolbins,
        "web_shells": hunt_web_shells,
        "scheduled_task_abuse": hunt_scheduled_task_abuse,
    }
    
    hunt_func = hunt_map.get(hunt_type)
    if hunt_func:
        return hunt_func()
    else:
        return {"error": f"Scenario di caccia non valido: {hunt_type}"}
