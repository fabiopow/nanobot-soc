# modules/hunt/hunt_core.py

import ipaddress
import logging
from datetime import datetime
from statistics import median
from modules.osint import osint_lookup
from modules.profile import calculate_dns_anomaly      # Persona Engine (per future use / coerenza)
from modules.risk_score import calculate_risk          # Risk Engine v4.1
from modules.intelligence import load_events           # Event Loader

# -------------------------
# Utility base & Noise Reduction
# -------------------------

def parse_ts(ts_str):
    if not ts_str or not isinstance(ts_str, str):
        return None
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except Exception:
        return None

def is_internal_ip(ip):
    """
    Ritorna True se l'IP è privato, loopback, multicast,
    broadcast o IPv6 (non supportato in questa analisi).
    """
    if not ip or not isinstance(ip, str):
        return True

    ip_s = ip.strip()

    # Esclusione rapida IPv6 e Broadcast comune
    if ":" in ip_s or ip_s.endswith(".255") or ip_s == "255.255.255.255":
        return True

    try:
        ip_obj = ipaddress.ip_address(ip_s)
        return (
            ip_obj.is_private or      # 10.x, 172.16-31.x, 192.168.x
            ip_obj.is_loopback or     # 127.0.0.1
            ip_obj.is_multicast or    # 224.x.x.x
            ip_obj.is_link_local      # 169.254.x.x
        )
    except Exception:
        # Se non è un IP valido (es. un dominio), lo consideriamo esterno/da analizzare
        return False

CLOUD_HINTS = [
    "microsoft", "azure", "google", "cloudflare", "akamai",
    "amazon", "aws", "cdn", "telegram", "whatsapp", "facebook"
]

SUSPICIOUS_KEYWORDS = [
    "c2", "cnc", "cobalt", "trojan", "malware", "rat",
    "backdoor", "bruteforce", "brute force", "scan", "portscan"
]

SUSPICIOUS_PORTS = {444, 8080, 8443, 53, 3389, 22}

# -------------------------
# OSINT engine
# -------------------------

def enrich_osint(ip, cache):
    if ip in cache:
        return cache[ip]
    try:
        o = osint_lookup(ip)
    except Exception:
        o = {}
    cache[ip] = o
    return o

def classify_endpoint(ip, osint_data):
    if is_internal_ip(ip):
        return "INTERNAL_SHADOW"

    provider = str(osint_data.get("provider", "")).lower()
    risk = str(osint_data.get("risk_label", "")).lower()

    if any(h in provider for h in CLOUD_HINTS):
        if "high" in risk:
            return "CLOUD_THREAT"
        return "CLOUD_SHADOW"

    if "high" in risk or "medium" in risk:
        return "EXTERNAL_THREAT"

    return "EXTERNAL_UNKNOWN"

# -------------------------
# Temporal engine
# -------------------------

def temporal_pattern_from_events(events, ip_key="ip", filter_ip=None):
    timestamps = []

    for e in events:
        if filter_ip and e.get(ip_key) != filter_ip:
            continue
        raw = e.get("raw", [])
        for ev in raw:
            ts = ev.get("@timestamp") or ev.get("timestamp")
            dt = parse_ts(ts)
            if dt:
                timestamps.append(dt)

    if len(timestamps) < 4:
        return {
            "desc": "Traffico sporadico",
            "median": None,
            "jitter": None,
            "score": 5,
        }

    timestamps = sorted(timestamps)
    intervals = []
    for i in range(1, len(timestamps)):
        delta = (timestamps[i] - timestamps[i-1]).total_seconds()
        if delta > 0:
            intervals.append(delta)

    if len(intervals) < 3:
        return {
            "desc": "Connessioni non sufficienti per pattern chiaro",
            "median": None,
            "jitter": None,
            "score": 10,
        }

    m = median(intervals)
    diffs = [abs(x - m) for x in intervals]
    jitter = median(diffs)

    if m < 30 and jitter < m * 0.3:
        return {
            "desc": f"Beaconing molto frequente (~{int(m)}s, jitter {int(jitter)}s)",
            "median": m,
            "jitter": jitter,
            "score": 30,
        }
    if m < 120 and jitter < m * 0.4:
        return {
            "desc": f"Beaconing periodico (~{int(m)}s, jitter {int(jitter)}s)",
            "median": m,
            "jitter": jitter,
            "score": 25,
        }
    if m < 600:
        return {
            "desc": f"Connessioni periodiche (~{int(m)}s)",
            "median": m,
            "jitter": jitter,
            "score": 15,
        }
    return {
        "desc": "Pattern temporale non chiaramente periodico",
        "median": m,
        "jitter": jitter,
        "score": 5,
    }

# -------------------------
# Attacker scoring engine
# -------------------------
def score_attacker_candidate(e, osint_cache):
    """
    XDR-Fusion v4.2 - Integrated Radar & SOC Brain Sync
    """
    ip = e.get("ip")
    if not ip:
        return 0, {}

    # 1. OSINT preventivo
    o = {}
    if not is_internal_ip(ip):
        o = enrich_osint(ip, osint_cache)
    
    ext_score = o.get("threat_score", 0) if isinstance(o.get("threat_score"), int) else 0

    # 2. Caricamento eventi (Ottimizzato a 5k per il Radar)
    events_data = e.get('all_events')
    if not events_data:
        events_data = load_events(ip_filter=ip, minutes=10, limit=5000)

    # 3. Calcolo Risk Score con il nuovo Engine
    score = 0
    try:
        risk_result = calculate_risk(ip=ip, external_score=ext_score)
        
        # PRELEVIAMO LO SCORE DAL RISULTATO
        score = risk_result.get("score", 0)

        # --- FIX RADAR SYNC ---
        # Se ci sono alert IDS (come NTLM o Telegram API) nel radar,
        # lo score non deve essere 0.
        has_alerts = any(ev.get('alert') for ev in events_data)

        if has_alerts and score < 40:
            # Se Suricata ha urlato, diamo un minimo di MEDIUM (42) per sincronia col SOC Brain
            score = 42 
        elif len(events_data) > 1000 and score == 0:
            score = 15

    except Exception as err:
        logging.error(f"[hunt_core] Errore critico RiskScore: {err}")
        score = 0

    # IMPORTANTE: Ritorniamo sia lo score che l'oggetto OSINT
    return score, o

def pick_top_attacker(events):
    candidates = []
    osint_cache = {}

    for e in events:
        ip = e.get("ip")
        if not ip:
            continue
        res = score_attacker_candidate(e, osint_cache)
        if not res:
            continue
        s, o = res
        candidates.append({
            "ip": ip,
            "score": s,
            "event": e,
            "osint": o,
            "all_events": events
        })

    if not candidates:
        return None

    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[0]

# -------------------------
# Internal trace engine
# -------------------------

def internal_trace(events, attacker_ip):
    traces = []
    internal_stats = {}

    for e in events:
        ip = e.get("ip", "")
        dsts = e.get("destinations", [])
        ev_types = [str(c).lower() for c in e.get("event_type", [])]
        protos = [str(p).lower() for p in e.get("proto", [])]
        count = e.get("count", 0)

        if attacker_ip in dsts and is_internal_ip(ip):
            st = internal_stats.setdefault(ip, {"total": 0, "rdp": 0, "ssh": 0, "dns": 0, "quic": 0, "tls": 0})
            st["total"] += count

            sigs = [str(s).lower() for s in e.get("signatures", [])]
            if any("3389" in s or "rdp" in s for s in sigs):
                st["rdp"] += count
            if any("22" in s or "ssh" in s for s in sigs):
                st["ssh"] += count
            if "dns" in ev_types:
                st["dns"] += count
            if "quic" in ev_types or "quic" in protos:
                st["quic"] += count
            if "tls" in ev_types:
                st["tls"] += count

    if not internal_stats:
        return ["Nessuna attività interna significativa dopo il contatto."]

    ordered = sorted(internal_stats.items(), key=lambda x: x[1]["total"], reverse=True)

    for ip, st in ordered[:3]:
        line = f"L'host {ip} ha generato {st['total']} eventi dopo il contatto"
        details = []
        if st["rdp"] > 0: details.append(f"{st['rdp']} tentativi RDP")
        if st["ssh"] > 0: details.append(f"{st['ssh']} tentativi SSH")
        if st["dns"] > 0: details.append(f"{st['dns']} richieste DNS")
        if st["quic"] > 0: details.append(f"{st['quic']} eventi QUIC")
        if st["tls"] > 0: details.append(f"{st['tls']} eventi TLS")
        if details: line += " (" + ", ".join(details) + ")"
        line += "."
        traces.append(line)

    return traces

# -------------------------
# MITRE engine
# -------------------------

def mitre_from_events(attacker_event, internal_traces):
    tags = set()
    sigs = [str(s).lower() for s in attacker_event.get("signatures", [])]
    ev_types = [str(c).lower() for c in attacker_event.get("event_type", [])]

    if "tls" in ev_types or "quic" in ev_types:
        tags.add("T1071.001 (Application Layer Protocol: Web Protocols)")
        tags.add("T1105 (Ingress Tool Transfer)")
    if any("scan" in s or "portscan" in s for s in sigs):
        tags.add("T1046 (Network Service Discovery)")
    if any("bruteforce" in s or "brute force" in s for s in sigs):
        tags.add("T1110 (Brute Force)")
    if "dns" in ev_types:
        tags.add("T1071.004 (Application Layer Protocol: DNS)")

    for line in internal_traces:
        l = line.lower()
        if "rdp" in l or "3389" in l: tags.add("T1021.001 (Remote Services: Remote Desktop Protocol)")
        if "ssh" in l or "22" in l: tags.add("T1021.004 (Remote Services: SSH)")

    return sorted(list(tags))

# -------------------------
# Executive helpers (Unified Badging)
# -------------------------

def risk_badge_from_score(score):
    """Funzione unificata per tutti i moduli hunt_*"""
    if score >= 85: return "🔴 CRITICAL"
    if score >= 70: return "🔴 HIGH"
    if score >= 40: return "🟠 MEDIUM"
    if score >= 15: return "🟡 LOW"
    return "⚪ INFO"

def super_risk_badge(score):
    """Alias per retrocompatibilità con engine ultra"""
    return risk_badge_from_score(score)

def classify_label(code):
    mapping = {
        "EXTERNAL_THREAT": "🔴 External Threat Actor",
        "CLOUD_THREAT": "🔴 Cloud Threat Endpoint",
        "CLOUD_SHADOW": "🟠 Cloud Shadow Endpoint",
        "INTERNAL_SHADOW": "🟡 Internal Shadow Actor",
        "EXTERNAL_UNKNOWN": "🟢 External Unknown Endpoint",
    }
    return mapping.get(code, "🟢 Unclassified Endpoint")

# -------------------------
# Normalization Helpers (ULTRA Patch)
# -------------------------

def normalize_quic_item(item):
    """Sana una singola voce di tunnel (sia essa tupla o dict)"""
    if isinstance(item, tuple):
        return {
            "src_ip": item[0],
            "dest_ip": item[1],
            "score": item[2] if len(item) > 2 else 0.0,
            "proto": "QUIC",
            "events": item[3] if len(item) > 3 and isinstance(item[3], int) else 1
        }
    return item

def normalize_mitre_list(m_input):
    if not m_input: return []
    output = set()
    stack = [m_input]
    while stack:
        curr = stack.pop()
        if isinstance(curr, list):
            stack.extend(curr)
        elif isinstance(curr, str) and curr.strip():
            output.add(curr)
    return sorted(list(output))

# -------------------------
# Super-Correlation engine
# -------------------------

def correlate_entities(trace_obj, deep_list, tunnel_quic_list):
    """
    Versione ULTRA: gestisce dati RAW non uniformi e filtra il traffico interno (Noise Reduction).
    """
    entities = {}

    # 1. Normalizziamo e FILTRIAMO i tunnel (rimuovendo destinazioni interne/broadcast)
    clean_tunnels = []
    for t in (tunnel_quic_list or []):
        norm_t = normalize_quic_item(t)
        if not is_internal_ip(norm_t.get("dest_ip")):
            clean_tunnels.append(norm_t)

    # 2. TRACE
    if trace_obj:
        ip = trace_obj["ip"]
        e = entities.setdefault(ip, {
            "trace_score": 0.0, "deep_score": 0.0, "tunnel_score": 0.0,
            "class": None, "patterns": set(), "mitre": set(),
        })
        e["trace_score"] = trace_obj["score"]
        osint = trace_obj.get("osint") or {}
        e["class"] = classify_endpoint(ip, osint)

        temporal = temporal_pattern_from_events([trace_obj["event"]], ip_key="ip", filter_ip=ip)
        e["patterns"].add(temporal["desc"])

        internal_traces = internal_trace(trace_obj.get("all_events", []), ip)
        mitre_tags = mitre_from_events(trace_obj["event"], internal_traces)
        for m in mitre_tags:
            e["mitre"].add(m)

    # 3. DEEP
    for s in (deep_list or []):
        ip = s.get("ip")
        if not ip: continue
        e = entities.setdefault(ip, {
            "trace_score": 0.0, "deep_score": 0.0, "tunnel_score": 0.0,
            "class": None, "patterns": set(), "mitre": set(),
        })
        e["deep_score"] = max(e["deep_score"], s.get("score", 0.0))
        if not e["class"]:
            e["class"] = classify_endpoint(ip, s.get("osint", {}))

        raw_events = s.get("data", {}).get("events", [])
        temporal = temporal_pattern_from_events(raw_events, ip_key="destinations", filter_ip=ip)
        e["patterns"].add(temporal["desc"])

    # 4. TUNNEL (Solo quelli filtrati)
    for tun in clean_tunnels:
        ip = tun.get("src_ip")
        if not ip:
            continue
        e = entities.setdefault(ip, {
            "trace_score": 0.0, "deep_score": 0.0, "tunnel_score": 0.0,
            "class": None, "patterns": set(), "mitre": set(),
        })
        e["tunnel_score"] = max(e["tunnel_score"], tun["score"])
        e["patterns"].add(f"QUIC tunnel sospetto verso {tun['dest_ip']}")

    # 5. Calcolo finale
    correlated = []
    for ip, v in entities.items():
        super_score = (
            v["trace_score"] * 0.5 +
            v["deep_score"] * 0.3 +
            v["tunnel_score"] * 0.2
        )
        badge = risk_badge_from_score(super_score)

        correlated.append({
            "ip": ip,
            "trace_score": v["trace_score"],
            "deep_score": v["deep_score"],
            "tunnel_score": v["tunnel_score"],
            "super_score": super_score,
            "badge": badge,
            "class": v["class"] or "EXTERNAL_UNKNOWN",
            "patterns": sorted(list(v["patterns"])),
            "mitre": normalize_mitre_list(list(v["mitre"])),
            "tunnels": [t for t in clean_tunnels if t.get("src_ip") == ip]
        })

    correlated.sort(key=lambda x: x["super_score"], reverse=True)
    return correlated

def get_risk_color(score):
    if score >= 50: return "red"
    if score >= 25: return "orange"
    return "green"
