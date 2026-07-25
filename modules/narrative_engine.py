# /opt/nanobot/modules/narrative_engine.py
import ipaddress
import datetime
from collections import defaultdict

# Import interni
try:
    from modules.asn import asn_lookup
except ImportError:
    def asn_lookup(ip): return {"org": "Unknown"}

try:
    from modules.correlation import calculate_beacon_jitter
except ImportError:
    def calculate_beacon_jitter(ts): return 0.5

def classify_lan_role(ip, port):
    """Assegna un ruolo logico al traffico interno (Dal tuo Backup)"""
    if ip.endswith(('.1', '.254')): return "GATEWAY/INFRA"
    mgmt_map = {
        22: "Management (SSH)", 3389: "Management (RDP)",
        445: "FileSharing (SMB)", 2049: "Storage (NFS)",
        80: "Web-UI (HTTP)", 443: "Web-UI (HTTPS)",
        8080: "Web-UI (Alt)", 8443: "Web-UI (Alt)"
    }
    if port in mgmt_map: return mgmt_map[port]
    if port == 53: return "Internal-DNS"
    if port == 123: return "Time-Sync"
    return "Other-Internal"

def is_private_ip(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_private
    except:
        return True

def analyze_persistence(events):
    """Analisi persistenza (Dal tuo Backup)"""
    import numpy as np
    timestamps = []
    for e in events:
        ts_raw = e.get('timestamp_nso') or e.get('timestamp')
        try:
            if isinstance(ts_raw, (int, float)): timestamps.append(float(ts_raw))
            elif isinstance(ts_raw, str):
                ts_clean = ts_raw.split(".")[0].replace('Z', '')
                timestamps.append(datetime.datetime.fromisoformat(ts_clean).timestamp())
        except: continue
    if len(timestamps) < 10: return "⏱️ **Persistenza**: Campionamento in corso."
    timestamps = sorted(timestamps)
    jitter_score = calculate_beacon_jitter(timestamps)
    deltas = np.diff(timestamps)
    avg_interval = np.mean(deltas)
    if jitter_score > 0.8:
        if avg_interval < 1: return f"🔥 **Persistenza Alta**: Raffica (Burst) ogni {avg_interval:.2f}s."
        return f"⚠️ **Persistenza Alta**: Ciclo regolare ogni {int(avg_interval)}s (Beaconing)."
    return "🕒 **Persistenza Normale**: Traffico organico."

def generate_narrative(events, has_wan=False, score=0, target_ip=None, tags=None, context_hint=None):
    # --- [RECOVERY & CLEANUP] ---
    if tags is None: tags = []
    if not isinstance(events, list): events = []
    events = [e for e in events if isinstance(e, dict)]
    if not events: return ""

    # Identificazione IP
    actual_ip = str(target_ip) if target_ip and str(target_ip) != "None" else "Unknown"
    actual_tags = [t.upper() for t in tags]
    is_docker = "DOCKER" in actual_tags or ".195" in actual_ip or ".196" in actual_ip

    lines = []
    extra_score = 0
    self_traffic_count = 0

    # --- 1. FILTRO & CATEGORIZZAZIONE ---
    internal_traffic = []
    wan_traffic = []
    docker_subnets = ["172.17.", "172.18.", "172.19.", "172.20."]

    detected_alerts = []
    dns_queries = set()
    wan_destinations = set()
    cloud_clusters = defaultdict(int)

    for e in events:
        if not isinstance(e, dict): continue # Salta se non è un dizionario
        d_ip = e.get('dest_ip', '')
        d_port = int(e.get('dest_port') or 0)

        if d_ip == actual_ip or d_ip in ["127.0.0.1", "::1", "0.0.0.0"]:
            self_traffic_count += 1
            continue

        if 'alert' in e and isinstance(e['alert'], dict):
            sig_name = e['alert'].get('signature') or e['alert'].get('category') or "Unknown Alert"
            detected_alerts.append(sig_name)

        if e.get('event_type') == 'dns' or d_port == 53:
            query = e.get('dns', {}).get('rrname')
            if query: dns_queries.add(query)

        is_docker_internal = any(sub in d_ip for sub in docker_subnets)
        if is_private_ip(d_ip) or is_docker_internal:
            internal_traffic.append(e)
        else:
            wan_traffic.append(e)
            wan_destinations.add(d_ip)

    filtered_events = internal_traffic + wan_traffic
    total_relevant = len(filtered_events)
    if total_relevant == 0:
        return f"📝 *Analisi Narrativa: {actual_ip}*\n🏠 Host silente o traffico non classificato."

    # --- 2. PERSONA ENGINE CORE LOGIC (🧬 NEW) ---
    dns_ev = sum(1 for e in filtered_events if e.get('event_type') == 'dns' or e.get('dest_port') == 53)
    tls_ev = sum(1 for e in filtered_events if e.get('tls') or e.get('dest_port') == 443)
    
    # Calcolo DNS Ratio (Cuore del Persona Engine)
    # Un host sano che naviga ha quasi sempre 1 query DNS per ogni sessione TLS o destinazione WAN
    dns_ratio = round(dns_ev / max(len(wan_destinations), 1), 2)
    
    # Classificazione Persona
    persona_status = "🟢 NOMINALE"
    persona_reason = "Traffico coerente con risoluzione DNS."
    
    if len(wan_destinations) > 5:
        if dns_ratio < 0.2:
            persona_status = "🔴 STEALTH_C2"
            persona_reason = "Comunicazione diretta massiva senza DNS (Pattern C2/Tunnel)."
        elif dns_ratio < 0.5:
            persona_status = "🟠 LOW_COVERAGE"
            persona_reason = "Molteplici destinazioni WAN prive di risoluzione DNS."
    elif dns_ev == 0 and len(wan_destinations) > 0:
        persona_status = "🟡 SOSPETTO"
        persona_reason = "Attività WAN senza alcuna traccia DNS."

    # --- 3. ANALISI ASN & CLUSTERING ---
    for ip in wan_destinations:
        asn_data = asn_lookup(ip)
        owner = asn_data.get('org', 'OTHER').upper()
        if "AMAZON" in owner or "AWS" in owner: friendly = "Amazon"
        elif "GOOGLE" in owner: friendly = "Google"
        elif "CLOUDFLARE" in owner: friendly = "Cloudflare"
        elif "AKAMAI" in owner: friendly = "Akamai"
        else: friendly = owner.split()[0].replace(',', '').capitalize()
        cloud_clusters[friendly] += 1

    # --- 4. SEZIONE ALERT & RISK SCORING ---
    if detected_alerts:
        lines.append("\n🚨 **ALERT DI SICUREZZA RILEVATI:**")
        risk_multiplier = 0.4 if "INFRA-CORE" in actual_tags else 0.7 if is_docker else 2.0 if "GUEST" in actual_tags else 1.0
        for alert in list(set(detected_alerts))[:5]:
            a_up = alert.upper()
            if is_docker and any(x in a_up for x in ["EXTERNAL IP LOOKUP", "DYNDNS", "APT USER-AGENT"]):
                lines.append(f"  • {alert} (Profilo Fidato: Ignorato)")
                continue
            lines.append(f"  • {alert}")
            base_score = 70 if any(x in a_up for x in ["EXPLOIT", "SHELLCODE", "MALWARE", "RCE"]) else 15
            extra_score += (base_score * risk_multiplier)

    # --- 5. COMPOSIZIONE FINALE (v8.9 - PERSONA INTEGRATED) ---
    from modules.hunt.hunt_radar import ASSET_MAP
    top_service = ASSET_MAP.get(actual_ip, "DOCKER HOST" if is_docker else "GENERIC HOST")
    
    if len(wan_traffic) == 0:
        intro = f"🔒 **HOST ISOLATO**: `{actual_ip}` ({top_service}) opera esclusivamente in rete locale."
    else:
        status_summary = "opera in regime nominale" if persona_status == "🟢 NOMINALE" else "mostra deriva comportamentale"
        intro = f"🌐 **WAN-FACING**: `{actual_ip}` ({top_service}) {status_summary}."

    lines.insert(0, intro)
    
    # Iniezione Box Persona Engine
    lines.append("\n🧬 **PERSONA ENGINE INTELLIGENCE**")
    lines.append(f"  • Status: {persona_status}")
    lines.append(f"  • Insight: {persona_reason}")
    lines.append(f"  • DNS/WAN Ratio: `{dns_ratio}`")

    lines.append(f"\n🏗️ **SCOPE:** `{top_service}` ({actual_ip})")
    if context_hint:
        lines.append(f"💡 **Analisi Relazionale:** {context_hint.replace('|', '•')}")

    if wan_destinations:
        sorted_clusters = sorted(cloud_clusters.items(), key=lambda x: x[1], reverse=True)
        cluster_info = ", ".join([f"{k}:{v}" for k, v in sorted_clusters[:3]])
        lines.append(f"🌐 **WAN DEST:** `{len(wan_destinations)}` hosts (Top: `{cluster_info}`)")

    # Ratios ricalcolati
    lan_p = (len(internal_traffic) / total_relevant * 100)
    wan_p = (len(wan_traffic) / total_relevant * 100)
    lines.append(f"📊 **RATIOS:** DNS `{dns_ev/total_relevant*100:.1f}%` | TLS `{tls_ev/total_relevant*100:.1f}%` | LAN/WAN `{lan_p:.0f}/{wan_p:.0f}%`")
    lines.append(analyze_persistence(filtered_events))

    # Mappa LAN
    lan_roles = defaultdict(set)
    for e in internal_traffic:
        ip = e.get('dest_ip')
        if not ip:
            continue  # Salta eventi senza IP di destinazione
        role = classify_lan_role(ip, int(e.get('dest_port') or 0))
        lan_roles[role].add(ip)
    if lan_roles:
        lines.append("\n🏠 **MAPPA RELAZIONI LAN:**")
        for role, ips in lan_roles.items():
            lines.append(f"  • {role}: `{', '.join(list(ips)[:2])}`")

    # Verdetto Finale Sincronizzato
    final_risk = max(score, extra_score)
    
    # --- [WHITELIST INFRASTRUTTURALE] ---
    # Forza un punteggio basso per servizi DNS pubblici noti per evitare falsi positivi
    known_dns = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"]
    if actual_ip in known_dns:
        final_risk = 5
    # --- [FINE WHITELIST] ---
    
    # Critical Floor: se persona è critica, lo score non scende sotto 80/50
    elif "🔴" in persona_status: 
        final_risk = max(final_risk, 80)
    elif "🟠" in persona_status: 
        final_risk = max(final_risk, 50)

    status_icon = "✅" if final_risk < 45 else "⚠️" if final_risk < 75 else "🚨"
    report = [
        "\n🧠 **SOC Brain Intelligence Report (v8.9-PERSONA)**",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        "\n".join(lines),
        f"\n{status_icon} **VERDETTO IA: {persona_status.split()[1]}**",
        f"📊 **Risk Score:** {final_risk}/100"
    ]
    
    # Ricalcola un bonus IA basato sul rischio per arricchire il triage
    ia_bonus = min(30, int(final_risk * 0.3))
    
    return ("\n".join(report), ia_bonus)    

def get_soc_story(events, ip): return generate_narrative(events, target_ip=ip)

def build_narrative(ip, events=None, *args):
    """Assicura compatibilità con nanobot.py (V3.9)"""
    if events is None:
        events = []
    # Forza il passaggio dei parametri nominativi
    return generate_narrative(events, target_ip=ip)

def get_coherent_prophecy(score, status_label, is_behavior_shift=False):
    """Genera la 'profezia' finale dell'Oracolo basata sui dati tecnici."""
    if score < 20:
        return "Il flusso è armonico. L'host opera nel silenzio della norma."
    elif score < 45:
        return "Attività ordinaria con lievi fluttuazioni. Nessuna deriva critica rilevata."
    elif score < 75:
        if is_behavior_shift:
            return "⚠️ Mutazione rilevata: l'host ha cambiato natura o destinazione. Monitorare."
        return "⚠️ Turbolenza nel traffico: pattern insoliti suggeriscono un'analisi manuale."
    else:
        return "🚨 Anomalie critiche: il comportamento diverge drasticamente dalla baseline. Possibile compromissione."
