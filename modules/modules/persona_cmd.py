import os
import uuid
import logging
import ipaddress
import requests
import time
import urllib3
from collections import Counter
from modules.correlation import correlate_ip, get_wazuh_token, WAZUH_URL, get_wazuh_agent_id
from modules.assets import get_asset_role
from modules.intelligence import load_events
from modules.remediation import are_kill_process, are_isolate_host, are_block_ip, are_rollback

# Disabilita i warning SSL per le API di Wazuh (certificati self-signed)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configurazione Audit Log
audit_logger = logging.getLogger('XDR_Audit')
audit_logger.setLevel(logging.INFO)
handler = logging.FileHandler('logs/xdr_audit.log')
formatter = logging.Formatter('[%(asctime)s] %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
handler.setFormatter(formatter)
audit_logger.addHandler(handler)
AUDIT_LOG_PATH = "logs/xdr_audit.log"

def log_xdr_action(user, action, target, token, status, detail=""):
    """
    Fase 10: Registra ogni azione ARE nel log di audit.
    """
    log_entry = f"AUTH: {user} | ACTION: {action} | TARGET: {target} | TOKEN: {token} | STATUS: {status} | DETAIL: {detail}"
    audit_logger.info(log_entry)

def get_soft_recommendations(ip, score, ratio, pid):
    """
    Fase 8/9: Policy Engine & Soft Automation.
    Genera suggerimenti cliccabili basati sulle policy.
    """
    rec = ["\n🤖 **Suggerimenti del Copilota:**"]
    
    # Policy R1: DNS Exfiltration / C2
    if ratio == 0.0:
        rec.append(f"• 🔌 *Sospetto C2*: Isola l'host -> `/isolate {ip}`")
    
    # Policy R2: High Risk Process
    if score > 70:
        rec.append(f"• 💀 *Pericolo*: Termina processo {pid} -> `/kill {ip} {pid}`")
    
    # Policy R3: General Investigation
    if score <= 70:
        rec.append(f"• 🧪 *Triage*: Ispeziona flussi L7 -> `/persona_l7 {ip}`")
        
    return "\n".join(rec)

# ============================================================
#    WAZUH PROCESS ENUMERATION
# ============================================================
def get_agent_processes(agent_id):
    """Estrae i processi con log di debug avanzato."""
    token = get_wazuh_token()
    if not token or not agent_id:
        print(f"[DEBUG] Fallito: Token presente? {bool(token)} | AgentID: {agent_id}")
        return None
    
    headers = {"Authorization": f"Bearer {token}"}
    # Proviamo a togliere il sort e il limit per vedere se l'API risponde meglio
    url = f"{WAZUH_URL}/syscollector/{agent_id}/processes"

    try:
        res = requests.get(url, headers=headers, verify=False, timeout=5)
        print(f"[DEBUG] Chiamata API per Agent {agent_id} - Status Code: {res.status_code}")
        
        if res.status_code == 200:
            data = res.json()
            items = data.get("data", {}).get("affected_items", [])
            print(f"[DEBUG] Processi trovati: {len(items)}")
            return items
        else:
            print(f"[DEBUG] Errore API Wazuh: {res.text}")
    except Exception as e:
        print(f"[WAZUH] Errore critico durante la chiamata: {e}")
    return None

# ============================================================
#    /persona <IP> - VERSIONE POTENZIATA (BINDING L7)
# ============================================================
def get_persona_report(ip):
    """Genera un report rapido su identità comportamentale + processi OS con lookup live."""
    data = correlate_ip(ip)
    role = get_asset_role(ip) or "Standard Host"
    status = data["persona_status"]
    ratio = data["dns_ratio"]

    # 1.5 Calcolo Tendenza (confronto con storico risk_score)
    trend_line = ""
    try:
        with open("/opt/nanobot/data/persona_risk.json", "r") as f:
            risk_data = json.load(f)
        history = risk_data.get(ip, [])
        if len(history) >= 2:
            # Usa risk_score: più basso = migliore
            current_risk = float(history[-1].get("risk_score", 50))
            old_risk = float(history[-2].get("risk_score", 50))
            delta = current_risk - old_risk
            
            if delta < -5:
                trend_line = f"📈 **Trend:** ↗️ in miglioramento (risk {old_risk:.0f} → {current_risk:.0f})"
            elif delta > 5:
                trend_line = f"📉 **Trend:** ↘️ in peggioramento (risk {old_risk:.0f} → {current_risk:.0f})"
            else:
                trend_line = f"➡️ **Trend:** stabile (risk {current_risk:.0f})"
    except Exception:
        trend_line = ""

    # 1. Verdetto SOC
    if "STEALTH" in status:
        verdict, insight = "comportamento compatibile con Tunneling/C2", "Assenza totale di DNS → comunicazioni dirette verso IP esterni."
    elif "LOW_COVERAGE" in status:
        verdict, insight = "copertura DNS insufficiente", "Molte destinazioni WAN senza risoluzione DNS."
    else:
        verdict, insight = "comportamento regolare", "Traffico coerente con risoluzione DNS standard."

    # 2. Lookup Dinamico Agent ID
    agent_id = None
    token = get_wazuh_token()

    if token:
        headers = {"Authorization": f"Bearer {token}"}
        url_id = f"{WAZUH_URL}/agents?ip={ip}&select=id"
        try:
            r_id = requests.get(url_id, headers=headers, verify=False, timeout=5)
            if r_id.status_code == 200:
                items = r_id.json().get("data", {}).get("affected_items", [])
                if items:
                    agent_id = items[0].get("id")
                    print(f"[DEBUG] IP {ip} mappato correttamente all'Agent ID: {agent_id}")
        except Exception as e:
            print(f"[DEBUG] Eccezione durante lookup ID: {e}")

    # 3. BINDING FINALE L7: Integrazione Mappatura Processi ↔ Sockets
    proc_lines = []
    if agent_id:
        # Chiamiamo la funzione di mappatura reale già presente nel file!
        l7_map = persona_l7_map(ip)
        # Estraiamo solo le linee delle connessioni attive per non appesantire il report
        if "🔗 Process ↔ Socket Mapping" in l7_map:
            connections = l7_map.split("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")[-1].strip()
            proc_lines.append("\n🔗 **CONNESSIONI ATTIVE L7 (Process ↔ Socket)**")
            proc_lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            proc_lines.append(connections)
        else:
            proc_lines.append("\n📦 **ACTIVE PROCESSES:** Nessuna connessione di rete attiva rilevata.")
    else:
        proc_lines.append("\n📦 **ACTIVE PROCESSES:** Agent ID non trovato o offline.")

    # 4. Composizione Report Finale
    report = [
        f"👤 **PERSONA DOSSIER: {data['asset_label']}**",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        f"🏷️ **Ruolo:** `{role}`",
        f"🧬 **Behavior Class:** {status}",
        f"📉 **DNS Ratio:** `{ratio}`",
    ]
    
    if trend_line:
        report.append(trend_line)
    
    report.extend([
        "",
        "🔍 **Verdetto Rapido:**",
        f"• L'host mostra **{verdict}**.",
        f"• Insight: {insight}",
        "",
        *proc_lines,
        "",
        "📡 **Nota:** Questo comando analizza comportamento (L4) + processi (L7).",
        f"Per analisi profonda o attribuzione minaccia: `/persona_attribution {ip}`"
    ])

    return "\n".join(report)

# ============================================================
#    WAZUH NETWORK SOCKETS (Fase 5)
# ============================================================
def get_wazuh_sockets(agent_id):
    """Ritorna i socket (porte) visti da syscollector per un agent."""
    token = get_wazuh_token()
    if not token or not agent_id:
        return []

    headers = {"Authorization": f"Bearer {token}"}
    # CAMBIATO: usiamo /ports invece di /netaddr
    url = f"{WAZUH_URL}/syscollector/{agent_id}/ports?limit=500"

    try:
        res = requests.get(url, headers=headers, verify=False, timeout=5)
        if res.status_code == 200:
            # Ritorna gli affected_items (la lista di porte/connessioni)
            return res.json().get("data", {}).get("affected_items", [])
    except Exception as e:
        print(f"[WAZUH] Errore API ports: {e}")
    return []


# ============================================================
#    L7 MAPPING: PROCESS <-> SOCKET
# ============================================================
def persona_l7_map(ip):
    """
    L7 Deep Map v2.2 - Raggruppamento intelligente per rischio
    Mostra connessioni raggruppate con label, ignora socket malformed/LISTEN
    """
    data = correlate_ip(ip)
    role = get_asset_role(ip) or "Standard Host"
    status = data.get("persona_status", "UNKNOWN")
    ratio = data.get("dns_ratio", 0.0)

    # Label IP noti
    IP_LABELS = {
        "149.154.167.92": "Telegram",
        "149.154.166.110": "Telegram",
        "4.207.247.138": "Microsoft OneDrive",
        "4.207.247.137": "Microsoft Services",
        "5.135.102.81": "Supremo Remote",
        "192.168.1.195:8096": "Jellyfin Media",
        "192.168.1.195:3000": "Gitea/Dev",
        "192.168.1.155:22": "SOC SSH",
        "192.168.1.52:1514": "Wazuh Manager",
        "150.171.28.11": "Microsoft Edge",
        "150.171.28.10": "Microsoft Bing",
        "170.33.12.244": "Microsoft Services",
        "4.176.49.0": "Windows Activity",
        "8.211.36.15": "Alibaba Cloud",
        "185.199.109.153": "GitHub Pages",
        "93.43.233.100": "Dynamic DNS",
        "74.242.255.116": "External Service",
        "104.18.22.222": "Cloudflare CDN",
        "192.178.194.94": "Google Services",
        "23.216.150.138": "Akamai CDN"
    }

    # Label processi Windows speciali
    WINDOWS_SPECIAL_PIDS = {
        "0": "System Idle Process",
        "4": "System (Kernel)"
    }

    # Recupera agent e processi
    agent_id = get_wazuh_agent_id(ip)
    if not agent_id:
        return f"❌ Nessun agent Wazuh associato a {ip}."

    processes = get_agent_processes(agent_id) or []
    sockets = get_wazuh_sockets(agent_id) or []

    # Mappa PID -> processo
    proc_by_pid = {str(p.get("pid")): p for p in processes if p.get("pid")}

    # Raggruppa connessioni per processo
    from collections import defaultdict
    process_connections = defaultdict(lambda: defaultdict(list))

    for s in sockets:
        remote_data = s.get("remote", {})
        r_ip = remote_data.get("ip") or s.get("remote.ip")
        r_port = remote_data.get("port") or s.get("remote.port")
        pid = str(s.get("pid"))
        local_port = s.get("local", {}).get("port") or s.get("local.port")

        if not pid:
            continue

        # FILTRO: Skip connessioni malformed o LISTEN
        if not r_ip or r_ip in ["::", "0.0.0.0", "None", "", ":::None"]:
            continue
        if r_port is None or str(r_port) == "None":
            continue

        # FILTRO: Skip PID kernel (0=Idle, 4=System) - socket mal mappati da Wazuh
        if pid in ["0", "4"]:
            continue

        # Skip loopback
        if r_ip.startswith(("127.", "0.0.0.0", "::1")):
            continue

        dest_key = f"{r_ip}:{r_port}"
        process_connections[pid][dest_key].append({
            "local_port": local_port,
            "protocol": s.get("protocol", "TCP")
        })

    # Costruisci output raggruppato per rischio
    out = []
    out.append(f"🧬 **L7 DEEP MAP v2.2: {role} ({ip})**")
    out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    out.append(f"🧬 Persona: {status} — DNS Ratio: {ratio}")
    out.append("")

    if not process_connections:
        out.append("⚠️ Nessuna connessione di rete attiva rilevata.")
        return "\n".join(out)

    # Statistiche
    total_connections = sum(len(conns) for pid_conns in process_connections.values() for conns in pid_conns.values())
    unique_destinations = set()
    for pid_conns in process_connections.values():
        unique_destinations.update(pid_conns.keys())

    out.append(f"📊 **Statistiche:** {len(process_connections)} processi | {total_connections} connessioni | {len(unique_destinations)} destinazioni")
    out.append("")

    # Classifica connessioni per rischio
    suspicious = []  # 🔴 IP esterni non labelizzati (potenzialmente sconosciuti)
    attention = []   # 🟠 Servizi cloud/esterni generici
    normal = []      # 🟢 IP labelizzati o locali

    for pid, destinations in process_connections.items():
        proc_info = proc_by_pid.get(pid, {})
        proc_name = proc_info.get("name") or WINDOWS_SPECIAL_PIDS.get(pid, "Unknown")
        proc_user = proc_info.get("user", "n/a")

        for dest_key, conns in destinations.items():
            dest_ip = dest_key.split(":")[0]
            label = IP_LABELS.get(dest_key) or IP_LABELS.get(dest_ip) or ""
            
            is_local = dest_ip.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31."))
            
            conn_info = {
                'pid': pid,
                'proc_name': proc_name,
                'proc_user': proc_user,
                'dest_key': dest_key,
                'count': len(conns),
                'label': label,
                'is_local': is_local
            }
            
            # Classificazione euristica
            if is_local or label:
                normal.append(conn_info)
            elif not label and not is_local:
                # IP esterno senza label = sospetto
                suspicious.append(conn_info)
            else:
                attention.append(conn_info)

    # Output raggruppato per rischio
    if suspicious:
        out.append("🔴 **SOSPETTI** (IP esterni non identificati)")
        out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        for conn in suspicious[:5]:  # Max 5 per non appesantire
            count_str = f" ×{conn['count']}" if conn['count'] > 1 else ""
            out.append(f"  • **{conn['proc_name']}** (PID {conn['pid']}) → {conn['dest_key']}{count_str}")
        if len(suspicious) > 5:
            out.append(f"  _...e altri {len(suspicious) - 5}_")
        out.append("")

    if attention:
        out.append("🟠 **ATTENZIONE** (Servizi cloud/esterni)")
        out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        for conn in attention[:5]:
            count_str = f" ×{conn['count']}" if conn['count'] > 1 else ""
            label_str = f" [{conn['label']}]" if conn['label'] else ""
            out.append(f"  • **{conn['proc_name']}** → {conn['dest_key']}{label_str}{count_str}")
        if len(attention) > 5:
            out.append(f"  _...e altri {len(attention) - 5}_")
        out.append("")

    if normal:
        out.append("🟢 **NORMALI** (IP identificati o locali)")
        out.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        for conn in normal[:10]:
            icon = "🏠" if conn['is_local'] else "🌐"
            count_str = f" ×{conn['count']}" if conn['count'] > 1 else ""
            label_str = f" [{conn['label']}]" if conn['label'] else ""
            out.append(f"  {icon} **{conn['proc_name']}** → {conn['dest_key']}{label_str}{count_str}")
        if len(normal) > 10:
            out.append(f"  _...e altri {len(normal) - 10}_")
        out.append("")

    # Riepilogo
    out.append(f"📊 **Riepilogo:** {len(suspicious)} sospetti | {len(attention)} attenzione | {len(normal)} normali")
    out.append("")
    out.append(f"💡 Per analisi dettagliata: `/hunt {ip}` | `/persona_attribution {ip}`")

    return "\n".join(out)


def filter_lan_ips(raw_ips):
    """Filtra solo gli IP privati (LAN/VPN) ignorando mDNS e broadcast."""
    clean = []
    ignore = ["224.0.0.251", "255.255.255.255", "0.0.0.0"]
    for ip in raw_ips:
        if ip in ignore: continue
        try:
            if ipaddress.ip_address(ip).is_private:
                clean.append(ip)
        except: continue
    # Ritorna lista ordinata numericamente
    return sorted(clean, key=lambda x: ipaddress.ip_address(x))

# ============================================================
#    /persona_all, _top, _matrix, _map
# ============================================================

def get_all_personas():
    import json
    # FIX CRITICO: Legge dai file JSON pre-calcolati invece di queryare Elasticsearch.
    # Risolve definitivamente il blocco N+1 e il timeout della dashboard (< 10ms).
    try:
        with open("/opt/nanobot/data/persona_risk.json", "r") as f:
            risk_data = json.load(f)
    except Exception:
        risk_data = {}

    lines = ["🧬 **PERSONA OVERVIEW (Top Internal & VPN)**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]

    # Raccogli tutti gli IP LAN con il loro status
    lan_entries = []
    for ip, history in risk_data.items():
        # Filtra solo IP LAN
        if not ip.startswith(("192.168.", "10.", "172.")):
            continue

        latest = history[-1] if history else {}
        psi = latest.get("psi", 50)
        risk_level = latest.get("risk_level", "UNKNOWN")

        if psi < 30 or risk_level == "HIGH":
            status = "🔴 CRITICAL"
            priority = 1
        elif psi < 60 or risk_level == "MEDIUM":
            status = "🟠 SUSPICIOUS"
            priority = 2
        else:
            status = "🟢 NORMAL"
            priority = 3

        label = "🔐 VPN Client" if ip.startswith("10.8.0.") else "🖥️ Internal Host"
        
        lan_entries.append({
            'ip': ip,
            'status': status,
            'priority': priority,
            'psi': psi,
            'label': label
        })

    # Ordina per priorità (CRITICAL → SUSPICIOUS → NORMAL), poi per PSI crescente
    lan_entries.sort(key=lambda x: (x['priority'], x['psi']))

    # Conta per categoria
    critical_count = sum(1 for e in lan_entries if e['priority'] == 1)
    suspicious_count = sum(1 for e in lan_entries if e['priority'] == 2)
    normal_count = sum(1 for e in lan_entries if e['priority'] == 3)
    total_lan = len(lan_entries)

    # Mostra i top 10
    count = 0
    for entry in lan_entries[:10]:
        lines.append(f"{entry['status']} **{entry['label']}** (`{entry['ip']}`) — Score `{entry['psi']:.0f}`")
        count += 1

    if count == 0:
        lines.append("ℹ️ _Nessun dato persona recente trovato per IP LAN._")
    else:
        # Riepilogo intelligente
        lines.append("")
        lines.append(f"📊 **Riepilogo:** {critical_count} CRITICAL, {suspicious_count} SUSPICIOUS, {normal_count} NORMAL")
        if total_lan > 10:
            lines.append(f"⚠️ _Mostrati i top 10 su {total_lan} IP LAN. Usa /persona <ip> per dettagli._")

    return "\n".join(lines)


def compare_personas(ip1, ip2):
    d1, d2 = correlate_ip(ip1), correlate_ip(ip2)
    s1, s2 = d1["persona_status"], d2["persona_status"]
    r1, r2 = d1["dns_ratio"], d2["dns_ratio"]
    role1 = get_asset_role(ip1) or "Standard Host"
    role2 = get_asset_role(ip2) or "Standard Host"
    
    # Recupera risk score dallo storico
    import json
    try:
        with open("/opt/nanobot/data/persona_risk.json", "r") as f:
            risk_data = json.load(f)
        risk1 = risk_data.get(ip1, [{}])[-1].get("risk_score", 0) if risk_data.get(ip1) else 0
        risk2 = risk_data.get(ip2, [{}])[-1].get("risk_score", 0) if risk_data.get(ip2) else 0
    except:
        risk1, risk2 = 0, 0

    lines = ["🧬 **PERSONA COMPARISON**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", ""]
    
    # Tabella comparativa
    lines.append("```")
    lines.append("┌─────────────┬────────────────────┬────────────────────┐")
    lines.append("│ Metrica     │ IP 1               │ IP 2               │")
    lines.append("├─────────────┼────────────────────┼────────────────────┤")
    lines.append(f"│ IP          │ {ip1:<18} │ {ip2:<18} │")
    lines.append(f"│ Ruolo       │ {role1[:18]:<18} │ {role2[:18]:<18} │")
    lines.append(f"│ Status      │ {s1[:18]:<18} │ {s2[:18]:<18} │")
    lines.append(f"│ DNS Ratio   │ {str(r1)[:18]:<18} │ {str(r2)[:18]:<18} │")
    lines.append(f"│ Risk Score  │ {risk1:<18.0f} │ {risk2:<18.0f} │")
    lines.append("└─────────────┴────────────────────┴────────────────────┘")
    lines.append("```")
    lines.append("")
    
    # Verdetto
    lines.append("📊 **Verdetto:**")
    score_map = {"🟢": 1, "🟠": 2, "🔴": 3}
    sc1, sc2 = score_map.get(s1[0], 0), score_map.get(s2[0], 0)

    if sc1 > sc2: 
        lines.append(f"⚠️ `{ip1}` ({d1['asset_label']}) è più sospetto.")
    elif sc2 > sc1: 
        lines.append(f"⚠️ `{ip2}` ({d2['asset_label']}) è più sospetto.")
    else: 
        lines.append("ℹ️ Comportamento simile.")
    
    return "\n".join(lines)


def persona_top(limit=5):
    events = load_events()
    raw_ips = set([e.get("src_ip") for e in events if e.get("src_ip")] + 
                  [e.get("dest_ip") for e in events if e.get("dest_ip")])
    
    scored = []
    for ip in filter_lan_ips(raw_ips):
        data = correlate_ip(ip)
        sev = 3 if "🔴" in data["persona_status"] else 2 if "🟠" in data["persona_status"] else 1
        scored.append((sev, data["dns_ratio"], data["asset_label"], ip, data["persona_status"]))

    scored.sort(reverse=True)
    lines = ["🔥 **TOP HOST SOSPETTI**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for s, r, l, ip, st in scored[:limit]:
        lines.append(f"{st} **{l}** (`{ip}`) — Ratio `{r}`")
    return "\n".join(lines)

def persona_matrix():
    # Implementazione rapida usando il filtro pulito
    events = load_events()
    raw_ips = set([e.get("src_ip") for e in events if e.get("src_ip")] + 
                  [e.get("dest_ip") for e in events if e.get("dest_ip")])
    
    lines = ["📊 **PERSONA MATRIX**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for ip in filter_lan_ips(raw_ips):
        data = correlate_ip(ip)
        lines.append(f"{data['persona_status']} `{ip}` — Ratio `{data['dns_ratio']}` — {data['asset_label']}")
    return "\n".join(lines)

def persona_map():
    events = load_events()
    raw_ips = set([e.get("src_ip") for e in events if e.get("src_ip")] + 
                  [e.get("dest_ip") for e in events if e.get("dest_ip")])
    
    lines = ["🗺️ **PERSONA MAP**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for ip in filter_lan_ips(raw_ips):
        data = correlate_ip(ip)
        icon = "🔴" if "STEALTH" in data["persona_status"] else "🟠" if "LOW" in data["persona_status"] else "🟢"
        lines.append(f"{icon} `{ip}` → {data['asset_label']}")
    return "\n".join(lines)

def persona_watch(ip, cycles=3, delay=5):
    last_status = None
    lines = [f"🛰️ **WATCH: {ip}**", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"]
    for _ in range(cycles):
        data = correlate_ip(ip)
        if data["persona_status"] != last_status:
            lines.append(f"🔄 {time.strftime('%H:%M:%S')} → {data['persona_status']}")
            last_status = data["persona_status"]
        time.sleep(delay)
    return "\n".join(lines)

def persona_attribution(ip):
    """
    Threat Attribution Engine (Fase 6 + 8)
    Identifica il processo sospetto e suggerisce azioni ARE basate sulle policy.
    """
    data = correlate_ip(ip)
    status = data.get("persona_status", "UNKNOWN")
    ratio = data.get("dns_ratio", 0.0)
    label = data.get("asset_label", ip)

    agent_id = get_wazuh_agent_id(ip)
    if not agent_id:
        return f"❌ Nessun agent Wazuh associato a {ip}."

    processes = get_agent_processes(agent_id) or []
    sockets = get_wazuh_sockets(agent_id) or []

    proc_by_pid = {str(p.get("pid")): p for p in processes if p.get("pid")}
    score = {}

    # Definizione whitelist fuori dal ciclo per efficienza
    WHITELISTED_PROCESSES = [
        "msedge.exe", "onedrive.exe", "telegram.exe", "svchost.exe", "system",
        "kodi.exe", "emule.exe", "wazuh-agent.exe", "putty.exe", "supremo.exe"
    ]

    for s in sockets:
        remote_data = s.get("remote", {})
        r_ip = remote_data.get("ip") or s.get("remote.ip")
        r_port = remote_data.get("port") or s.get("remote.port")
        pid = str(s.get("pid"))

        if not r_ip or r_ip.startswith(("127.", "0.0.", "::", "192.168.", "10.", "172.")):
            continue

        # --- LOGICA DI SCORING (DENTRO IL CICLO) ---
        if ratio == 0.0:
            score[pid] = score.get(pid, 0) + 45
        if r_port not in [80, 443, 22, 3389, 5938, 1514]:
            score[pid] = score.get(pid, 0) + 20

        # Penalità e Bonus (ora correttamente nel loop)
        pname = proc_by_pid.get(pid, {}).get("name", "").lower()
        if any(x in pname for x in ["python", "powershell", "cmd.exe", "temp", "base64", "nc", "nmap"]):
            score[pid] = score.get(pid, 0) + 35
        
        if pname in WHITELISTED_PROCESSES:
            score[pid] = score.get(pid, 0) - 15

    if not score:
        return f"ℹ️ Nessun processo con attività WAN sospetta identificato su {ip}."

    suspect_pid = max(score, key=score.get)
    suspect = proc_by_pid.get(suspect_pid, {})
    pname = suspect.get("name") or "unknown_process"
    user = suspect.get("user", "n/a")
    cpu = suspect.get("cpu", 0)

    final_score = score[suspect_pid]
    confidence = min(99, final_score)
    mitre = "T1071.001 (Web C2)" if ratio == 0.0 else "T1041 (Exfiltration)"

    recommendations = get_soft_recommendations(ip, final_score, ratio, suspect_pid)

    return "\n".join([
        f"⚠️ **THREAT ATTRIBUTION REPORT: {label} ({ip})**",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        f"🔍 Processo sospetto: `{pname}` (PID {suspect_pid})",
        f"👤 Utente: `{user}` | 🔥 CPU: {cpu}%",
        "",
        "📡 **Analisi Euristica:**",
        f"• Status: `{status}`",
        f"• DNS/Traffic Ratio: `{ratio}`",
        f"• Score Aggregato: `{final_score}`",
        "",
        f"🧩 MITRE ATT&CK: **{mitre}**",
        f"🎯 Confidence Score: **{confidence}%**",
        "",
        recommendations,
        "",
        f"💡 *Per analisi profonda:* `/persona_l7 {ip}`"
    ])

# ============================================================
#    RESET PERSONA (Pulizia Cache)
# ============================================================
def persona_reset(ip):
    """
    Rimuove il file di cache del profilo per un determinato IP,
    forzando il bot a ricalcolarlo al prossimo comando /profile.
    """
    cache_path = f"/opt/nanobot/cache/last_profile_{ip}.json"
    
    if os.path.exists(cache_path):
        try:
            os.remove(cache_path)
            return f"✅ Profilo per `{ip}` rimosso. Il bot ricalcolerà il dossier alla prossima analisi."
        except Exception as e:
            return f"❌ Errore durante la rimozione del file di cache: {e}"
    else:
        return f"⚠️ Nessun file di cache trovato per `{ip}` (Path: {cache_path})."

# Dizionario per memorizzare le azioni in sospeso
PENDING_ACTIONS = {}

def create_pending_action(func_name, *args):
    """
    Registra un'azione e restituisce un ID unico per la conferma.
    """
    action_id = str(uuid.uuid4())[:8]  # Usiamo i primi 8 caratteri per comodità
    PENDING_ACTIONS[action_id] = {"func": func_name, "args": args}
    
    # Messaggio di avviso basato sulla funzione
    desc = f"{func_name} su {args[0]}"
    return (
        "⚠️ **CONFERMA AZIONE CRITICA**\n"
        f"Azione: `{desc}`\n"
        f"Token: `{action_id}`\n\n"
        f"Per eseguire, digita: `/confirm {action_id}`"
    )

def execute_confirm(action_id, user_name="fabiopow"):
    """
    Esegue l'azione ARE pendente dopo la verifica del token.
    Fase 10: Registra sia i successi che i tentativi falliti nell'Audit Log.
    """
    # 1. Controllo validità Token
    if action_id not in PENDING_ACTIONS:
        # Registriamo il fallimento per scopi di sicurezza (es. brute force del token)
        log_xdr_action(user_name, "ARE_CONFIRM_FAIL", "UNKNOWN", action_id, "FAILED",
                       "Token non valido o scaduto")
        return "❌ **Errore**: Token scaduto o non valido."

    # 2. Recupero dati azione
    action = PENDING_ACTIONS.pop(action_id)
    func_name = action["func"]
    args = action["args"]
    target = args[0]

    # 3. Esecuzione azione
    try:
        result = execute_are(func_name, args, user_name, action_id)
        return result
    except Exception as e:
        log_xdr_action(user_name, func_name, target, action_id, "FAILED", str(e))
        return f"❌ **Errore durante l'esecuzione**: {e}"

# ============================================================
# API: /api_profile <IP>
# ============================================================
def cmd_api_profile(parts):
    if len(parts) < 2:
        return "Uso: /api_profile <IP>"

    ip = parts[1]
    return generate_profile_api(ip)

# ============================================================
# Mappatura comandi reali ARE
# ============================================================
commands = {
    "ARE_KILL": lambda pid: are_kill_process(pid, force=True),
    "ARE_ISOLATE": lambda ip, force=False: are_isolate_host(ip, force=force),
    "ARE_BLOCK_IP": are_block_ip,
    "ARE_ROLLBACK": are_rollback,

    # API custom
}

# ============================================================
# Esecuzione e Logging ARE
# ============================================================
def execute_are(func_name, args, user_name, action_id):
    result = commands[func_name](*args)

    # Analisi esito per l'Audit
    status = "SUCCESS" if "Errore" not in result and "❌" not in result else "FAILED"

    # Registrazione nel log
    log_xdr_action(user_name, func_name, args[0], action_id, status, result)

    return f"{result}\n\n📑 *Azione registrata nell'Audit Log.*"

def _read_audit_lines():
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
    with open(AUDIT_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        return f.readlines()

def audit_last(n=10):
    """Mostra le ultime N azioni ARE dal log."""
    lines = _read_audit_lines()
    if not lines:
        return "📭 Nessuna azione registrata nell'Audit Log."
    tail = lines[-int(n):] # Assicuriamo che n sia intero
    return "📑 **Ultime azioni XDR (Audit Log):**\n\n" + "".join(tail)

def audit_search_ip(ip):
    """Filtra il log per IP target."""
    lines = _read_audit_lines()
    if not lines:
        return "📭 Nessuna azione registrata."
    hits = [l for l in lines if f"TARGET: {ip}" in l]
    if not hits:
        return f"🔍 Nessuna azione trovata per IP `{ip}`."
    # Limitiamo a 15 per evitare limiti caratteri Telegram
    return f"📑 **Ultime azioni per IP {ip}:**\n\n" + "".join(hits[-15:])

def audit_search_user(user):
    """Filtra il log per utente (AUTH)."""
    lines = _read_audit_lines()
    if not lines:
        return "📭 Nessuna azione registrata."
    hits = [l for l in lines if f"AUTH: {user}" in l]
    if not hits:
        return f"🔍 Nessuna azione trovata per utente `{user}`."
    return f"📑 **Ultime azioni per utente {user}:**\n\n" + "".join(hits[-15:])

def audit_stats():
    """Statistiche sintetiche sulle azioni ARE."""
    lines = _read_audit_lines()
    if not lines:
        return "📭 Nessuna azione registrata."

    actions = []
    status = []

    for l in lines:
        parts = l.split("|")
        a = s = None
        for p in parts:
            p = p.strip()
            if p.startswith("ACTION:"):
                a = p.replace("ACTION:", "").strip()
            if p.startswith("STATUS:"):
                s = p.replace("STATUS:", "").strip()
        if a: actions.append(a)
        if s: status.append(s)

    c_actions = Counter(actions)
    c_status = Counter(status)

    out = ["📊 **XDR Audit Stats:**", "━━━━━━━━━━━━━━━━━━━━━━"]
    out.append("🔹 **Azioni per tipo:**")
    for k, v in c_actions.items():
        out.append(f"  • {k}: `{v}`")
    
    out.append("\n🔸 **Esiti complessivi:**")
    for k, v in c_status.items():
        emoji = "✅" if "SUCCESS" in k else "❌"
        out.append(f"  • {emoji} {k}: `{v}`")

    return "\n".join(out)

# ============================================================
# API: /api/profile?ip=<IP>
# Genera file JSON statico nella cache
# ============================================================
import json
import os
from modules.naming_engine import get_asset_info

CACHE_DIR = "/opt/nanobot/cache"

def generate_profile_api(ip):
    asset = get_asset_info(ip) or {}

    out = {
        "ip": ip,
        "hostname": asset.get("hostname"),
        "os": asset.get("os"),
        "mac": asset.get("mac"),
        "persona_type": asset.get("type"),
        "first_seen": asset.get("first_seen"),
        "last_seen": asset.get("last_seen")
    }

    path = os.path.join(CACHE_DIR, f"asset_{ip}.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)

    return f"API profile generated for {ip}: {path}"
