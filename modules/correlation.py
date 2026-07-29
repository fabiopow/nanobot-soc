from collections import defaultdict
import ipaddress
import socket

from modules.hunt.hunt_radar import ASSET_MAP
#from modules.intelligence import load_events
from logger import log_debug

# --- NOISE FILTERS ---
IGNORE_IPS = [
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
    "192.168.1.254", "192.168.1.255",
    "224.0.0.251", "239.255.255.250"
]

NOISE_SIGNATURES = [
    "STREAM ESTABLISHED packet out of window",
    "invalid ack",
    "invalid checksum",
    "invalid record type",
    "SURICATA QUIC failed decrypt",
    "SURICATA TLS invalid record type",
    "Applayer Mismatch",
    "HTTP NF_ACCEPT"
]

# --- DOMAIN/TRAFFIC NOISE FILTERS ---
IGNORE_DOMAINS = [
    "telemetry.elastic.co",
    "api.crowdsec.net",
    "www.binarydefense.com",
    ".in-addr.arpa"
]

def is_noise(signature, domain=None):
    if not signature and not domain:
        return False
    
    # Controllo firme (esistente)
    if signature:
        sig_lower = str(signature).lower()
        if any(n.lower() in sig_lower for n in NOISE_SIGNATURES):
            return True
            
    # Controllo domini (nuovo)
    if domain:
        domain_lower = str(domain).lower()
        if any(d.lower() in domain_lower for d in IGNORE_DOMAINS):
            return True
            
    return False

# --- ASSET NAME RESOLUTION ---
def get_asset_name(ip):
    """Recupera il nome reale dalla ASSET_MAP centralizzata"""
    if ip in ASSET_MAP:
        return ASSET_MAP[ip]
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return f"🖥️ {hostname.split('.')[0].upper()}"
    except:
        return f"📱 DEVICE-{ip.split('.')[-1]}"

# --- UTILITY ---
def is_private_ip(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_private
    except:
        return True

# --- WAZUH INTEGRATION ---
import requests
from requests.auth import HTTPBasicAuth
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_URL = "https://192.168.1.52:55000"
# Credenziali Wazuh caricate da secret_loader
from modules.secret_loader import get_wazuh_user, get_wazuh_password
WAZUH_USER = get_wazuh_user()
WAZUH_PASS = get_wazuh_password()

# Cache globale per token Wazuh (evita autenticazione ripetuta)
_WAZUH_TOKEN_CACHE = None
_WAZUH_TOKEN_TIMESTAMP = 0
_WAZUH_TOKEN_TTL = 300  # 5 minuti

def get_wazuh_token():
    """Ottiene token Wazuh con cache (TTL 5 minuti)."""
    global _WAZUH_TOKEN_CACHE, _WAZUH_TOKEN_TIMESTAMP
    
    import time
    now = time.time()
    
    # Se cache valida, ritorna subito
    if _WAZUH_TOKEN_CACHE and (now - _WAZUH_TOKEN_TIMESTAMP) < _WAZUH_TOKEN_TTL:
        return _WAZUH_TOKEN_CACHE
    
    # Altrimenti richiedi nuovo token
    url = f"{WAZUH_URL}/security/user/authenticate?raw=true"
    try:
        res = requests.post(url, auth=HTTPBasicAuth(WAZUH_USER, WAZUH_PASS), verify=False, timeout=5)
        if res.status_code == 200:
            _WAZUH_TOKEN_CACHE = res.text.strip()
            _WAZUH_TOKEN_TIMESTAMP = now
            return _WAZUH_TOKEN_CACHE
    except:
        pass
    return None

def get_wazuh_agent_id(target_ip):
    token = get_wazuh_token()
    if not token: return None
    headers = {"Authorization": f"Bearer {token}"}

    try:
        url = f"{WAZUH_URL}/agents?ip={target_ip}"
        res = requests.get(url, headers=headers, verify=False, timeout=5)
        data = res.json()
        if data.get("data", {}).get("affected_items"):
            return data["data"]["affected_items"][0].get("id")

        url_all = f"{WAZUH_URL}/agents?select=id,ip,name"
        res_all = requests.get(url_all, headers=headers, verify=False, timeout=5)
        items = res_all.json().get("data", {}).get("affected_items", [])
        for a in items:
            if a.get("ip") == target_ip:
                return a.get("id")
    except:
        pass
    return None

def get_wazuh_alerts(agent_id):
    token = get_wazuh_token()
    if not token: return []
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{WAZUH_URL}/alerts?agent_id={agent_id}&limit=5&sort=-timestamp"
    try:
        res = requests.get(url, headers=headers, verify=False, timeout=5)
        if res.status_code == 200:
            return res.json().get("data", {}).get("affected_items", [])
    except:
        pass
    return []

# ============================================================
#   PERSONA‑AWARE CORRELATION ENGINE v9.5
# ============================================================
def correlate_ip(ip):
    # Importiamo esplicitamente il modulo dentro la funzione 
    # per evitare qualsiasi conflitto di scope
    import modules.intelligence as intelligence

    log_debug(f"[DIAG] === Persona Correlation per: {ip} ===")

    try:
        # Ora 'intelligence' è un riferimento locale sicuro e garantito
        raw_events = intelligence.load_events(ip_filter=ip)
        
        if not raw_events:
            return {"related": [], "summary": {}, "target_ip": ip, "brain_narrative": "No data."}

    except Exception as e:
        log_debug(f"[DIAG] Errore critico: {e}")

        return {"related": [], "summary": {}, "target_ip": ip, "brain_narrative": f"Error: {e}"}

    # ============================================================
    #   1. PERSONA ENGINE (TARGET) - v2.0 Centralized
    # ============================================================
    from modules.persona_engine import calculate_persona_status
    
    target_events = [e for e in raw_events if e.get("src_ip") == ip or e.get("dest_ip") == ip]
    target_ratio, target_status, _ = calculate_persona_status(target_events, ip_filter=ip)

    # Registra stato nel sistema Evolution
    try:
        from modules.persona_evolution import record_persona_state, load_persona_history
        from modules.persona_stability_v2 import calculate_persona_stability_v2
        
        score = 85 if "STEALTH" in target_status else 45 if "LOW_COVERAGE" in target_status else 10
        
        # Calcola PSI v2
        psi_v2_score = None
        try:
            # OTTIMIZZAZIONE: riutilizza raw_events già caricati invece di una seconda chiamata I/O pesante
            events = [e for e in raw_events if e.get("src_ip") == ip or e.get("dest_ip") == ip]
            
            # Recupera PSI precedente per smoothing
            history = load_persona_history(ip, max_days=1)
            previous_psi = history[-1].get("psi_v2", 50) if history else 50
            
            # Calcola PSI v2 con eventi
            psi_result = calculate_persona_stability_v2(
                events=events,
                drift_score=0,
                risk_score=score,
                previous_psi=previous_psi
            )
            psi_v2_score = psi_result["psi"]
        except Exception:
            pass
        
        record_persona_state(ip, target_status, target_ratio, score, psi_v2=psi_v2_score)
    except Exception:
        pass


    # --- FILTER NOISE ---
    events = []
    for e in raw_events:
        if not isinstance(e, dict): continue
        sig = e.get("alert", {}).get("signature")
        # Estraiamo il dominio se presente
        domain = e.get("dns", {}).get("rrname") or e.get("tls", {}).get("subject")

        if is_noise(sig, domain): continue 
        if e.get("dest_ip") in IGNORE_IPS or e.get("src_ip") in IGNORE_IPS: continue
        events.append(e)


    # --- [NEW FILTER: KIBANA & ADMIN EXCLUSION] ---
    events = [e for e in events if not (
        e.get("dest_port") == 5602 or
        e.get("src_ip") == "192.168.1.195"
    )]

    # ============================================================
    #   2. PEER ANALYSIS (LAN)
    # ============================================================

    peer_profiles = defaultdict(lambda: {"dns": 0, "wan": set(), "sigs": set()})

    for e in events:
        s_ip, d_ip = e.get("src_ip"), e.get("dest_ip")
        sig = e.get("alert", {}).get("signature")

        if is_noise(sig): continue

        for current_ip in [s_ip, d_ip]:
            if not current_ip: continue
            if current_ip == ip: continue
            if not is_private_ip(current_ip): continue

            if e.get("event_type") == "dns" or e.get("dest_port") == 53:
                peer_profiles[current_ip]["dns"] += 1

            if d_ip and not is_private_ip(d_ip):
                peer_profiles[current_ip]["wan"].add(d_ip)

            if sig:
                peer_profiles[current_ip]["sigs"].add(sig)

    # ============================================================
    #   3. RELATIONSHIP SCORING
    # ============================================================
    related = []
    target_sigs = peer_profiles[ip]["sigs"]

    for other_ip, profile in peer_profiles.items():
        if other_ip == ip: continue
        if other_ip in IGNORE_IPS: continue

        p_ratio = round(profile["dns"] / max(len(profile["wan"]), 1), 2)
        p_status = "🟢" if p_ratio > 0.5 else "🟠" if p_ratio > 0.1 else "🔴"

        shared_sigs = target_sigs.intersection(profile["sigs"])

        score = len(shared_sigs) * 40

        if p_status == "🔴" and target_status == "🔴 STEALTH_C2":
            score += 50

        # --- [HARDENING V9.6: PROTEZIONE ASSET INTERNI] ---
        # Se l'IP analizzato è esterno, non sporchiamo il report correlandolo 
        # a asset interni a meno che non ci sia una correlazione tecnica pesante.
        if not is_private_ip(ip) and is_private_ip(other_ip):
            if score < 80: continue 
        # --------------------------------------------------

        if score > 0 or (p_status != "🟢" and target_status != "🟢 NOMINALE"):
            related.append({
                "ip": other_ip,
                "asset_name": f"{p_status} {get_asset_name(other_ip)}",
                "score": score,
                "shared_sigs": list(shared_sigs),
                "ratio": p_ratio
            })

    # ============================================================
    #   4. NARRATIVE
    # ============================================================

    asset_label = get_asset_name(ip)

    if "🔴" in target_status:
        narrative = f"⚠️ CRITICAL: {asset_label} mostra pattern di tunneling (Ratio: {target_ratio}). "
    else:
        narrative = f"L'host {asset_label} mostra un comportamento {target_status}. "

    if related:
        top_peer = sorted(related, key=lambda x: x['score'], reverse=True)[0]
        narrative += f"Correlazione forte con {top_peer['asset_name']} via shared patterns."

    # ============================================================
    #   5. RETURN
    # ============================================================

    agent_id = get_wazuh_agent_id(ip)

    return {
        "target_ip": ip,
        "asset_label": asset_label,
        "persona_status": target_status,
        "dns_ratio": target_ratio,
        "narrative": narrative,
        "related": sorted(related, key=lambda x: x["score"], reverse=True)[:5],
        "wazuh_data": {
            "agent_id": agent_id,
            "alerts": get_wazuh_alerts(agent_id) if agent_id else [],
            "status": "active" if agent_id else "none"
        }
    }

def get_ntlm_targets(events, target_ip):
    """Estrae i target degli alert NTLM/Auth per la vista correlata."""
    targets = []
    auth_keywords = ['NTLM', 'LOGIN', 'AUTH', 'KRB5', 'SMB']
    
    auth_alerts = [e for e in events if e.get('event_type') == 'alert' and 
                   any(x in str(e.get('alert', {}).get('signature', '')).upper() for x in auth_keywords)]
    
    for alert in auth_alerts:
        dest_ip = alert.get('dest_ip')
        if dest_ip and dest_ip != target_ip:
            targets.append({
                'ip': dest_ip,
                'port': alert.get('dest_port'),
                'signature': alert.get('alert', {}).get('signature')
            })
    
    unique_targets = []
    seen = set()
    for t in targets:
        if t['ip'] not in seen:
            unique_targets.append(t)
            seen.add(t['ip'])
    return unique_targets[:5]
