# /opt/nanobot/modules/intel_extended.py

import requests
import time
from logger import log_debug, log_error
from modules.intel_advanced import build_intel_report, check_torproject
from modules.secret_loader import get_secret
from modules.intel_pulsedive import ti_pulsedive_risk
from modules.intel_urlhaus import ti_urlhaus_host
from modules.intel_crtsh import ti_crtsh_subdomains

# ============================
# API CONFIGURATION
# ============================

ABUSEIPDB_API_KEY = get_secret("ABUSEIPDB")
VT_API_KEY = get_secret("VIRUSTOTAL")
IPQS_API_KEY = get_secret("IPQS")
GN_API_KEY = get_secret("GREYNOISE")

# TIMEOUT RIDOTTO A 3: Fondamentale per non far andare il bot in "silenzio"
TIMEOUT = 3

# ============================
# CACHE SYSTEM (10 min)
# ============================

CACHE = {}
CACHE_TTL = 600

def cache_get(ip):
    item = CACHE.get(ip)
    if not item or (time.time() - item[0] > CACHE_TTL):
        return None
    return item[1]

def cache_set(ip, data):
    CACHE[ip] = (time.time(), data)

# ============================
# VISUAL & LOGIC UTILS
# ============================

def ascii_bar(value, max_value=100, length=12):
    try:
        ratio = min(max(float(value), 0), max_value) / max_value
        filled = int(ratio * length)
        return "█" * filled + "░" * (length - filled)
    except:
        return "░" * length

def ascii_mini_graph(values):
    if not values: return "░░░░░░░░░░░░"
    try:
        clean_values = [float(v) if v is not None else 0 for v in values]
        max_v = max(clean_values)
        if max_v == 0: return "░░░░░░░░░░░░"
        chars = "▁▂▃▄▅▆▇█"
        return "".join(chars[min(int((v / max_v) * (len(chars) - 1)), len(chars)-1)] for v in clean_values)
    except:
        return "░░░░░░░░░░░░"

def mitre_from_tags(tags):
    mapping = {
        "brute-force": "T1110", "phishing": "T1566", "botnet": "T1583",
        "malware": "T1059", "scanner": "T1046", "worm": "T1068"
    }
    return [mapping[t] for t in tags if t in mapping]

def classify_service(name):
    if not name: return None
    name = name.lower()
    for key, val in {"dns": "DNS", "cdn": "CDN", "proxy": "Proxy", "vpn": "VPN", "cloud": "Cloud"}.items():
        if key in name: return val
    return None

# ============================
# THREAT INTEL CONNECTORS
# ============================

def ti_abuseipdb(ip):
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        r = requests.get(url, headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=TIMEOUT)
        if r.status_code != 200: return {"ok": False}
        d = r.json().get("data", {})
        return {"ok": True, "score": d.get("abuseConfidenceScore", 0), "reports": d.get("totalReports", 0), "isp": d.get("isp")}
    except: return {"ok": False}

def ti_virustotal(ip):
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        r = requests.get(url, headers={"x-apikey": VT_API_KEY}, timeout=TIMEOUT)
        if r.status_code != 200: return {"ok": False}
        attr = r.json().get("data", {}).get("attributes", {})
        stats = attr.get("last_analysis_stats", {})
        return {"ok": True, "malicious": stats.get("malicious", 0), "reputation": attr.get("reputation", 0), "tags": attr.get("tags", [])}
    except: return {"ok": False}

def ti_ipqs(ip):
    try:
        url = f"https://ipqualityscore.com/api/json/ip/{IPQS_API_KEY}/{ip}"
        r = requests.get(url, timeout=TIMEOUT)
        d = r.json()
        return {"ok": True, "fraud": d.get("fraud_score", 0), "bot": d.get("bot_status", False)}
    except: return {"ok": False}

def ti_greynoise(ip):
    try:
        url = f"https://api.greynoise.io/v3/community/{ip}"
        r = requests.get(url, headers={"key": GN_API_KEY}, timeout=TIMEOUT)
        if r.status_code == 404: return {"ok": True, "classification": "unknown"}
        d = r.json()
        return {"ok": True, "classification": d.get("classification"), "name": d.get("name")}
    except: return {"ok": False}


# ============================
# NEW OSINT INTEGRATIONS
# ============================

def ti_pulsedive_wrapper(ip: str) -> dict:
    # Wrapper per Pulsedive integration
    return ti_pulsedive_risk(ip)

def ti_urlhaus_wrapper(ip: str) -> dict:
    # Wrapper per URLhaus integration
    return ti_urlhaus_host(ip)

def ti_crtsh_wrapper(domain: str) -> dict:
    # Wrapper per CRT.sh integration
    return ti_crtsh_subdomains(domain)

# ============================
# CORE ENGINE & REPORT BUILDER
# ============================

def build_extended_intel(ip: str) -> str:
    cached = cache_get(ip)
    if cached: return cached

    # 1. External Intelligence (CALCOLATA PER PRIMA)
    # Interroghiamo i feed esterni per avere lo score di intelligence
    abuse = ti_abuseipdb(ip)
    vt = ti_virustotal(ip)
    ipqs = ti_ipqs(ip)
    gn = ti_greynoise(ip)

    # Gestione Tor
    tor_res = check_torproject(ip)
    tor = {"ok": True, "tor": tor_res.get("listed", False) if isinstance(tor_res, dict) else False}

    # 2. Dynamic Scoring (OSINT Calculation)
    score = 0
    if abuse.get("ok"): score += min(abuse.get("score", 0), 40)
    if vt.get("ok"): score += min((vt.get("malicious", 0) * 10), 30)
    if gn.get("ok") and gn.get("classification") in ["malicious", "worm", "bot"]: score += 30
    threat_score = min(score, 100)

    # 3. Base Report (Local Engine) - ORA RICEVE LO SCORE ESTERNO
    try:
        # Passiamo threat_score a build_intel_report affinché calculate_risk lo usi
        base = build_intel_report(ip, external_score=threat_score)
    except Exception as e:
        log_error(f"Base Intel Error: {e}")
        base = f"📊 *Report Locale per {ip}*\nErrore database locale."

    # 4. BENIGN OVERRIDE
    isp = str(abuse.get("isp", "")).lower()
    gn_name = str(gn.get("name", "")).lower()
    is_known = any(x in isp for x in ["google", "cloudflare", "quad9", "akamai"]) or "google" in gn_name or gn.get("classification") == "benign"

    if is_known and "CRITICAL" not in base:
        # Nota: Questi replace lavorano sul testo generato da build_intel_report
        base = base.replace("100/100", "40/100 (Capped)").replace("CRITICO", "BASSO (Known Service)")
        mitigation = "\n⚠️ <b>Nota SOC:</b> Rischio locale mitigato. IP identificato come Servizio Pubblico/Benigno.\n"
        base = base.replace("🔥 Risk Score", f"🔥 Risk Score{mitigation}")

    # 5. Build Final Output
    ti_graph = [
        abuse.get("score", 0) if abuse.get("ok") else 0,
        (vt.get("malicious", 0)*10) if vt.get("ok") else 0,
        ipqs.get("fraud", 0) if ipqs.get("ok") else 0,
        50 if is_known else 0
    ]

    lines = [base, "", "🌐 <b>Threat Intelligence Avanzata</b>", ""]
    lines.append(f"🔥 *Threat Score*: *{threat_score}/100*")
    lines.append(f"    {ascii_bar(threat_score)} | `{ascii_mini_graph(ti_graph)}`")
    lines.append("")

    if abuse.get("ok"):
        lines.append(f"• <b>AbuseIPDB</b>: Score {abuse['score']} | Reports: `{abuse['reports']}`")
        if abuse.get("isp"): lines.append(f"  - ISP: <code>{abuse['isp']}</code>")

    if vt.get("ok"):
        lines.append(f"• <b>VirusTotal</b>: Malicious: `{vt['malicious']}` | Reputation: `{vt['reputation']}`")

    if gn.get("ok"):
        lines.append(f"• <b>GreyNoise</b>: Class: `{gn['classification']}` | Name: `{gn.get('name','N/A')}`")

    lines.append(f"• <b>Tor Project</b>: `{'Listed' if tor['tor'] else 'Clear'}`")

    svc = classify_service(gn.get("name") or abuse.get("isp"))
    if svc: lines.append(f"🔎 Service Type: <b>{svc}</b>")

    # Mappatura MITRE opzionale basata sui tag VT
    if vt.get("ok") and vt.get("tags"):
        mitre_tags = mitre_from_tags(vt['tags'])
        if mitre_tags:
            lines.append(f"🛡️ MITRE ATT&CK: `{' , '.join(set(mitre_tags))}`")

    lines.append("\n🧬 <b>Threat Fusion Summary</b>")
    if is_known:
        lines.append("L'IP è un servizio pubblico noto. Gli alert locali sono considerati <b>rumore di fondo</b>.")
    elif threat_score >= 70:
        lines.append("<b>ALTO RISCHIO:</b> Multipli indicatori esterni confermano attività malevola.")
    else:
        lines.append("Rischio esterno contenuto. Monitorare se persistono pattern anomali locali.")

    result = "\n".join(lines)
    cache_set(ip, result)
    return result
