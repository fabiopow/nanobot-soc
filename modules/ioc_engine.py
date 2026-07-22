from datetime import datetime
# modules/ioc_engine.py
import os
import re
import socket
import ipaddress
from typing import Dict, Any, List, Union

from modules.intel_basic import detect_ioc
from modules.asn import asn_lookup
from modules.whois_engine import run_whois

BLACKLIST_PATH = "/opt/nanobot/data/blacklists/master_blacklist.txt"

# --- LOGICA DI REPUTAZIONE (CIDR-Aware) ---
_local_blacklist_objects: List[Union[ipaddress.IPv4Network, ipaddress.IPv4Address]] = []

def load_blacklists():
    """Carica la blacklist trasformando ogni riga in un oggetto IP o Network."""
    global _local_blacklist_objects
    if os.path.exists(BLACKLIST_PATH):
        new_objects = []
        try:
            with open(BLACKLIST_PATH, "r") as f:
                for line in f:
                    item = line.strip()
                    if not item: continue
                    try:
                        # Gestisce IP singoli e CIDR (strict=False per reti non standard)
                        new_objects.append(ipaddress.ip_network(item, strict=False))
                    except ValueError:
                        continue 
            _local_blacklist_objects = new_objects
            print(f"[IOC-Engine] Caricati {len(_local_blacklist_objects)} oggetti (IP/Subnet) malevoli.")
        except Exception as e:
            print(f"[IOC-Engine] Errore caricamento blacklist: {e}")

def _check_reputation(ip_str: str) -> bool:
    """Verifica se l'IP appartiene a una qualsiasi rete o IP in blacklist."""
    try:
        # Rimuove eventuali /32 o spazi prima del check
        clean_ip = ip_str.split('/')[0].strip()
        target_ip = ipaddress.ip_address(clean_ip)
        for network in _local_blacklist_objects:
            if target_ip in network:
                return True
    except ValueError:
        pass
    return False

# Inizializza al caricamento del modulo
load_blacklists()

# --- CLASSIFICAZIONE E ARRICCHIMENTO ---

def _classify_ioc(value: str) -> str:
    v = value.strip()
    if re.match(r"^CVE-\d{4}-\d{4,7}$", v, re.IGNORECASE): return "cve"
    if "@" in v and " " not in v: return "email"

    # Protezione CIDR: evita che sottoreti vengano scambiate per URL
    if "/" in v and not v.lower().startswith("http"):
        parts = v.split("/")
        if len(parts) == 2 and parts[1].isdigit():
            return "ip"

    if "://" in v or v.lower().startswith(("http://", "https://")): return "url"
    if ("/" in v or "?" in v) and "." in v and " " not in v: return "url"
    
    return detect_ioc(v)

def _enrich_ip(ip: str) -> Dict[str, Any]:
    asn = asn_lookup(ip) or {}
    who = run_whois(ip) or ""
    who_short = "\n".join(who.splitlines()[:10]) if who else ""
    is_malicious = _check_reputation(ip)
    return {
        "asn": asn,
        "whois_short": who_short,
        "malicious": is_malicious
    }

def _enrich_domain(domain: str) -> Dict[str, Any]:
    who = run_whois(domain) or ""
    who_short = "\n".join(who.splitlines()[:10]) if who else ""
    rdns = None
    try:
        rdns = socket.gethostbyname(domain)
    except Exception:
        rdns = None
    return {"whois_short": who_short, "resolved_ip": rdns}

def _enrich_url(url: str) -> Dict[str, Any]:
    m = re.match(r"^(?P<scheme>https?://)?(?P<host>[^/]+)(?P<path>/.*)?$", url, re.IGNORECASE)
    host = m.group("host") if m else url
    path = m.group("path") or "/"
    dom_enrich = _enrich_domain(host)
    suspicious = []
    if any(k in path.lower() for k in ["login", "admin", "shell", "cmd", "gate", "panel"]):
        suspicious.append("Path contiene keyword sensibili.")
    if "?" in path:
        suspicious.append("Presenza di query string.")
    return {"host": host, "path": path, "domain_enrichment": dom_enrich, "url_indicators": suspicious}

def _enrich_email(email: str) -> Dict[str, Any]:
    local, _, domain = email.partition("@")
    dom_enrich = _enrich_domain(domain) if domain else {}
    return {"domain": domain, "domain_enrichment": dom_enrich, "email_indicators": []}

def _enrich_hash(h: str) -> Dict[str, Any]:
    l = len(h)
    htype = "md5" if l==32 else ("sha1" if l==40 else ("sha256" if l==64 else "unknown"))
    return {"hash_type": htype, "length": l}

def _enrich_cve(cve: str) -> Dict[str, Any]:
    parts = cve.upper().split("-")
    return {"year": parts[1] if len(parts)>=2 else None, "id": parts[2] if len(parts)>=3 else None}

# --- ENGINE LOGIC ---

def _build_risk(ioc_type: str, enrichment: Dict[str, Any]) -> Dict[str, Any]:
    level, score, reasons = "LOW", 0, []
    if ioc_type == "ip":
        if enrichment.get("malicious"):
            level, score = "HIGH", 85
            reasons.append("🚨 IP presente nelle Blacklist locali (CIDR Match).")
        else:
            level, score = "LOW", 15
            reasons.append("IP non presente nelle blacklist locali.")
    elif ioc_type == "hash":
        level, score = "HIGH", 80
        reasons.append("Hash file rilevato (alta precisione).")
    elif ioc_type in ["url", "domain"]:
        level, score = "MEDIUM", 50
        reasons.append(f"{ioc_type.capitalize()} sospetto.")
    else:
        level, score = "LOW", 10
        reasons.append("Analisi di base completata.")
    return {"level": level, "score": score, "reasons": reasons}

def _build_confidence(ioc_type: str) -> Dict[str, Any]:
    conf = "HIGH" if ioc_type in ["hash", "url"] else "MEDIUM"
    return {"confidence": conf, "reasons": [f"Basato su specificità tipo {ioc_type}"]}

def _build_graph(value: str, ioc_type: str, enrichment: Dict[str, Any]) -> str:
    lines = [f"IOC {value}", f"  ├── Type: {ioc_type}"]
    if ioc_type == "ip":
        asn = enrichment.get("asn", {})
        lines.append(f"  ├── ASN: {asn.get('asn', 'N/A')} ({asn.get('org', 'N/A')})")
        lines.append(f"  └── Malicious: {enrichment.get('malicious')}")
    return "\n".join(lines)

def run_ioc(value: str) -> str:
    raw = value.strip()
    ioc_type = _classify_ioc(raw)
    
    enrich_map = {
        "ip": _enrich_ip, "domain": _enrich_domain, "url": _enrich_url,
        "email": _enrich_email, "hash": _enrich_hash, "cve": _enrich_cve
    }
    enrichment = enrich_map.get(ioc_type, lambda x: {})(raw)

    risk = _build_risk(ioc_type, enrichment)
    conf = _build_confidence(ioc_type)
    graph = _build_graph(raw, ioc_type, enrichment)

    res = [
        "🧪 <b>IOC Summary</b>",
        f"- Valore: <code>{raw}</code>",
        f"- Tipo: <code>{ioc_type}</code>",
        f"- Reputation: {'🚨 MALEVOLO' if enrichment.get('malicious') else '✅ PULITO'}",
        f"\n🔥 <b>Risk Engine: {risk['level']}</b> ({risk['score']})",
        *[f"  • {r}" for r in risk["reasons"]],
        f"\n🎯 <b>Confidence: {conf['confidence']}</b>",
        f"\n🌐 <b>Graph</b>\n<pre>{graph}</pre>",
        f"\n📄 <b>Raw Data</b>\n<pre>{str(enrichment).replace('<','&lt;')}</pre>"
    ]
    return "\n".join(res)

def is_ip_blacklisted(ip: str) -> bool:
    """Verifica rapida se un IP è nella blacklist locale (CIDR-aware)."""
    return _check_reputation(ip)

def get_blacklist_stats() -> dict:
    """Restituisce statistiche sulla blacklist locale."""
    if os.path.exists(BLACKLIST_PATH):
        mtime = os.path.getmtime(BLACKLIST_PATH)
        count = len(_local_blacklist_objects)
        return {
            "last_update": datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M:%S'),
            "total_entries": count,
            "file": BLACKLIST_PATH
        }
    return {"error": "Blacklist non trovata"}
