import json
import os
import re
from datetime import datetime

WL_LOG = "/opt/nanobot/logs/whitelist_changes.log"

# Registro whitelist: ogni categoria punta al suo file
WHITELIST_REGISTRY = {
    "ban": {
        "file": "/opt/nanobot/config/whitelist_persistent.txt",
        "type": "txt",
        "description": "Protezione da ban automatici (Autoban/Firewall)"
    },
    "dns": {
        "file": "/opt/nanobot/config/domains_whitelist.json",
        "type": "json",
        "json_key": "safe_domains",
        "description": "Whitelist domini per DNS Analyzer"
    },
    "soc": {
        "file": "/opt/nanobot/config/soc_whitelist.json",
        "type": "json",
        "json_key": None,  # struttura complessa
        "description": "Whitelist SOC (Suricata noise + trusted IP)"
    },
    "ja3": {
        "file": "/opt/nanobot/data/ja3_blacklist.json",
        "type": "json",
        "json_key": "fingerprints",
        "description": "JA3 fingerprints da ignorare"
    },
    "threat_tracking": {
        "file": "/opt/nanobot/config/whitelist_persistent.txt",
        "type": "txt",
        "description": "IP trusted per Threat Tracking (cloud providers, DNS, etc.)"
    },
    "infrastructure": {
        "file": "/opt/nanobot/config/infrastructure_whitelist.txt",
        "type": "txt",
        "description": "IP di infrastruttura e host locali da ignorare"
    }
}

# ---------------------------
# HARDENING FUNCTIONS
# ---------------------------

def normalize(entry: str) -> str:
    """Normalizza input per evitare duplicati case-sensitive."""
    if not entry:
        return entry
    return entry.strip().lower()


def log_change(action: str, category: str, entry: str):
    """Logga ogni modifica alle whitelist."""
    with open(WL_LOG, "a") as f:
        f.write(f"{datetime.now().isoformat()} | {action} | {category} | {entry}\n")


def safe_json_load(path):
    """Carica JSON in modo sicuro, evitando crash e corruzione."""
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception as e:
        with open(WL_LOG, "a") as log:
            log.write(f"{datetime.now().isoformat()} | ERROR | JSON_LOAD_FAIL | {path} | {e}\n")
        return None


# ---------------------------
# CORE FUNCTIONS
# ---------------------------

def load_whitelist(category: str):
    """Carica la whitelist corretta in base al registry."""
    if category not in WHITELIST_REGISTRY:
        raise ValueError(f"Categoria whitelist sconosciuta: {category}")

    cfg = WHITELIST_REGISTRY[category]
    path = cfg["file"]

    if not os.path.exists(path):
        return None

    if cfg["type"] == "txt":
        with open(path, "r") as f:
            return [line.strip().lower() for line in f if line.strip()]

    elif cfg["type"] == "json":
        data = safe_json_load(path)
        if data is None:
            return None

        if cfg["json_key"]:
            return [d.lower() for d in data.get(cfg["json_key"], [])]

        return data  # struttura complessa SOC

    else:
        raise ValueError("Tipo whitelist non supportato")


def save_whitelist(category: str, data):
    """Salva la whitelist nel formato corretto."""
    cfg = WHITELIST_REGISTRY[category]
    path = cfg["file"]

    if cfg["type"] == "txt":
        with open(path, "w") as f:
            for entry in data:
                f.write(entry + "\n")

    elif cfg["type"] == "json":
        full = safe_json_load(path)
        if not isinstance(full, dict):
            full = {}

        if cfg["json_key"]:
            full[cfg["json_key"]] = data
        else:
            full = data

        with open(path, "w") as f:
            json.dump(full, f, indent=2)

    return True

def add_entry(category: str, entry: str):
    """Aggiunge un elemento alla whitelist corretta."""
    entry = normalize(entry)
    wl = load_whitelist(category)

    if wl is None:
        raise ValueError("Whitelist non trovata")

    cfg = WHITELIST_REGISTRY[category]

    # SOC whitelist (struttura complessa)
    if category == "soc":
        full = safe_json_load(cfg["file"])
        if full is None:
            return False

        if re.match(r"\d+\.\d+\.\d+\.\d+", entry):
            if entry not in full["trusted_ips"]:
                full["trusted_ips"].append(entry)
        else:
            if entry not in [s.lower() for s in full["noise_signatures"]]:
                full["noise_signatures"].append(entry)

        save_whitelist(category, full)
        log_change("ADD", category, entry)
        return True

    # TXT o JSON semplice
    if entry not in wl:
        wl.append(entry)
        save_whitelist(category, wl)
        log_change("ADD", category, entry)
        return True

    return False

def remove_entry(category: str, entry: str):
    """Rimuove un elemento dalla whitelist con salvataggio forzato."""
    entry = normalize(entry)
    # Ricarichiamo i dati freschi dal file
    if category == "soc":
        full = safe_json_load(WHITELIST_REGISTRY[category]["file"])
        if full is None: return False
        
        changed = False
        if entry in [ip.lower() for ip in full["trusted_ips"]]:
            full["trusted_ips"] = [ip for ip in full["trusted_ips"] if ip.lower() != entry]
            changed = True
        if entry in [s.lower() for s in full["noise_signatures"]]:
            full["noise_signatures"] = [s for s in full["noise_signatures"] if s.lower() != entry]
            changed = True
            
        if changed:
            save_whitelist(category, full)
            log_change("REMOVE", category, entry)
        return changed

    # Per file TXT (ban) e JSON semplici
    wl = load_whitelist(category)
    if wl and entry in wl:
        wl.remove(entry)
        save_whitelist(category, wl)
        log_change("REMOVE", category, entry)
        return True
    return False

def check_usage(entry: str):
    """Controlla in quali whitelist compare un IP o dominio."""
    entry = normalize(entry)
    results = {}

    for cat in WHITELIST_REGISTRY:
        wl = load_whitelist(cat)
        if wl is None:
            continue

        if cat == "soc":
            if isinstance(wl, dict) and (entry in wl.get("trusted_ips", []) or entry in wl.get("noise_signatures", [])):
                results[cat] = True
        else:
            if isinstance(wl, list) and entry in wl:
                results[cat] = True

    return results

def list_all():
    """Ritorna tutte le whitelist in un unico dict."""
    out = {}
    for cat in WHITELIST_REGISTRY:
        out[cat] = load_whitelist(cat)
    return out

# ---------------------------
# THREAT TRACKING HELPERS
# ---------------------------

def is_ip_whitelisted(ip: str) -> bool:
    """
    Verifica se un IP è nella whitelist threat_tracking.
    Usa whitelist_persistent.txt che contiene IP trusted (Google DNS, Cloudflare, etc.)
    """
    try:
        whitelist = load_whitelist("threat_tracking")
        if not whitelist:
            return False
        
        ip_normalized = normalize(ip)
        return ip_normalized in [normalize(entry) for entry in whitelist]
    except Exception:
        return False


def is_cloud_provider(provider: str) -> bool:
    """
    Verifica se un provider è un cloud provider affidabile.
    """
    cloud_keywords = [
        "google", "aws", "amazon", "azure", "microsoft", 
        "cloudflare", "akamai", "fastly", "cloudfront",
        "apple", "icloud", "oracle", "digitalocean"
    ]
    provider_lower = provider.lower() if provider else ""
    return any(kw in provider_lower for kw in cloud_keywords)

