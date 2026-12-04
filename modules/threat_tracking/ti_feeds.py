"""
Threat Intelligence Feed Integration - Fase 6a
Parser per feed TI pubblici e privati.

Feed supportati:
- URLHaus (pubblico, no API key)
- PhishTank (pubblico, no API key)
- Spamhaus DROP (pubblico)
- EmergingThreats (pubblico)
- AbuseIPDB (richiede API key)
- AlienVault OTX (richiede API key)
- MISP (richiede API key + URL)
- OpenCTI (richiede API key + URL)
"""
import os
import json
import logging
import requests
import yaml
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

CONFIG_FILE = "/opt/nanobot/nanobot_config.yaml"


def _load_config() -> Dict:
    """Carica configurazione TI feeds da YAML + secret loader"""
    config = {}
    
    # 1. Leggi da YAML
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r') as f:
                yaml_config = yaml.safe_load(f)
            config = yaml_config.get("threat_intel_feeds", {}) or {}
        except Exception as e:
            logger.error(f"[TI-Feeds] Errore config YAML: {e}")
    
    # 2. Override con secrets da secret_loader (priorità più alta)
    # secret_loader legge da secrets.env + api_keys.json
    try:
        from modules.secret_loader import get_secret
        
        # AbuseIPDB - cerca varianti (secret_loader converte in UPPERCASE da api_keys.json)
        abuse_key = (
            get_secret("ABUSEIPDB") or
            get_secret("ABUSEIPDB_API_KEY") or
            get_secret("abuseipdb_api_key")
        )
        if abuse_key:
            config["abuseipdb_api_key"] = abuse_key
        
        # OTX
        otx_key = (
            get_secret("OTX") or
            get_secret("OTX_API_KEY") or
            get_secret("otx_api_key")
        )
        if otx_key:
            config["otx_api_key"] = otx_key
        
        # MISP
        misp_url = get_secret("MISP_URL") or get_secret("misp_url")
        misp_key = get_secret("MISP") or get_secret("MISP_API_KEY")
        if misp_url:
            config["misp_url"] = misp_url
        if misp_key:
            config["misp_api_key"] = misp_key
        
        # OpenCTI
        opencti_url = get_secret("OPENCTI_URL") or get_secret("opencti_url")
        opencti_key = get_secret("OPENCTI") or get_secret("OPENCTI_API_KEY")
        if opencti_url:
            config["opencti_url"] = opencti_url
        if opencti_key:
            config["opencti_api_key"] = opencti_key
            
    except ImportError:
        logger.warning("[TI-Feeds] secret_loader non disponibile")
    except Exception as e:
        logger.error(f"[TI-Feeds] Errore secret_loader: {e}")
    
    return config



def _make_request(url: str, headers: Dict = None, timeout: int = 30) -> Optional[requests.Response]:
    """Wrapper per richieste HTTP con error handling"""
    try:
        response = requests.get(url, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response
    except requests.exceptions.RequestException as e:
        logger.warning(f"[TI-Feeds] Request failed for {url}: {e}")
        return None


# ═══════════════════════════════════════════════════════════
# FEED PUBBLICI (no API key required)
# ═══════════════════════════════════════════════════════════

def fetch_urlhaus() -> Dict:
    """
    Feed disabilitato per policy Abuse.ch (richiede API Key/Contributi).
    Dati equivalenti forniti da MISP e AlienVault OTX.
    """
    return {
        "urls": [],
        "count": 0,
        "source": "urlhaus",
        "status": "skipped",
        "message": "Disabilitato: richiede Auth Key. Usa MISP/OTX.",
        "last_updated": datetime.now().isoformat()
    }

def fetch_phishtank() -> Dict:
    """
    PhishTank - Database di phishing URLs
    https://www.phishtank.com/
    """
    try:
        url = "https://data.phishtank.com/data/online-valid.json"
        response = _make_request(url, timeout=30)
        
        if not response:
            return {"urls": [], "count": 0, "error": "Request failed"}
        
        data = response.json()
        
        return {
            "urls": data[:1000],
            "count": len(data),
            "source": "phishtank",
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] PhishTank error: {e}")
        return {"urls": [], "count": 0, "error": str(e)}


def fetch_spamhaus_drop() -> Dict:
    """
    Spamhaus DROP (Don't Route Or Peer) - Lista di reti malevole
    https://www.spamhaus.org/drop/
    """
    try:
        url = "https://www.spamhaus.org/drop/drop.lasso"
        response = _make_request(url, timeout=15)
        
        if not response:
            return {"networks": [], "count": 0, "error": "Request failed"}
        
        lines = response.text.strip().split('\n')
        networks = [line.split(';')[0].strip() for line in lines if line and not line.startswith(';')]
        
        return {
            "networks": networks,
            "count": len(networks),
            "source": "spamhaus_drop",
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] Spamhaus DROP error: {e}")
        return {"networks": [], "count": 0, "error": str(e)}


def fetch_emergingthreats() -> Dict:
    """
    EmergingThreats - Blocklist di IP malevoli
    https://rules.emergingthreats.net/
    """
    try:
        url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
        response = _make_request(url, timeout=15)
        
        if not response:
            return {"ips": [], "count": 0, "error": "Request failed"}
        
        lines = response.text.strip().split('\n')
        ips = [line.strip() for line in lines if line and not line.startswith('#')]
        
        return {
            "ips": ips,
            "count": len(ips),
            "source": "emergingthreats",
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] EmergingThreats error: {e}")
        return {"ips": [], "count": 0, "error": str(e)}


# ═══════════════════════════════════════════════════════════
# FEED CON API KEY (richiedono configurazione)
# ═══════════════════════════════════════════════════════════

def fetch_abuseipdb(ip: str = None) -> Dict:
    """
    AbuseIPDB - Database di IP malevoli
    https://www.abuseipdb.com/
    Richiede API key
    """
    config = _load_config()
    api_key = config.get("abuseipdb_api_key")
    
    if not api_key:
        return {"error": "AbuseIPDB API key not configured"}
    
    try:
        if ip:
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}"
        else:
            url = "https://api.abuseipdb.com/api/v2/blacklist?limit=1000"
        
        headers = {
            "Key": api_key,
            "Accept": "application/json"
        }
        
        response = _make_request(url, headers=headers, timeout=15)
        
        if not response:
            return {"ips": [], "count": 0, "error": "Request failed"}
        
        data = response.json()
        
        if ip:
            return {
                "ip": ip,
                "data": data.get("data", {}),
                "source": "abuseipdb",
                "last_updated": datetime.now().isoformat()
            }
        else:
            ips = [item.get("ipAddress") for item in data.get("data", [])]
            return {
                "ips": ips,
                "count": len(ips),
                "source": "abuseipdb",
                "last_updated": datetime.now().isoformat()
            }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] AbuseIPDB error: {e}")
        return {"ips": [], "count": 0, "error": str(e)}


def fetch_otx_indicators(indicator_type: str = "IPv4", value: str = None) -> Dict:
    """
    AlienVault OTX - Open Threat Exchange
    https://otx.alienvault.com/
    Richiede API key
    
    Nota: OTX è noto per essere lento, timeout aumentato a 30s
    """
    config = _load_config()
    api_key = config.get("otx_api_key")
    
    if not api_key:
        return {"error": "OTX API key not configured"}
    
    try:
        if value:
            url = f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{value}/general"
        else:
            url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
        
        headers = {
            "X-OTX-API-KEY": api_key
        }
        
        # OTX è spesso lento, timeout più alto
        response = _make_request(url, headers=headers, timeout=30)
        
        if not response:
            return {"data": {}, "error": "Request failed"}
        
        data = response.json()
        
        return {
            "data": data,
            "source": "otx",
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] OTX error: {e}")
        return {"data": {}, "error": str(e)}


def fetch_misp_indicators(misp_url: str = None, api_key: str = None, event_id: str = None) -> Dict:
    """
    MISP - Malware Information Sharing Platform
    Richiede URL e API key
    """
    config = _load_config()
    misp_url = misp_url or config.get("misp_url")
    api_key = api_key or config.get("misp_api_key")
    
    if not misp_url or not api_key:
        return {"error": "MISP URL or API key not configured"}
    
    try:
        if event_id:
            url = f"{misp_url}/events/view/{event_id}"
        else:
            url = f"{misp_url}/events/index"
        
        headers = {
            "Authorization": api_key,
            "Accept": "application/json"
        }
        
        response = _make_request(url, headers=headers, timeout=30)
        
        if not response:
            return {"events": [], "error": "Request failed"}
        
        data = response.json()
        
        return {
            "events": data.get("response", []),
            "source": "misp",
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] MISP error: {e}")
        return {"events": [], "error": str(e)}


def fetch_opencti_indicators(opencti_url: str = None, api_key: str = None) -> Dict:
    """
    OpenCTI - Open Cyber Threat Intelligence
    Richiede URL e API key
    """
    config = _load_config()
    opencti_url = opencti_url or config.get("opencti_url")
    api_key = api_key or config.get("opencti_api_key")
    
    if not opencti_url or not api_key:
        return {"error": "OpenCTI URL or API key not configured"}
    
    try:
        # GraphQL query per indicatori
        query = """
        query {
          indicators(first: 1000) {
            edges {
              node {
                id
                name
                pattern
                valid_from
                valid_until
              }
            }
          }
        }
        """
        
        url = f"{opencti_url}/graphql"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        
        response = requests.post(url, json={"query": query}, headers=headers, timeout=30)
        response.raise_for_status()
        
        data = response.json()
        
        return {
            "indicators": data.get("data", {}).get("indicators", {}).get("edges", []),
            "source": "opencti",
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"[TI-Feeds] OpenCTI error: {e}")
        return {"indicators": [], "error": str(e)}


# ═══════════════════════════════════════════════════════════
# FUNZIONE UNIFICATA: fetch_all_feeds
# ═══════════════════════════════════════════════════════════


def fetch_threatfox() -> Dict:
    """
    Feed disabilitato per policy Abuse.ch (richiede API Key/Contributi).
    Dati equivalenti forniti da MISP e AlienVault OTX.
    """
    return {
        "indicators": [],
        "count": 0,
        "source": "threatfox",
        "status": "skipped",
        "message": "Disabilitato: richiede Auth Key. Usa MISP/OTX.",
        "last_updated": datetime.now().isoformat()
    }

def fetch_malwarebazaar() -> Dict:
    """
    Feed disabilitato per policy Abuse.ch (richiede API Key/Contributi).
    Dati equivalenti forniti da MISP e AlienVault OTX.
    """
    return {
        "samples": [],
        "count": 0,
        "source": "malwarebazaar",
        "status": "skipped",
        "message": "Disabilitato: richiede Auth Key. Usa MISP/OTX.",
        "last_updated": datetime.now().isoformat()
    }

def fetch_all_feeds(include_private: bool = False) -> Dict:
    """
    Scarica tutti i feed configurati.
    
    Args:
        include_private: se True, include anche feed con API key
    
    Returns:
        Dict con tutti i feed scaricati
    """
    feeds = {}
    
    # Feed pubblici (sempre)
    logger.info("[TI-Feeds] Fetching public feeds...")
    feeds["urlhaus"] = fetch_urlhaus()
    feeds["threatfox"] = fetch_threatfox()
    feeds["malwarebazaar"] = fetch_malwarebazaar()
    feeds["phishtank"] = fetch_phishtank()
    feeds["spamhaus_drop"] = fetch_spamhaus_drop()
    feeds["emergingthreats"] = fetch_emergingthreats()
    
    # Feed privati (se configurati e richiesti)
    if include_private:
        logger.info("[TI-Feeds] Fetching private feeds...")
        config = _load_config()
        
        if config.get("abuseipdb_api_key"):
            feeds["abuseipdb"] = fetch_abuseipdb()
        
        if config.get("otx_api_key"):
            feeds["otx"] = fetch_otx_indicators()
        
        if config.get("misp_url") and config.get("misp_api_key"):
            feeds["misp"] = fetch_misp_indicators()
        
        if config.get("opencti_url") and config.get("opencti_api_key"):
            feeds["opencti"] = fetch_opencti_indicators()
    
    logger.info(f"[TI-Feeds] Fetched {len(feeds)} feeds")
    
    return feeds
