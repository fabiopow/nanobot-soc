from modules.ai_anomaly_engine import get_anomaly_detector
get_anomaly_detector()

import os
# Nanobot SOC Dashboard v14.10
# Release Manager Integration
import sys
sys.path.insert(0, "/opt/nanobot")  # FIX: aggiungi root per config.py
sys.path.insert(0, "/opt/nanobot/web")  # FIX: aggiungi web per threat_intel
import ipaddress
from modules.healthcheck import run_healthcheck
from modules.ja3_fingerprinting import extract_ja3_events
from modules.service_manager import service_status, service_restart, ServiceManager
service_manager = ServiceManager()
from modules.secret_loader import get_secret
from web.auto_investigate_routes import router as auto_investigate_router
from web.phishing_routes import router as phishing_router
from web.ai_routes import router as ai_router
from web.evidence_routes import router as evidence_router
from web.rasp_routes import router as rasp_router
from web.deception_routes import router as deception_router

# ============================================================
# LOCAL GEOIP HELPER (Sostituisce chiamate esterne a ip-api.com)
# ============================================================
def get_local_geo(ip_str: str) -> dict:
    """Restituisce dati geo/ASN da database MaxMind locali."""
    import geoip2.database
    import os
    
    result = {"lat": 0.0, "lon": 0.0, "country": "Unknown", "city": "Unknown", "as": "Unknown"}
    city_db = "/opt/nanobot/data/GeoLite2-City.mmdb"
    asn_db = "/opt/nanobot/data/GeoLite2-ASN.mmdb"
    
    try:
        if os.path.exists(city_db):
            with geoip2.database.Reader(city_db) as reader:
                response = reader.city(ip_str)
                result["lat"] = float(response.location.latitude or 0.0)
                result["lon"] = float(response.location.longitude or 0.0)
                result["country"] = response.country.name or "Unknown"
                result["city"] = response.city.name or "Unknown"
        
        if os.path.exists(asn_db):
            with geoip2.database.Reader(asn_db) as reader:
                response = reader.asn(ip_str)
                asn_org = response.autonomous_system_organization or ""
                result["as"] = f"AS{response.autonomous_system_number} {asn_org}".strip()
    except Exception:
        # IP privato, riservato o non presente nel database
        pass
        
    return result



# ============================================================
# CORE API PROTECTION: Throttle, Cache & Validation
# ============================================================
import time
from typing import Any, Optional, Dict

_api_cache: Dict[str, Dict[str, Any]] = {}
CACHE_TTL_SECONDS = 15  # Cache valida per 15 secondi di default

def validate_ip(ip: str) -> bool:
    """Valida se la stringa è un indirizzo IP IPv4 o IPv6 valido."""
    if not ip or not isinstance(ip, str):
        return False
    try:
        import ipaddress
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def api_throttle(cache_key: str, ttl: int = CACHE_TTL_SECONDS) -> Optional[Any]:
    """Controlla se esiste una risposta in cache non scaduta."""
    if cache_key in _api_cache:
        entry = _api_cache[cache_key]
        if time.time() - entry['timestamp'] < ttl:
            return entry['data']
        else:
            del _api_cache[cache_key]
    return None

def api_store(cache_key: str, data: Any, ttl: int = CACHE_TTL_SECONDS) -> Any:
    """Salva il dato in cache e lo restituisce."""
    _api_cache[cache_key] = {
        'data': data,
        'timestamp': time.time(),
        'ttl': ttl
    }
    return data

import json
import httpx
import requests
from fastapi import Request, FastAPI, Depends, Body
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, HTMLResponse, StreamingResponse

from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi import HTTPException, status
import secrets
# import ipaddress
import httpx

from datetime import datetime, timedelta
from collections import defaultdict, Counter
import logging


import sqlite3
import uvicorn
import os
import re
import subprocess
import threading
import time
# from datetime import datetime, timedelta
from dotenv import load_dotenv
from pydantic import BaseModel
import sys; sys.path.insert(0, "/opt/nanobot/web")
from threat_intel import get_threat_intel  # FIX: modulo trovato
from threat_intel import correlate_timeline  # FIX: modulo mancante
from modules.persistence_mgr import db_count_recent_bans
# --- CONFIGURAZIONE E CREDENZIALI ---

# ==============================================================================
# HELPER GEOIP MAXMIND
# ==============================================================================
def get_real_geoip(ip_str):
    """Tenta di ottenere lat/lon reali dai database MaxMind installati. Ultra-robusta."""
    # Rifiuta immediatamente input invalidi
    if not ip_str or not isinstance(ip_str, str):
        return 41.9028, 12.4964
    
    ip_str = ip_str.strip()
    if not ip_str or ip_str in ['N/A', 'Unknown', '0.0.0.0', '127.0.0.1', '']:
        return 41.9028, 12.4964
    
    try:
        import geoip2.database
        import os
        db_paths = [
            'modules/GeoLite2-City.mmdb',
            '/usr/share/GeoIP/GeoLite2-City.mmdb',
            '/var/lib/GeoIP/GeoLite2-City.mmdb'
        ]
        for db_path in db_paths:
            if os.path.exists(db_path):
                try:
                    with geoip2.database.Reader(db_path) as reader:
                        response = reader.city(ip_str)
                        if response.location.latitude and response.location.longitude:
                            return response.location.latitude, response.location.longitude
                except Exception:
                    # IP non trovato nel DB (es. IP di test o privato)
                    pass
                break # Abbiamo trovato il DB, ma l'IP non c'era, usiamo fallback
    except Exception:
        pass
    
    # Fallback Roma se DB non trovato o IP non valido
    return 41.9028, 12.4964  # Fallback Roma se DB non trovato o IP privato


# ═══════════════════════════════════════════════════════════════
# GLOBAL CONFIGURATION (FASE 5 FIX)
# ═══════════════════════════════════════════════════════════════
DATABASE_PATH = "/opt/nanobot/data/nanobot_soc.db"
LOG_PATH = "/opt/nanobot/soc_health.log"

# ═══════════════════════════════════════════════════════════════
# GEOIP AUTO-DETECTION (FASE 5 FIX)
# ═══════════════════════════════════════════════════════════════
_GEOIP_CANDIDATES_CITY = [
    "/opt/nanobot/data/GeoLite2-City.mmdb",
    "/usr/share/GeoIP/GeoLite2-City.mmdb",
    "/var/lib/GeoIP/GeoLite2-City.mmdb",
    "/var/lib/crowdsec/data/GeoLite2-City.mmdb",
]
_GEOIP_CANDIDATES_ASN = [
    "/opt/nanobot/data/GeoLite2-ASN.mmdb",
    "/usr/share/GeoIP/GeoLite2-ASN.mmdb",
    "/var/lib/GeoIP/GeoLite2-ASN.mmdb",
    "/var/lib/crowdsec/data/GeoLite2-ASN.mmdb",
]

def _detect_geoip_db(candidates):
    for p in candidates:
        try:
            if __import__("os").path.exists(p):
                return p
        except Exception:
            continue
    return None

GEOIP_CITY_DB = _detect_geoip_db(_GEOIP_CANDIDATES_CITY)
GEOIP_ASN_DB = _detect_geoip_db(_GEOIP_CANDIDATES_ASN)
# Definisci _GEOIP2_AVAILABLE (FASE 5 FIX)
try:
    import geoip2.database
    _GEOIP2_AVAILABLE = True
except ImportError:
    _GEOIP2_AVAILABLE = False

GEOIP_ENABLED = _GEOIP2_AVAILABLE and (GEOIP_CITY_DB is not None) and (GEOIP_ASN_DB is not None)

if GEOIP_ENABLED:
    print(f"✅ GeoIP enabled: City={GEOIP_CITY_DB}, ASN={GEOIP_ASN_DB}")
else:
    print("⚠️  GeoIP DISABLED: DB files not found")


# Inizializza reader GeoIP globali
city_reader = None
asn_reader = None
if GEOIP_ENABLED:
    try:
        city_reader = geoip2.database.Reader(GEOIP_CITY_DB)
        asn_reader = geoip2.database.Reader(GEOIP_ASN_DB)
        print(f"✅ GeoIP readers initialized: city={GEOIP_CITY_DB}, asn={GEOIP_ASN_DB}")
    except Exception as e:
        print(f"❌ GeoIP reader initialization failed: {e}")
        GEOIP_ENABLED = False
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


app = FastAPI()



# === MIDDLEWARE AUTENTICAZIONE CON RATE LIMITING ===

# --- Include Atomic Red Team Routes ---
try:
    from web.art_routes import router as art_router
    app.include_router(art_router)
    print("✅ ART Router included successfully.")
except ImportError as e:
    print(f"❌ Failed to include ART Router: {e}")


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    """Protegge tutti gli endpoint con HTTP Basic Auth + Rate Limiting"""
    # Permetti accesso senza auth solo a health check, static files e canary traps
    if (request.url.path in ["/health", "/api/health"] or request.url.path.startswith("/auto-investigate/") or 
        request.url.path.startswith("/static/") or 
        request.url.path.startswith("/canary/")):
        return await call_next(request)
    
    # Ottieni IP client
    # Leggi IP reale da X-Forwarded-For
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        client_ip = forwarded_for.split(',')[0].strip()
    else:
        client_ip = request.client.host if request.client else "unknown"

    # === CONTROLLO WHITELIST ===
    if is_ip_whitelisted(client_ip):
        return await call_next(request)
    
    # Controlla se IP è bloccato
    if client_ip in blocked_ips:
        if datetime.now() < blocked_ips[client_ip]:
            logger.warning(f"🚫 IP bloccato {client_ip} ha tentato di accedere")
            return JSONResponse(
                status_code=429,
                content={"detail": f"Troppi tentativi falliti. Riprova dopo {RATE_LIMIT_BLOCK_TIME // 60} minuti."},
                headers={"WWW-Authenticate": "Basic"},
            )
        else:
            # Rimuovi blocco scaduto
            del blocked_ips[client_ip]
    
    # Verifica credenziali
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Basic "):
        return JSONResponse(
            status_code=401,
            content={"detail": "Autenticazione richiesta"},
            headers={"WWW-Authenticate": "Basic"},
        )
    
    # Decodifica credenziali
    try:
        import base64
        credentials = base64.b64decode(auth[6:]).decode()
        username, password = credentials.split(":", 1)
        
        if username != DASHBOARD_USER or password != DASHBOARD_PASS:
            # Registra tentativo fallito
            now = datetime.now()
            failed_attempts[client_ip].append(now)
            
            # Rimuovi tentativi vecchi (fuori dalla finestra temporale)
            failed_attempts[client_ip] = [
                t for t in failed_attempts[client_ip]
                if (now - t).total_seconds() < RATE_LIMIT_WINDOW
            ]
            
            # Controlla se ha superato il limite
            if len(failed_attempts[client_ip]) >= RATE_LIMIT_MAX_ATTEMPTS:
                blocked_ips[client_ip] = now + timedelta(seconds=RATE_LIMIT_BLOCK_TIME)
                logger.error(f"🚨 IP {client_ip} BLOCCATO per {RATE_LIMIT_BLOCK_TIME // 60} minuti dopo {len(failed_attempts[client_ip])} tentativi falliti")

                # === INVIO ALERT TELEGRAM ===
                try:
                    token = os.getenv("TELEGRAM_BOT_TOKEN")
                    chat_id = os.getenv("TELEGRAM_CHAT_ID")
                    if token and chat_id:
                        msg = "🚨 <b>SICUREZZA DASHBOARD</b>\n\n"
                        msg += "🌍 <b>IP Bloccato:</b> <code>" + client_ip + "</code>\n"
                        msg += "⏱️ <b>Durata:</b> " + str(RATE_LIMIT_BLOCK_TIME // 60) + " minuti\n"
                        msg += "📉 <b>Tentativi:</b> " + str(len(failed_attempts[client_ip])) + "\n\n"
                        msg += "<i>L'accesso alla dashboard è stato temporaneamente sospeso.</i>"
                        async with httpx.AsyncClient() as client:
                            await client.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": msg, "parse_mode": "HTML"})
                        logger.info("✅ Alert Telegram inviato con successo")
                except Exception as e:
                    logger.error(f"❌ Errore invio alert Telegram: {e}")
                return JSONResponse(
                    status_code=429,
                    content={"detail": f"Troppi tentativi falliti. IP bloccato per {RATE_LIMIT_BLOCK_TIME // 60} minuti."},
                    headers={"WWW-Authenticate": "Basic"},
                )
            
            attempts_left = RATE_LIMIT_MAX_ATTEMPTS - len(failed_attempts[client_ip])
            logger.warning(f"⚠️  Tentativo login fallito da {client_ip} ({attempts_left} tentativi rimasti)")
            
            return JSONResponse(
                status_code=401,
                content={"detail": f"Credenziali non valide. Tentativi rimasti: {attempts_left}"},
                headers={"WWW-Authenticate": "Basic"},
            )
        
        # Login riuscito: pulisci tentativi falliti per questo IP
        if client_ip in failed_attempts:
            del failed_attempts[client_ip]
        logger.info(f"✅ Login riuscito da {client_ip}")
        
    except Exception as e:
        logger.error(f"❌ Errore autenticazione da {client_ip}: {e}")
        return JSONResponse(
            status_code=401,
            content={"detail": "Autenticazione non valida"},
            headers={"WWW-Authenticate": "Basic"},
        )
    
    return await call_next(request)
    
    # Verifica credenziali
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Basic "):
        return JSONResponse(
            status_code=401,
            content={"detail": "Autenticazione richiesta"},
            headers={"WWW-Authenticate": "Basic"},
        )
    
    # Decodifica credenziali
    try:
        import base64
        credentials = base64.b64decode(auth[6:]).decode()
        username, password = credentials.split(":", 1)
        
        if username != DASHBOARD_USER or password != DASHBOARD_PASS:
            return JSONResponse(
                status_code=401,
                content={"detail": "Credenziali non valide"},
                headers={"WWW-Authenticate": "Basic"},
            )
    except Exception:
        return JSONResponse(
            status_code=401,
            content={"detail": "Autenticazione non valida"},
            headers={"WWW-Authenticate": "Basic"},
        )
    
    # 🔐 ZTNA FASE 2: Session tracking
        try:
            from modules.zero_trust_engine import get_zt_engine
            import hashlib
            zt_engine = get_zt_engine()
            user_agent = request.headers.get("user-agent", "")
            device_fingerprint = hashlib.md5(user_agent.encode()).hexdigest()[:16]
            country = ""
            try:
                from modules.geoip_helper import get_geoip_info
                geo_info = get_geoip_info(client_ip)
                if geo_info:
                    country = geo_info.get('country_code', '')
            except:
                pass
            active_sessions = zt_engine.get_active_sessions(username=username, limit=10)
            existing = [s for s in active_sessions if s.get('ip_address') == client_ip]
            if existing:
                conn = sqlite3.connect(zt_engine.db_path)
                cursor = conn.cursor()
                cursor.execute("UPDATE zt_sessions SET last_activity = ? WHERE id = ?",
                    (datetime.now(timezone.utc).isoformat(), existing[0]['id']))
                conn.commit()
                conn.close()
            else:
                session_id = zt_engine.create_session(
                    username=username, ip_address=client_ip,
                    device_id=device_fingerprint, user_agent=user_agent[:200],
                    country=country, access_level="admin")
                if session_id:
                    logger.info(f"🔐 ZTNA: Session created {username}@{client_ip}")
        except Exception as e:
            logger.debug(f"ZTNA error: {e}")

    return await call_next(request)


# === CONFIGURAZIONE AUTENTICAZIONE ===
security = HTTPBasic()
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "fabiopow")
DASHBOARD_PASS = os.getenv("DASHBOARD_PASS") or get_secret("DASHBOARD_PASS", "changeme")


# === CONFIGURAZIONE RATE LIMITING ===
RATE_LIMIT_MAX_ATTEMPTS = 5  # Max tentativi falliti
RATE_LIMIT_WINDOW = 600  # Finestra temporale in secondi (10 minuti)
RATE_LIMIT_BLOCK_TIME = 600  # Tempo di blocco in secondi (10 minuti)

# Dizionario per tracciare tentativi falliti per IP
failed_attempts = defaultdict(list)
blocked_ips = {}

logger = logging.getLogger("nanobot.dashboard")

# === CONFIGURAZIONE WHITELIST IP ===
WHITELIST_NETWORKS = ["192.168.1.0/24", "127.0.0.1/32", "10.0.0.0/8"]

def is_ip_whitelisted(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        for net in WHITELIST_NETWORKS:
            if ip in ipaddress.ip_network(net, strict=False):
                return True
    except Exception as e:

        logger.debug(f"Exception caught: {e}")
    return False
  # CAMBIA QUESTA PASSWORD!

def verify_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    """Verifica credenziali HTTP Basic Auth"""
    correct_username = secrets.compare_digest(credentials.username, DASHBOARD_USER)
    correct_password = secrets.compare_digest(credentials.password, DASHBOARD_PASS)
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenziali non valide",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

# Carica le variabili dal file di sistema
load_dotenv("/opt/nanobot/config/secrets.env")

ELASTIC_URL = "https://192.168.1.155:9200/logs-suricata.eve-*/_search"
ELASTIC_BASE = "https://192.168.1.155:9200"
ELASTIC_USER = os.getenv("ELASTIC_USER", "elastic")
ELASTIC_PASS = os.getenv("ELASTIC_PASS") or get_secret("ELASTIC_PASS")
GATEWAY_IP = "192.168.1.254"
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")

# ============================
#  SOC COPILOT LOGIC
# ============================

class CopilotRequest(BaseModel):
    query: str
    context: Optional[Dict[str, Any]] = None

def classify_ip(ip):
    """Classifica l'IP per distinguere traffico interno da esterno."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_loopback: return "Loopback"
        if ip_obj.is_private: return "Internal"
        if ip_obj.is_link_local: return "Link-Local"
        return "External/Internet"
    except:
        return "Unknown"

def get_realtime_context():
    """
    Interroga Elastic con filtraggio avanzato per rumore (loopback/gateway)
    e arricchisce i dati con la classificazione degli IP.
    """
    ctx = {}
    auth = (ELASTIC_USER, ELASTIC_PASS)

    query_payload = {
        "size": 0,
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": "now-2h"}}}
                ],
                "must_not": [
                    {"term": {"src_ip": "127.0.0.1"}},
                    {"term": {"src_ip": GATEWAY_IP}},
                    {
                        "script": {
                            "script": "doc['src_ip'].value == doc['dest_ip'].value"
                        }
                    }
                ]
            }
        },
        "aggs": {
            "top_ips": {
                "terms": {"field": "src_ip", "size": 10}
            },
            "top_domains": {
                "terms": {
                    "field": "dns.question.name",
                    "size": 10,
                    "missing": "unknown"
                }
            },
            "top_tls": {
                "terms": {
                    "field": "tls.ja3.hash",
                    "size": 10,
                    "missing": "unknown"
                }
            }
        }
    }

    try:
        with httpx.Client(auth=auth, verify=False, timeout=5.0) as client:
            response = client.post(ELASTIC_URL, json=query_payload, verify=False)
            response.raise_for_status()
            data = response.json()
            aggs = data.get("aggregations", {})

            # Top IP con classificazione
            raw_ips = aggs.get("top_ips", {}).get("buckets", [])
            ctx["top_ip_out_2h"] = [
                {
                    "ip": b["key"],
                    "type": classify_ip(b["key"]),
                    "events": b["doc_count"]
                }
                for b in raw_ips
            ]

            # DNS
            ctx["top_dns"] = [
                (b["key"], b["doc_count"])
                for b in aggs.get("top_domains", {}).get("buckets", [])
            ]

            # TLS JA3
            ctx["top_tls"] = [
                (b["key"], b["doc_count"])
                for b in aggs.get("top_tls", {}).get("buckets", [])
            ]

    except Exception as e:
        ctx["error"] = f"Errore Elastic: {str(e)}"

    return ctx

# === TOOL DEFINITIONS (Schema JSON per Gemini) ===
COPILOT_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "check_ip_reputation",
            "description": "Controlla la reputazione di un IP specifico usando AbuseIPDB e VirusTotal. Restituisce score, paese, ISP, e segnalazioni.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Indirizzo IP da controllare (es. '8.8.8.8')"
                    }
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "search_logs",
            "description": "Cerca nei log Suricata/Elasticsearch con query specifica. Utile per trovare alert, connessioni, o eventi relativi a IP, porte, o firme.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Query di ricerca (es. 'src_ip:192.168.1.54', 'alert.signature:*SCAN*', 'dest_port:22')"
                    },
                    "hours": {
                        "type": "integer",
                        "description": "Range temporale in ore (default: 24)"
                    }
                },
                "required": ["query"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_ip_details",
            "description": "Ottieni dettagli completi su un IP: geolocalizzazione, ASN, storico ban, numero di alert generati.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Indirizzo IP da analizzare"
                    }
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "ban_ip",
            "description": "Banna un IP specifico aggiungendolo alla blacklist. Usa SOLO se l'utente chiede esplicitamente di bannare.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "IP da bannare"
                    },
                    "reason": {
                        "type": "string",
                        "description": "Motivo del ban (opzionale, default: 'Richiesta diretta')"
                    }
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_stats",
            "description": "Ottieni statistiche aggiornate del SOC: numero di alert, top IPs, top signatures, stato Elastic.",
            "parameters": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "integer",
                        "description": "Range temporale in ore (default: 24)"
                    }
                },
                "required": []
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_threat_intel",
            "description": "Esegue un'analisi COMPLETA di Threat Intelligence su un IP interrogando in parallelo: AbuseIPDB, VirusTotal, OTX AlienVault, URLScan, ThreatFox. Calcola un threat_score aggregato (0-100), genera una persona dell'attaccante e mappa le tecniche MITRE ATT&CK. USA QUESTO TOOL per analisi approfondite di sicurezza.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Indirizzo IP da analizzare (es. '8.8.8.8', '1.2.3.4')"
                    }
                },
                "required": ["ip"]
            }
        }
    }
]



# ============================================================
# AUTO-WARMUP CACHE (evita primi request lenti)
# ============================================================

@app.on_event("startup")
async def startup_warmup():
    """Warmup cache all'avvio del server"""
    import asyncio
    import os
    
    async def warmup():
        try:
            # Attendi 5 secondi per lasciare che il server sia pronto
            await asyncio.sleep(5)
            
            # Warmup ART cache
            if os.path.exists("data/atomic-red-team"):
                from modules.purple_team_art_importer import (
                    get_art_status, 
                    get_art_techniques,
                    get_art_coverage
                )
                print("🔥 Warming up ART cache...")
                get_art_status()
                get_art_techniques()
                get_art_coverage()
                print("✅ ART cache ready")
            
            # Warmup Purple Team stats
            from modules.purple_team_engine import get_purple_team_engine
            pt_engine = get_purple_team_engine()
            pt_engine.get_stats()
            
            # Warmup Campaign Manager stats
            from modules.campaign_manager import get_campaign_manager
            mgr = get_campaign_manager()
            mgr.get_stats()
            
            print("✅ All caches warmed up")
            
        except Exception as e:
            print(f"⚠️ Warmup error (non-critical): {e}")
    
    # Lancia warmup in background (non blocca startup)
    asyncio.create_task(warmup())


@app.post("/api/copilot")
async def api_copilot(req: CopilotRequest):
    # 🔥 CONTENUTO REALE DAL DB
    realtime_ctx = get_realtime_context()

    prompt = f"""
Sei un analista SOC Senior con accesso a strumenti di investigazione. 
Rispondi in Markdown.

Query dell'utente:
{req.query}

Contesto reale del SOC (ultime 2 ore):
{realtime_ctx}

Contesto aggiuntivo:
{req.context}

IMPORTANTE: Se l'utente chiede di controllare un IP, cercare nei log, o bannare un indirizzo, 
USA GLI STRUMENTI DISPONIBILI invece di rispondere solo teoricamente.
"""

    messages = [
        {"role": "system", "content": "Sei un assistente SOC esperto con accesso a strumenti di investigazione. Usa i tools disponibili per agire sui dati reali."},
        {"role": "user", "content": prompt}
    ]

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost:8000",
        "X-Title": "Nanobot SOC"
    }

    try:
        # Throttle: controlla se abbiamo una risposta in cache
        cache_key = f"copilot_{req.query}_{req.context}"
        cached = api_throttle(cache_key, ttl=60)  # Cache per 60 secondi (chiamate AI pesanti)
        if cached is not None:
            return cached

        async with httpx.AsyncClient() as client:
            # === PRIMA CHIAMATA: Gemini decide se usare tools ===
            payload = {
                "model": "google/gemini-2.5-flash",
                "messages": messages,
                "tools": COPILOT_TOOLS,
                "tool_choice": "auto"
            }
            
            r = await client.post(
                "https://openrouter.ai/api/v1/chat/completions",
                json=payload,
                headers=headers,
                timeout=20.0
            )
            r.raise_for_status()
            data = r.json()
            
            assistant_message = data["choices"][0]["message"]
            
            # === CONTROLLO: Gemini ha chiesto di usare un tool? ===
            if "tool_calls" in assistant_message and assistant_message["tool_calls"]:
                # Aggiungi la risposta dell'assistente (con tool_calls) al contesto
                messages.append(assistant_message)
                
                # Esegui ogni tool chiamato
                for tool_call in assistant_message["tool_calls"]:
                    function_name = tool_call["function"]["name"]
                    function_args = json.loads(tool_call["function"]["arguments"])
                    
                    # Esegui la funzione reale
                    tool_result = await execute_tool(function_name, function_args)
                    
                    # Aggiungi il risultato al contesto
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tool_call["id"],
                        "content": json.dumps(tool_result)
                    })
                
                # === SECONDA CHIAMATA: Gemini formula la risposta finale con i dati reali ===
                payload["messages"] = messages
                r2 = await client.post(
                    "https://openrouter.ai/api/v1/chat/completions",
                    json=payload,
                    headers=headers,
                    timeout=20.0
                )
                r2.raise_for_status()
                data2 = r2.json()
                text = data2["choices"][0]["message"]["content"]
            else:
                # Nessun tool chiamato, risposta diretta
                text = assistant_message.get("content", "Nessuna risposta generata.")

            return api_store(cache_key, {
                "status": "ok",
                "markdown": text,
                "actions": []
            })

    except Exception as e:
        return api_store(cache_key, {
            "status": "error",
            "markdown": f"Errore: {e}",
            "actions": []
        })

# === IMPLEMENTAZIONE TOOL REALI ===


# Cartelle corrette (assicurati che esistano su disco!)
app.mount("/static", StaticFiles(directory="/opt/nanobot/web/static"), name="static")
templates = Jinja2Templates(directory="/opt/nanobot/web/templates", auto_reload=True)


@app.get("/campaign-manager", response_class=HTMLResponse)
async def campaign_manager_page(request: Request):
    """Serve la dashboard Campaign Manager."""
    return templates.TemplateResponse("campaign_manager_dashboard.html", {"request": request})


# Auto-Investigate Dashboard Router
app.include_router(auto_investigate_router)
app.include_router(phishing_router)
app.include_router(ai_router)
app.include_router(evidence_router, prefix="/api/evidence", tags=["evidence"])
app.include_router(rasp_router)
app.include_router(deception_router)


@app.get("/threat-tracking", response_class=HTMLResponse)
async def threat_tracking_page(request: Request):
    """Serve la dashboard Threat Tracking."""
    return templates.TemplateResponse("threat_tracking_dashboard.html", {"request": request})

@app.get("/auto-investigate/threat-tracking", response_class=HTMLResponse)
async def threat_tracking_page(request: Request):
    """Serve la dashboard Threat Tracking."""
    return templates.TemplateResponse("threat_tracking_dashboard.html", {"request": request})



# ==========================================
# SOAR DASHBOARD API ENDPOINTS
# ==========================================

@app.get("/api/soar/threat_actors")
async def api_soar_threat_actors(hours: int = 720):
    """Restituisce la lista degli attori con struttura compatibile col Frontend."""
    try:
        import sqlite3
        import json
        import os
        
        # 1. Leggi cache TI per ottenere IP, Country, ASN recenti
        db_path = "/opt/nanobot/data/ti_cache.db"
        actors_map = {} # Key: actor_id/family, Value: {ips, countries, asns, vectors}
        
        if os.path.exists(db_path):
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            # Query semplice: prendi gli ultimi N record dalla cache
            # Assumiamo che la tabella abbia colonne: ip, country, asn, timestamp, mitre_ids
            try:
                cursor.execute("""
                    SELECT ip, country, asn, mitre_ids 
                    FROM ti_cache 
                    ORDER BY timestamp DESC 
                    LIMIT 500
                """)
                rows = cursor.fetchall()
                
                for row in rows:
                    ip, country, asn, mitre_str = row
                    
                    # Genera un Actor ID basato sull'ASN o su un hash dell'IP se manca ASN
                    actor_id = f"ASN_{asn}" if asn else f"IP_{ip.split('.')[0]}"
                    
                    if actor_id not in actors_map:
                        actors_map[actor_id] = {
                            "actor_id": actor_id,
                            "countries": set(),
                            "asns": set(),
                            "vectors": set(),
                            "risk_score_sum": 0,
                            "count": 0
                        }
                    
                    if country: actors_map[actor_id]["countries"].add(country)
                    if asn: actors_map[actor_id]["asns"].add(str(asn))
                    if mitre_str:
                        # Parseggia la stringa JSON dei MITRE IDs
                        try:
                            mitres = json.loads(mitre_str)
                            if isinstance(mitres, list):
                                for m in mitres:
                                    if isinstance(m, dict) and 'id' in m:
                                        actors_map[actor_id]["vectors"].add(m['id'])
                                    elif isinstance(m, str):
                                        actors_map[actor_id]["vectors"].add(m)
                        except: pass
                        
                    actors_map[actor_id]["count"] += 1
                    # Stima rischio base (potrebbe essere raffinato)
                    actors_map[actor_id]["risk_score_sum"] += 70 
                    
                conn.close()
            except Exception as q_err:
                print(f"[WARN] TiCache query error: {q_err}")

        # 2. Fallback/Legacy: Integra anche da threat_campaigns.json se necessario
        camp_path = "/opt/nanobot/data/threat_campaigns.json"
        if os.path.exists(camp_path):
            with open(camp_path, 'r') as f:
                camps_data = json.load(f)
            
            for fam_id, details in camps_data.items():
                family_name = details.get("family", "Unknown")
                ips_list = details.get("ips", [])
                
                # Usa l'ID campagna come Actor ID unico
                aid = f"CAMP_{fam_id[:8]}"
                
                if aid not in actors_map:
                     actors_map[aid] = {
                        "actor_id": aid,
                        "countries": {"Local"}, # Default
                        "asns": {"N/A"},
                        "vectors": set(),
                        "risk_score_sum": 0,
                        "count": len(ips_list)
                    }
                
                # Estrai vettori dalla descrizione della famiglia se possibile
                if "|" in family_name:
                    parts = family_name.split("|")
                    for p in parts:
                        if p.startswith("T"): actors_map[aid]["vectors"].add(p.strip())

        # 3. Costruisci la risposta finale normalizzata
        final_actors = []
        for aid, data in actors_map.items():
            avg_risk = int(data["risk_score_sum"] / max(1, data["count"]))
            
            final_actors.append({
                "actor_id": data["actor_id"],
                "risk_avg": avg_risk,
                "countries": list(data["countries"])[:5], # Limita a 5 per UI
                "asns": list(data["asns"])[:5],
                "vectors": list(data["vectors"])[:10]
            })
            
        # Ordina per rischio decrescente
        final_actors.sort(key=lambda x: x["risk_avg"], reverse=True)

        return JSONResponse({"actors": final_actors, "total": len(final_actors)})

    except Exception as e:
        print(f"[ERROR] SOAR Threat Actors: {e}")
        return JSONResponse({"error": str(e), "actors": [], "total": 0}, status_code=500)

@app.get("/api/soar/campaigns")
async def api_soar_campaigns():
    """Restituisce le campagne con struttura compatibile col Frontend."""
    try:
        import json
        import os
        
        camp_path = "/opt/nanobot/data/threat_campaigns.json"
        campaigns_out = []
        
        if os.path.exists(camp_path):
            with open(camp_path, 'r') as f:
                raw_data = json.load(f)
            
            for cid, det in raw_data.items():
                family = det.get("family", "")
                members = det.get("members", [])
                ips = det.get("ips", [])
                
                # Estrai vettori dalla famiglia
                vectors = []
                if "|" in family:
                    parts = family.split("|")
                    for p in parts:
                        if p.strip().startswith("T"): vectors.append(p.strip())
                        
                # Mock Countries/Asns since we don't have them directly linked here easily without DB join
                # We'll use placeholders or extract from IPs if possible (too heavy for this quick fix)
                
                campaigns_out.append({
                    "campaign_id": cid,
                    "confidence": "HIGH" if "HIGH-RISK" in family else "MEDIUM",
                    "total_actors": len(members) if members else 1,
                    "countries": ["Global"], # Placeholder
                    "vectors": vectors if vectors else ["Generic"]
                })
                
        return JSONResponse({"campaigns": campaigns_out, "total": len(campaigns_out)})

    except Exception as e:
        print(f"[ERROR] SOAR Campaigns: {e}")
        return JSONResponse({"error": str(e), "campaigns": [], "total": 0}, status_code=500)

@app.get("/api/soar/autonomous_defense")
async def api_soar_autonomous_defense():
    """Restituisce lo stato della difesa autonoma dal SOAR Engine."""
    try:
        from modules.soar_engine import get_status
        status = get_status()
        
        # Il frontend potrebbe aspettarsi campi specifici. 
        # Restituiamo lo stato grezzo arricchito con qualche alias utile
        response = {
            "enabled": status.get("enabled", False),
            "auto_ban_threshold": status.get("auto_ban_threshold", 75),
            "ban_duration_hours": status.get("ban_duration_hours", 24),
            "active_bans": status.get("active_bans", 0),
            "whitelist_count": status.get("whitelist_count", 0),
            "total_actions": status.get("total_actions", 0),
            "recent_bans": status.get("bans", [])[:10], # Limita a 10 per performance
            "notifications_active": status.get("notifications", {}).get("telegram_enabled", False) or status.get("notifications", {}).get("webhook_url", "") != ""
        }
        
        return JSONResponse(response)
    except Exception as e:
        print(f"[ERROR] SOAR Autonomous Defense: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)



# ==========================================
# THREAT HUNT / RULES ENGINE API ENDPOINTS
# ==========================================

@app.get("/api/rules-engine/stats")
async def api_rules_engine_stats():
    """Restituisce statistiche globali del motore regole."""
    try:
        from modules.rules_engine import get_rules_engine
        engine = get_rules_engine()
        stats = engine.get_stats()
        return JSONResponse(stats)
    except Exception as e:
        print(f"[ERROR] Rules Engine Stats: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)

@app.get("/api/rules-engine/yara/rules")
async def api_rules_engine_yara():
    """Restituisce la lista delle regole YARA."""
    try:
        from modules.rules_engine import get_rules_engine
        engine = get_rules_engine()
        
        # Accede all'attributo yara dell'engine principale
        # Se l'attributo non esiste, proveremo a importare YaraEngine direttamente come fallback
        if hasattr(engine, 'yara'):
            rules = engine.yara.get_rules()
        else:
            from modules.rules_engine import YaraEngine
            yara_eng = YaraEngine()
            rules = yara_eng.get_rules()
            
        return JSONResponse({"rules": rules})
    except Exception as e:
        print(f"[ERROR] Rules Engine YARA: {e}")
        return JSONResponse({"error": str(e), "rules": []}, status_code=500)

@app.get("/api/rules-engine/sigma/rules")
async def api_rules_engine_sigma():
    """Restituisce la lista delle regole Sigma."""
    try:
        from modules.rules_engine import get_rules_engine
        engine = get_rules_engine()
        
        if hasattr(engine, 'sigma'):
            rules = engine.sigma.get_rules()
        else:
            from modules.rules_engine import SigmaEngine
            sigma_eng = SigmaEngine()
            rules = sigma_eng.get_rules()
            
        return JSONResponse({"rules": rules})
    except Exception as e:
        print(f"[ERROR] Rules Engine SIGMA: {e}")
        return JSONResponse({"error": str(e), "rules": []}, status_code=500)

@app.get("/api/rules-engine/iocs")
async def api_rules_engine_iocs():
    """Restituisce la lista degli Indicatori di Compromissione (IOCs)."""
    try:
        from modules.rules_engine import get_rules_engine
        engine = get_rules_engine()
        
        if hasattr(engine, 'ioc'):
            iocs = engine.ioc.get_iocs()
        else:
            from modules.rules_engine import IocEngine
            ioc_eng = IocEngine()
            iocs = ioc_eng.get_iocs()
            
        return JSONResponse({"iocs": iocs})
    except Exception as e:
        print(f"[ERROR] Rules Engine IOCS: {e}")
        return JSONResponse({"error": str(e), "iocs": []}, status_code=500)

@app.get("/api/rules-engine/history")
async def api_rules_engine_history(limit: int = 20):
    """Restituisce lo storico delle scansioni."""
    try:
        from modules.rules_engine import get_rules_engine
        engine = get_rules_engine()
        history = engine.get_scan_history(limit=limit)
        return JSONResponse({"history": history})
    except Exception as e:
        print(f"[ERROR] Rules Engine History: {e}")
        return JSONResponse({"error": str(e), "history": []}, status_code=500)



# ==========================================
# CAMPAIGN MANAGER API ENDPOINTS
# ==========================================

@app.get("/api/campaigns/stats")
async def api_campaigns_stats():
    """Restituisce statistiche globali sulle campagne."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        stats = mgr.get_stats()
        return JSONResponse(stats)
    except Exception as e:
        print(f"[ERROR] Campaign Stats: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)

@app.get("/api/campaigns/templates")
async def api_campaigns_templates():
    """Restituisce la lista dei template disponibili."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        templates = mgr.list_templates()
        return JSONResponse({"templates": templates})
    except Exception as e:
        print(f"[ERROR] Campaign Templates: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)

@app.post("/api/campaigns/from-template")
async def api_create_from_template(request: Request):
    """Crea una nuova campagna basandosi su un template."""
    body = await request.json()
    template_id = body.get('template_id')
    
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        # Chiamata corretta: solo ID
        campaign = mgr.create_from_template(template_id)
        
        # Se il backend restituisce None, costruiamo uno stub per il frontend
        if campaign is None:
             campaign = {"name": "New Campaign", "id": "temp_" + str(int(__import__('time').time()))}
             
        return JSONResponse({"success": True, "campaign": campaign})
    except Exception as e:
        print(f"[ERROR] Create From Template: {e}")
        return JSONResponse({"success": False, "error": str(e)}, status_code=400)

@app.get("/api/campaigns")
async def api_list_campaigns():
    """Lista tutte le campagne create."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        campaigns = mgr.list_campaigns()
        return JSONResponse({"campaigns": campaigns})
    except Exception as e:
        print(f"[ERROR] List Campaigns: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)

@app.delete("/api/campaigns/{campaign_id}")
async def api_delete_campaign(campaign_id: str):
    """Elimina una campagna."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        success = mgr.delete_campaign(campaign_id)
        return JSONResponse({"success": success})
    except Exception as e:
        print(f"[ERROR] Delete Campaign: {e}")
        return JSONResponse({"success": False, "error": str(e)}, status_code=500)

@app.post("/api/campaigns/{campaign_id}/execute")
async def api_execute_campaign(campaign_id: str, request: Request):
    """Avvia l'esecuzione di una campagna."""
    try:
        body = await request.json()
        mode = body.get('mode', 'dry')
        
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        execution = mgr.execute_campaign(campaign_id, mode=mode)
        return JSONResponse({"success": True, "execution": execution})
    except Exception as e:
        print(f"[ERROR] Execute Campaign {campaign_id}: {e}")
        return JSONResponse({"success": False, "error": str(e)}, status_code=500)

@app.get("/api/campaigns/history")
async def api_campaigns_history():
    """Restituisce lo storico delle esecuzioni normalizzato."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        raw_history = mgr.get_execution_history()
        
        normalized = []
        for h in raw_history:
            item = dict(h) if isinstance(h, dict) else {}
            
            # Garantisci sempre campaign_name
            if 'campaign_name' not in item:
                if 'name' in item:
                    item['campaign_name'] = item['name']
                elif 'campaign_id' in item:
                    item['campaign_name'] = f"Campaign {item['campaign_id'][-6:]}"
                else:
                    item['campaign_name'] = "Unknown Campaign"
                    
            # Garantisci sempre oggetto campaign per il JS
            if 'campaign' not in item or item['campaign'] is None:
                item['campaign'] = {
                    "name": item['campaign_name'],
                    "id": item.get('campaign_id', 'unknown')
                }
                
            normalized.append(item)
            
        return JSONResponse({"history": normalized})
    except Exception as e:
        print(f"[ERROR] History Normalization: {e}")
        return JSONResponse({"error": str(e), "history": []}, status_code=500)

@app.get("/api/campaigns/executions/{execution_id}/report")
async def api_get_execution_report(execution_id: str):
    """Restituisce il report dettagliato di un'esecuzione specifica."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        exec_data = mgr.get_execution(execution_id)
        if not exec_data:
            return JSONResponse({"error": "Execution not found"}, status_code=404)
            
        campaign_id = exec_data.get('campaign_id')
        camp_data = {}
        if campaign_id:
            c_obj = mgr.get_campaign(campaign_id)
            if c_obj:
                camp_data = {
                    "name": c_obj.get('name', 'Unknown'),
                    "id": campaign_id,
                    "description": c_obj.get('description', '')
                }
            else:
                 camp_data = {"name": "Deleted Campaign", "id": campaign_id}
                 
        summary = {
            "total_stages": exec_data.get('total_stages', 0),
            "completed": exec_data.get('stages_completed', 0),
            "detected": exec_data.get('stages_detected', 0),
            "detection_rate": float(exec_data.get('detection_rate', 0))
        }
        
        stages_list = exec_data.get('stages_detail', [])
        if not isinstance(stages_list, list):
            stages_list = []
             
        response_payload = {
            "execution": exec_data,
            "campaign": camp_data,
            "stages": stages_list,
            "summary": summary
        }
        
        return JSONResponse(response_payload)
        
    except Exception as e:
        print(f"[ERROR] Execution Report {execution_id}: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)



def _is_valid_ip(key):
    import ipaddress
    try:
        ipaddress.ip_address(key)
        return True
    except ValueError:
        return False


@app.get("/")
async def dashboard(request: Request):
    try:
        # Calcola il totale dei comandi disponibili
        from nanobot import cmd_help
        help_text = cmd_help()
        commands = parse_help_commands(help_text)
        total_commands = sum(len(cat['commands']) for cat in commands)
    except Exception as e:
        # Fallback in caso di errore
        total_commands = 263
    
    return templates.TemplateResponse("dashboard.html", context={
        "request": request,
        "total_commands": total_commands
    })

# === PERSONA DASHBOARD ===
@app.get("/persona_dashboard")
async def persona_dashboard(request: Request):
    # Route leggera: restituisce solo il template. I dati verranno caricati via AJAX.
    return templates.TemplateResponse("persona_dashboard.html", {"request": request})



@app.get("/timeline")
async def timeline_dashboard(request: Request):
    """Dashboard Attack Timeline Heatmap (FASE 19)"""
    return templates.TemplateResponse("timeline_dashboard.html", {"request": request})

@app.get("/behavioral-intel")
async def behavioral_intel_alias(request: Request):
    return templates.TemplateResponse("behavioral_intel.html", {"request": request})

@app.get("/behavioral_intel")
async def behavioral_intel_page(request: Request):
    return templates.TemplateResponse("behavioral_intel.html", {"request": request})

@app.get("/persona")
async def persona_api():
    import os, json, time
    from datetime import datetime

    DATA_DIR = "/opt/nanobot/data"

    def safe_load(path, default):
        try:
            with open(path, "r") as f:
                return json.load(f)
        except Exception:
            return default

    # === CARICAMENTO ORIGINALE ===
    delta = safe_load(os.path.join(DATA_DIR, "persona_delta.json"), {})
    drift = safe_load(os.path.join(DATA_DIR, "persona_drift.json"), {})
    risk = safe_load(os.path.join(DATA_DIR, "persona_risk.json"), {})
    stability = safe_load(os.path.join(DATA_DIR, "persona_stability.json"), {})
    hosts = safe_load(os.path.join(DATA_DIR, "host_history.json"), {})

    cutoff = time.time() - 7 * 24 * 3600  # Esteso a 7 giorni per includere dati storici

    # ---------------- DRIFT ----------------
    filtered_drift = {}

    for ip, entries in drift.items():
        if not _is_valid_ip(ip): continue
        new_entries = []
        for entry in entries:
            ts_raw = entry.get("timestamp") or entry.get("ts")
            if not ts_raw:
                continue

            # Normalizzazione formato timestamp
            try:
                ts_clean = ts_raw.split(".")[0]  # rimuove microsecondi
                if "T" in ts_clean:
                    ts = datetime.strptime(ts_clean, "%Y-%m-%dT%H:%M:%S").timestamp()
                else:
                    ts = datetime.strptime(ts_clean, "%Y-%m-%d %H:%M:%S").timestamp()
            except:
                continue

            if ts >= cutoff:
                new_entries.append(entry)

        # Ordinamento coerente con Trend Drift (ChartJS)
        def drift_sort_key(e):
            raw = e.get("timestamp") or e.get("ts")
            raw = raw.split(".")[0]
            if "T" in raw:
                return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S").timestamp()
            return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").timestamp()

        new_entries.sort(key=drift_sort_key, reverse=True)
        filtered_drift[ip] = new_entries[:100]

    # ---------------- RISK ----------------
    filtered_risk = {}
    for ip, entries in risk.items():
        if not _is_valid_ip(ip): continue
        new_entries = []
        for entry in entries:
            ts_raw = entry.get("ts") or entry.get("timestamp")
            if not ts_raw:
                continue

            try:
                ts_clean = ts_raw.split(".")[0]
                if "T" in ts_clean:
                    ts = datetime.strptime(ts_clean, "%Y-%m-%dT%H:%M:%S").timestamp()
                else:
                    ts = datetime.strptime(ts_clean, "%Y-%m-%d %H:%M:%S").timestamp()
            except:
                continue

            if ts >= cutoff:
                new_entries.append(entry)

        def risk_sort_key(e):
            raw = e.get("ts") or e.get("timestamp")
            if not raw: return 0
            raw = raw.split(".")[0]
            if "T" in raw:
                return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S").timestamp()
            return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").timestamp()

        new_entries.sort(key=risk_sort_key, reverse=True)
        filtered_risk[ip] = new_entries[:100]

    # ---------------- STABILITY ----------------
    filtered_stability = {}

    for ip, entries in stability.items():
        if not _is_valid_ip(ip): continue
        new_entries = []
        for entry in entries:
            ts_raw = entry.get("timestamp") or entry.get("ts")
            if not ts_raw:
                continue

            # Normalizzazione formato timestamp
            try:
                ts_clean = ts_raw.split(".")[0]  # rimuove microsecondi
                if "T" in ts_clean:
                    ts = datetime.strptime(ts_clean, "%Y-%m-%dT%H:%M:%S").timestamp()
                else:
                    ts = datetime.strptime(ts_clean, "%Y-%m-%d %H:%M:%S").timestamp()
            except:
                continue

            if ts >= cutoff:
                new_entries.append(entry)

        # Ordinamento coerente con Trend Stability (ChartJS)
        def stability_sort_key(e):
            raw = e.get("timestamp") or e.get("ts")
            raw = raw.split(".")[0]
            if "T" in raw:
                return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S").timestamp()
            return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").timestamp()

        new_entries.sort(key=stability_sort_key, reverse=True)
        filtered_stability[ip] = new_entries[:100]

    # ---------------- HOST HISTORY ----------------
    filtered_hosts = {}
    for ip, entries in hosts.items():
        if not _is_valid_ip(ip): continue
        new_entries = []
        for entry in entries:
            ts_raw = entry.get("timestamp")
            if not ts_raw:
                continue
            try:
                ts = datetime.strptime(
                    ts_raw.split(".")[0],
                    "%Y-%m-%dT%H:%M:%S"
                ).timestamp()
            except:
                continue
            if ts >= cutoff:
                new_entries.append(entry)

        new_entries.sort(
            key=lambda x: datetime.strptime(
                x.get("timestamp").split(".")[0],
                "%Y-%m-%dT%H:%M:%S"
            ).timestamp(),
            reverse=True
        )
        filtered_hosts[ip] = new_entries[:100]

    # ---------------- DELTA ----------------
    filtered_delta = {}
    for ip, entries in delta.items():
        if not _is_valid_ip(ip): continue
        new_entries = []
        for entry in entries:
            ts_raw = entry.get("ts")
            if not ts_raw:
                continue
            try:
                ts = datetime.strptime(ts_raw, "%Y-%m-%d %H:%M:%S").timestamp()
            except:
                continue
            if ts >= cutoff:
                new_entries.append(entry)

        new_entries.sort(
            key=lambda x: datetime.strptime(x["ts"], "%Y-%m-%d %H:%M:%S").timestamp(),
            reverse=True
        )
        filtered_delta[ip] = new_entries[:100]

    # ---------------- AGGIUNTA DNS/TLS (ROBUSTA) ----------------
    try:
        from modules.persona_cmd import get_all_personas
        persona_data = get_all_personas()

        # Se è stringa, prova a fare json.loads
        if isinstance(persona_data, str):
            try:
                persona_data = json.loads(persona_data)
            except Exception:
                persona_data = {}

        # Se non è dict, non facciamo nulla
        if isinstance(persona_data, dict):
            for ip, pdata in persona_data.items():
                if ip not in filtered_hosts:
                    filtered_hosts[ip] = []

                filtered_hosts[ip].append({
                    "timestamp": pdata.get("timestamp", ""),
                    "dns_count": pdata.get("dns_count", 0),
                    "tls_count": pdata.get("tls_count", 0)
                })
    except Exception:
        # Se qualcosa va storto, ignoriamo e NON rompiamo la dashboard
        pass

    # ---------------- RETURN ----------------
    return {
        "delta": filtered_delta,
        "drift": filtered_drift,
        "risk": filtered_risk,
        "stability": filtered_stability,
        "hosts": filtered_hosts
    }

def get_host_identity(ip):
    """Raccoglie dati identità host da naming_engine + persona_history + ARP + Wazuh."""
    import json, os, subprocess
    
    identity = {
        "ip": ip,
        "mac": None,
        "hostname": None,
        "os": None,
        "persona_type": None,
        "first_seen": None,
        "last_seen": None
    }
    
    # 1. Dati da naming_engine (fonte principale)
    try:
        from modules.naming_engine import get_asset_info
        asset = get_asset_info(ip)
        if asset:
            identity["hostname"] = asset.get("name")
            identity["persona_type"] = asset.get("role")
    except Exception as e:
        print(f"[host_identity] Errore naming_engine: {e}")
    
    # 2. Timestamp da persona_history
    history_file = f"/opt/nanobot/cache/persona_history/{ip}.jsonl"

    if os.path.exists(history_file):
        timestamps = []
        try:
            with open(history_file, 'r') as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                        ts = entry.get('timestamp')
                        if ts:
                            timestamps.append(ts)
                    except:
                        pass
            
            if timestamps:
                timestamps.sort()
                identity['first_seen'] = timestamps[0]
                identity['last_seen'] = timestamps[-1]
        except Exception as e:
            print(f"[host_identity] Errore lettura history: {e}")
    
    # 3. MAC address da ARP table
    try:
        # Caso speciale: se IP è locale (SOC stesso), prendi MAC dall'interfaccia
        import socket
        hostname = socket.gethostname()
        local_ips = []
        try:
            import netifaces
            for iface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(iface)
                if netifaces.AF_INET in addrs:
                    for addr in addrs[netifaces.AF_INET]:
                        local_ips.append(addr['addr'])
        except ImportError:
            # Fallback senza netifaces
            import subprocess as sp
            result_ip = sp.run(['hostname', '-I'], capture_output=True, text=True, timeout=2)
            local_ips = result_ip.stdout.strip().split()
        
        if ip in local_ips or ip == '127.0.0.1':
            # IP locale: prendi MAC dall'interfaccia principale
            try:
                import netifaces
                for iface in netifaces.interfaces():
                    addrs = netifaces.ifaddresses(iface)
                    if netifaces.AF_LINK in addrs:
                        mac = addrs[netifaces.AF_LINK][0].get('addr')
                        if mac and mac != '00:00:00:00:00:00':
                            identity['mac'] = mac
                            break
            except ImportError:
                # Fallback: leggi da /sys/class/net
                import os
                for iface in os.listdir('/sys/class/net/'):
                    mac_file = f'/sys/class/net/{iface}/address'
                    if os.path.exists(mac_file):
                        with open(mac_file) as f:
                            mac = f.read().strip()
                            if mac and mac != '00:00:00:00:00:00':
                                identity['mac'] = mac
                                break
        else:
            # IP remoto: usa ARP table
            result = subprocess.run(['arp', '-n'], capture_output=True, text=True, timeout=2)
            for line in result.stdout.split('\n'):
                if ip in line:
                    parts = line.split()
                    if len(parts) >= 3 and ':' in parts[2]:
                        identity['mac'] = parts[2]
                        break
    except Exception as e:
        print(f"[host_identity] Errore lettura MAC: {e}")
    
    # 4. OS da Wazuh API
    try:
        from modules.correlation import get_wazuh_token, WAZUH_URL
        import requests
        
        token = get_wazuh_token()
        if token:
            headers = {"Authorization": f"Bearer {token}"}
            
            # Cerca agent per IP (senza select, Wazuh ritorna tutto)
            url = f"{WAZUH_URL}/agents?ip={ip}"
            r = requests.get(url, headers=headers, verify=False, timeout=5)
            if r.status_code == 200:
                agents = r.json().get('data', {}).get('affected_items', [])
                if agents:
                    os_info = agents[0].get('os', {})
                    os_name = os_info.get('name', '')
                    os_version = os_info.get('version', '')
                    if os_name:
                        identity['os'] = f"{os_name} {os_version}".strip()
    except Exception as e:
        print(f"[host_identity] Errore Wazuh API: {e}")
    
    return identity


async def get_external_intel_api(ip: str):
    """Endpoint per recuperare intelligence esterna con cache"""
    try:
        import sys
        sys.path.insert(0, '/opt/nanobot')
        from modules.external_intel import get_external_intel
        
        result = get_external_intel(ip)
        return result
    except Exception as e:
        return {"error": str(e), "ip": ip}
@app.get("/api/persona/overview")
async def api_persona_overview(ip: str):
    from modules.persona_evolution import load_persona_history
    from modules.persona_evolution_v2 import persona_evolution_v2

    history = load_persona_history(ip)
    if not history:
        return JSONResponse({"error": "No history"}, status_code=404)

    last = history[-1]
    evo = persona_evolution_v2(ip)

    return {
        "ip": ip,
        "persona_status": last.get("persona_status"),
        "psi_v2": last.get("psi_v2", 50),
        "risk_score": last.get("score", 10),
        "evolution": evo
    }

@app.get("/api/persona/host_identity")
async def api_persona_host_identity(ip: str):
    identity = get_host_identity(ip)
    return identity


@app.get("/api/persona/psi_timeline")
async def api_persona_psi_timeline(ip: str):
    from modules.persona_evolution import load_persona_history
    history = load_persona_history(ip)

    timeline = []
    for entry in history:
        timeline.append({
            "timestamp": entry.get("timestamp"),
            "psi_v2": entry.get("psi_v2", 50),
            "persona_status": entry.get("persona_status"),
            "risk_score": entry.get("score", 10)
        })

    return {"ip": ip, "timeline": timeline}

@app.get("/api/persona/trend_v2")
async def api_persona_trend_v2(ip: str):
    from modules.persona_trend_v2 import persona_trend_v2
    trend = persona_trend_v2(ip)
    return trend

@app.get("/api/persona/evolution_v2")
async def api_persona_evolution_v2(ip: str):
    from modules.persona_evolution_v2 import persona_evolution_v2
    evo = persona_evolution_v2(ip)
    return evo

@app.get("/api/persona/heatmap")
async def api_persona_heatmap():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "persona_heatmap"
    cached = api_throttle(cache_key, ttl=60)  # Cache per 60 secondi
    if cached is not None:
        return cached

    import glob, json
    from collections import defaultdict

    # ⚠️ LIMITI per evitare 449k entries
    MAX_IPS = 30        # Max 30 IP visualizzati
    MAX_PER_IP = 50     # Max 50 eventi per IP

    # Raccolgo dati per IP con conteggio
    ip_counts = {}
    
    for file in glob.glob("/opt/nanobot/cache/persona_history/*.jsonl"):
        ip = file.split("/")[-1].replace(".jsonl", "")
        count = 0
        with open(file) as f:
            for line in f:
                count += 1
        ip_counts[ip] = count
    
    # Prendo solo i MAX_IPS più attivi
    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:MAX_IPS]
    
    entries = []
    for ip, _ in top_ips:
        file = f"/opt/nanobot/cache/persona_history/{ip}.jsonl"
        ip_entries = []
        try:
            with open(file) as f:
                for line in f:
                    try:
                        obj = json.loads(line)
                        ip_entries.append({
                            "ip": ip,
                            "timestamp": obj.get("timestamp"),
                            "psi_v2": obj.get("psi_v2", 50),
                            "risk_score": obj.get("score", 10)
                        })
                    except:
                        pass
            
            # Ordino per timestamp e prendo ultime MAX_PER_IP
            ip_entries.sort(key=lambda x: x.get("timestamp", ""))
            entries.extend(ip_entries[-MAX_PER_IP:])
        except:
            pass
    
    print(f"📊 Heatmap: {len(entries)} entries da {len(top_ips)} IP (max {MAX_IPS})")

    return api_store(cache_key, {
        "entries": entries,
        "total_ips": len(ip_counts),
        "shown_ips": len(top_ips),
        "truncated": len(ip_counts) > MAX_IPS
    })

def clean_ansi(text):
    return text


def get_disk_system_sync():
    """Versione sincrona per background_monitor (non-async)"""
    try:
        out = subprocess.check_output(
            "df -h / | awk 'NR==2 {print $5}'",
            shell=True
        ).decode().strip()
        return int(out.replace('%', ''))
    except:
        return None

async def get_disk_system():
    """Versione async per endpoint FastAPI"""
    try:
        import asyncio
        out = await asyncio.to_thread(
            subprocess.check_output,
            "df -h / | awk 'NR==2 {print $5}'",
            shell=True
        )
        return int(out.decode().strip().replace('%', ''))
    except:
        return None

def send_telegram_alert(message: str):
    global last_alert_time
    # Throttle: non inviare più di un alert ogni 5 minuti (300 secondi)
    if time.time() - last_alert_time < 300:
        return
    
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    payload = {"chat_id": TELEGRAM_CHAT_ID, "text": message}
    try:
        # Usiamo httpx sincrono per il thread di background
        import httpx
        httpx.post(url, json=payload, timeout=15)
        last_alert_time = time.time()
    except Exception as e:
        print(f"Errore invio Telegram: {e}")

def _read_log_file(path):
    """Helper per leggere file in modo sincrono (usato da asyncio.to_thread)"""
    with open(path, "r") as f:
        return f.readlines()

def _read_log_file_tail(path, max_lines=1000):
    """Helper per leggere solo le ultime N righe di un file (ottimizzato per file grandi)"""
    try:
        with open(path, "r") as f:
            # Se il file è piccolo, leggi tutto
            f.seek(0, 2)  # Vai alla fine
            file_size = f.tell()
            
            if file_size < 100000:  # Meno di 100KB, leggi tutto
                f.seek(0)
                return f.readlines()
            
            # Altrimenti leggi solo le ultime righe
            lines = []
            f.seek(0)
            for line in f:
                lines.append(line)
                if len(lines) > max_lines:
                    lines.pop(0)
            return lines
    except:
        return []

async def parse_logs():
    import asyncio
    parsed = []
    if not os.path.exists(LOG_PATH):
        return []

    try:
        # Ottimizzazione: leggi solo le ultime 1000 righe per evitare rallentamenti
        lines = await asyncio.to_thread(_read_log_file_tail, LOG_PATH, 1000)

        disk_sys_val = await get_disk_system()
        current = None

        for line in lines:
            line = clean_ansi(line).strip()

            if line.startswith("---"):
                # Se avevamo un check in corso, lo salviamo prima di ricominciare
                # Aggiungiamo la condizione: salviamo solo se ha dati validi
                if current and (current["ram"] != "N/A" or current["cpu"] != "N/A"):
                    parsed.append(current)

                # Nuova inizializzazione
                time_match = re.search(r"CHECK\s+(\d{2}:\d{2}:\d{2})", line)
                timestamp = time_match.group(1) if time_match else "00:00:00"
                
                current = {
                    "timestamp": timestamp,
                    "ram": "N/A",
                    "cpu": "N/A",
                    "disk": 0,
                    "disk_system": disk_sys_val,
                    "status": "REACHABLE",
                    "latency": None,
                }
                continue 

            if current is None: continue

            # Popolamento
            if "RAM Available" in line:
                m = re.search(r"(\d+)MB", line)
                if m: current["ram"] = f"{m.group(1)}MB"
            elif "CPU Load" in line:
                m = re.search(r"\((?:1m|5m|15m)\):\s*([\d\.]+)", line)
                if m: current["cpu"] = m.group(1)
            elif "Disk Usage" in line:
                m = re.search(r"(\d+)%", line)
                if m: current["disk"] = int(m.group(1))
            elif "Gateway Latency" in line:
                m = re.search(r"(\d+)ms", line)
                if m: current["latency"] = int(m.group(1))
            elif "UNREACHABLE" in line:
                current["status"] = "UNREACHABLE"

        # Aggiungiamo l'ultimo elemento se esiste ed è valido
        if current and (current["ram"] != "N/A" or current["cpu"] != "N/A"):
            parsed.append(current)

    except Exception as e:
        print(f"DEBUG ERROR: {e}")

    # Ritorna gli ultimi 10, ordinati dal più recente
    return parsed[-10:][::-1]

def load_bans():
    """Carica gli ultimi ban dal database, includendo lat/lon per la mappa."""
    try:
        conn = sqlite3.connect(f"file:{DATABASE_PATH}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Recuperiamo anche lat e lon (caching GeoIP)
        cur.execute("""
            SELECT ip, reason, score, status, timestamp, lat, lon
            FROM bans
            ORDER BY timestamp DESC
            LIMIT 500
        """)

        rows = cur.fetchall()
        conn.close()

        # Convertiamo in dict per il JSON
        return [dict(row) for row in rows]

    except Exception as e:
        print(f"DB ERROR in load_bans(): {e}")
        return []

def compute_threat_level(bans):
    if not bans:
        return {"level": "LOW", "score": 0, "bans": 0}

    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    recent = []

    for b in bans:
        ts = b.get("timestamp")
        if not ts:
            continue
        try:
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is not None:
                dt = dt.replace(tzinfo=None)
        except Exception:
            continue

        if now - dt <= timedelta(hours=24):
            recent.append(b)

    if not recent:
        recent = bans

    scores = []
    for b in recent:
        try:
            scores.append(float(b.get("score", 0)))
        except Exception as e:

            logger.debug(f"Exception caught: {e}")

    avg_score = sum(scores) / len(scores) if scores else 0
    count = len(recent)

    if count > 100 or avg_score >= 80:
        level = "CRITICAL"
    elif count > 50 or avg_score >= 60:
        level = "HIGH"
    elif count > 20 or avg_score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "level": level,
        "score": round(avg_score, 1),
        "bans": count,
    }

def _is_public_ip(ip: str) -> bool:
    """
    FASE 35.2: Ritorna True se l'IP è pubblico e geolocalizzabile.
    Filtra RFC 1918, loopback, link-local, multicast, reserved, e stringhe non valide.
    Previene eccezioni AddressNotFoundError nei lookup GeoIP.
    """
    try:
        if not ip or not isinstance(ip, str):
            return False
        addr = ipaddress.ip_address(ip.strip())
        # Escludi IP privati, loopback, link-local, multicast, reserved
        return not (
            addr.is_private or
            addr.is_loopback or
            addr.is_link_local or
            addr.is_multicast or
            addr.is_reserved or
            addr.is_unspecified
        )
    except (ValueError, AttributeError):
        return False


def geoip_enrich(bans):
    if not GEOIP_ENABLED: return []
    
    # Inizializza i reader qui dentro!
    city_reader = geoip2.database.Reader(GEOIP_CITY_DB)
    
    enriched = []
    for b in bans:
        ip = b.get("ip")
        # Inizializza geo SUBITO per evitare UnboundLocalError negli skip
        geo = {**b, "country": None, "lat": None, "lon": None}
        
        # Skip non-IP strings and private/reserved IPs
        import ipaddress as _ipaddr
        try:
            _obj = _ipaddr.ip_address(str(ip).strip())
            if not _obj.is_global:
                enriched.append(geo) # Ora geo esiste sempre
                continue
        except (ValueError, TypeError):
            enriched.append(geo)     # Ora geo esiste sempre
            continue
        try:
            city = city_reader.city(ip)
            geo["country"] = city.country.iso_code
            geo["lat"] = city.location.latitude
            geo["lon"] = city.location.longitude
        except Exception as e:

            logger.debug(f"Exception caught: {e}") 
        enriched.append(geo)
        
    city_reader.close() # Chiudi sempre il reader
    return enriched

def get_bans_for_ip(ip: str):
    """Ritorna gli ultimi ban per un IP specifico."""
    try:
        conn = sqlite3.connect(f"file:{DATABASE_PATH}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute(
            "SELECT ip, reason, score, status, timestamp FROM bans "
            "WHERE ip = ? ORDER BY timestamp DESC LIMIT 50",
            (ip,)
        )

        rows = cur.fetchall()
        conn.close()
        return [dict(row) for row in rows]
    except Exception as e:
        print(f"DB ERROR get_bans_for_ip: {e}")
        return []

def geoip_lookup_single(ip: str):
    """Usa i reader GeoIP già aperti per arricchire un singolo IP."""
    if not GEOIP_ENABLED or city_reader is None or asn_reader is None:
        return None
    
    # FASE 35.2: Ritorna None per IP privati/non validi
    if not _is_public_ip(ip):
        return None

    geo = {
        "ip": ip,
        "country": None,
        "city": None,
        "lat": None,
        "lon": None,
        "asn": None,
        "org": None,
    }

    # Lookup City
    # Skip non-public IPs
    import ipaddress as _ipaddr
    try:
        _obj = _ipaddr.ip_address(str(ip).strip())
        if not _obj.is_global:
            return geo
    except (ValueError, TypeError):
        return geo
    try:
        city = city_reader.city(ip)
        geo.update({
            "country": city.country.iso_code,
            "city": city.city.name,
            "lat": city.location.latitude,
            "lon": city.location.longitude
        })
    except Exception as e:

        logger.debug(f"Exception caught: {e}")

    # Lookup ASN
    try:
        asn = asn_reader.asn(ip)
        geo.update({
            "asn": asn.autonomous_system_number,
            "org": asn.autonomous_system_organization
        })
    except Exception as e:

        logger.debug(f"Exception caught: {e}")

    return geo

def compute_risk_from_bans(bans_for_ip):
    """Calcola un risk score semplice basato sui ban di quell'IP."""
    if not bans_for_ip:
        return 0

    scores = []
    for b in bans_for_ip:
        try:
            scores.append(float(b.get("score", 0)))
        except Exception as e:

            logger.debug(f"Exception caught: {e}")

    if not scores:
        return 0

    avg = sum(scores) / len(scores)
    # clamp 0–100
    return max(0, min(int(avg), 100))


def compute_mitre_from_bans(bans_for_ip):
    """Deriva le tattiche MITRE in base al reason dei ban."""
    tactics = set()

    for b in bans_for_ip:
        reason = (b.get("reason") or "").lower()

        if "scan" in reason or "recon" in reason:
            tactics.add("Reconnaissance")
        if "bruteforce" in reason or "login" in reason:
            tactics.add("Initial Access")
            tactics.add("Credential Access")
        if "dns" in reason or "c2" in reason or "beacon" in reason:
            tactics.add("Command and Control")
        if "lateral" in reason:
            tactics.add("Lateral Movement")
        if "exfil" in reason:
            tactics.add("Exfiltration")
        if "ransom" in reason or "encrypt" in reason:
            tactics.add("Impact")

    return sorted(tactics)


def generate_recommendations(ip: str, bans_for_ip, risk_score: int):
    """Suggerimenti base in funzione del rischio e dei ban."""
    rec = []

    if risk_score >= 80:
        rec.append(f"Blocca immediatamente l'IP {ip} a livello firewall.")
    if any("bruteforce" in (b.get("reason") or "").lower() for b in bans_for_ip):
        rec.append("Verifica tentativi di login falliti e forza reset credenziali.")
    if any("dns" in (b.get("reason") or "").lower() for b in bans_for_ip):
        rec.append("Analizza il traffico DNS per domini sospetti o DGA.")
    if not rec:
        rec.append("Monitora l'IP per ulteriori attività sospette.")

    return rec

async def query_elasticsearch_for_ip(ip: str):
    ELASTIC_URL = ELASTIC_BASE
    user = os.getenv("ELASTIC_USER")
    password = os.getenv("ELASTIC_PASS")
    AUTH = (user, password)
    
    # Cerchiamo su tutti gli indici di Suricata e Wazuh
    INDICES = "wazuh-*,logs-suricata.eve-*"

    query = {
        "size": 20,
        "query": {
            "bool": {
                "should": [
                    {"match": {"src_ip": ip}},
                    {"match": {"dest_ip": ip}},
                    {"match": {"flow.src_ip": ip}},
                    {"match": {"flow.dest_ip": ip}},
                    # AGGIUNTA: cerchiamo nei dati DNS
                    {"match": {"dns.answers.rdata": ip}},
                    {"match": {"dns.grouped.A": ip}}
                ],
                "minimum_should_match": 1
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}]
    }

    async with httpx.AsyncClient(verify=False) as client:
        try:
            response = await client.post(
                f"{ELASTIC_URL}/{INDICES}/_search",
                json=query,
                auth=AUTH,
                timeout=10.0
            )
            if response.status_code == 200:
                hits = response.json().get("hits", {}).get("hits", [])
                print(f"DEBUG: Trovati {len(hits)} eventi per {ip}")
                return [h["_source"] for h in hits]
            return []
        except Exception as e:
            print(f"DEBUG: Exception: {e}")
            return []

@app.get("/api/health")
async def api_health():
    cache_key = "api_health"
    cached = api_throttle(cache_key, ttl=30)
    if cached is not None:
        return cached

    # 1. Leggiamo i dati LIVE come faceva prima
    logs = await parse_logs()
    
    # 2. Salviamo l'ultimo dato nel DB per lo storico
    if logs:
        last = logs[0]
        try:
            conn = sqlite3.connect("/opt/nanobot/data/nanobot_soc.db")
            cur = conn.cursor()
            ram_val = float(last['ram'].replace('MB','')) if 'MB' in last['ram'] else 0
            cpu_val = float(last['cpu'])
            disk_val = int(last['disk'])
            lat_val = last.get('latency')
            gw_val = last.get('status', 'REACHABLE')
            
            cur.execute("INSERT INTO system_metrics (ram_mb, cpu_percent, disk_percent, latency_ms, gateway_status) VALUES (?,?,?,?,?)",
                        (ram_val, cpu_val, disk_val, lat_val, gw_val))
            
            # Teniamo solo gli ultimi 100 record per non ingrassare il DB
            cur.execute("DELETE FROM system_metrics WHERE id NOT IN (SELECT id FROM system_metrics ORDER BY id DESC LIMIT 100)")
            conn.commit()
            conn.close()
        except Exception as db_err:
            logger.debug(f"Errore salvataggio metriche: {db_err}")

    # 3. Restituiamo gli ultimi 10 (che ora sono nel DB o in memoria)
    # Per sicurezza, rileggiamo dal DB per avere lo storico coerente
    try:
        conn = sqlite3.connect("/opt/nanobot/data/nanobot_soc.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM system_metrics ORDER BY id DESC LIMIT 20")
        rows = cur.fetchall()
        metrics = []
        last_valid_disk = None
        
        for row in rows:
            ts = row['timestamp']
            if 'T' in ts: ts = ts.split('T')[1].split('.')[0]
            
            disk_val = int(row['disk_percent'])
            
            # LOGICA DI SICUREZZA: Se arriva uno 0 anomalo, usa l'ultimo valore valido noto
            if disk_val == 0 and last_valid_disk is not None:
                disk_val = last_valid_disk
            elif disk_val > 0:
                last_valid_disk = disk_val
                
            metrics.append({
                "timestamp": ts,
                "ram": f"{int(row['ram_mb'])}MB",
                "cpu": str(round(row['cpu_percent'], 2)),
                "disk": disk_val,
                "disk_system": disk_val,
                "status": row['gateway_status'] or "REACHABLE",
                "latency": row['latency_ms']
            })
        
        # Tagliamo a 10 elementi per la risposta finale
        metrics = metrics[:10]
        conn.close()
        return api_store(cache_key, JSONResponse(content=metrics))
    except:
        return api_store(cache_key, JSONResponse(content=logs[:10]))



@app.get("/soar_dashboard")
async def soar_dashboard(request: Request):
    """Dashboard dedicata alla Difesa Autonoma SOAR."""
    try:
        import json
        import os
        import time
        from datetime import datetime, timedelta
        from collections import defaultdict
        
        def is_valid_ip(ip):
            if not ip or not isinstance(ip, str): return False
            parts = ip.strip().split('.')
            if len(parts) != 4: return False
            try:
                nums = [int(p) for p in parts]
            except: return False
            if nums[0] == 10 or (nums[0] == 192 and nums[1] == 168) or nums[0] == 127: return False
            return True
        
        # 1. Multi-vettori da bans (fallback robusto)
        multi_vectors = []
        try:
            from modules.correlation_engine import detect_multi_vector
            multi_vectors = detect_multi_vector(hours=720) or []
        except:
            pass
        
        if not multi_vectors:
            ip_vectors = defaultdict(set)
            try:
                cutoff = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
                with sqlite3.connect('/opt/nanobot/data/nanobot_soc.db') as c:
                    c.row_factory = sqlite3.Row
                    cur = c.cursor()
                    cur.execute("SELECT ip, reason FROM bans WHERE timestamp >= ?", (cutoff,))
                    for row in cur.fetchall():
                        ip = row['ip']
                        if not is_valid_ip(ip): continue
                        reason = (row['reason'] or '').upper()
                        if 'BRUTE' in reason or 'SSH' in reason: ip_vectors[ip].add('BRUTE_FORCE')
                        if 'PHISHING' in reason: ip_vectors[ip].add('PHISHING')
                        if 'ZTNA' in reason: ip_vectors[ip].add('POLICY_VIOLATION')
                        if 'C2' in reason or 'MALWARE' in reason or 'BOTNET' in reason: ip_vectors[ip].add('MALWARE')
                        if 'SCAN' in reason: ip_vectors[ip].add('SCANNING')
                        if 'TI' in reason or 'THREAT' in reason: ip_vectors[ip].add('TI_MATCH')
                for ip, vecs in ip_vectors.items():
                    if len(vecs) >= 2:
                        multi_vectors.append({"ip": ip, "attack_types": sorted(vecs), "count": len(vecs), "severity": "HIGH"})
            except:
                pass
        
        # 2. Query DB
        conn = sqlite3.connect(DATABASE_PATH)
        conn.row_factory = sqlite3.Row

        # Auto-ban recenti (ultime 24h, max 20)
        auto_bans = conn.execute(
            "SELECT ip, reason, timestamp, duration_minutes FROM bans WHERE ip IS NOT NULL AND TRIM(ip) != '' AND timestamp >= datetime('now', '-24 hours') ORDER BY timestamp DESC LIMIT 20"
        ).fetchall()

        # Top Attori - fallback robusto
        actors = []
        try:
            from modules.threat_intelligence import cluster_threat_actors
            actors_data = cluster_threat_actors(hours=720)
            actors = [{"actor_name": aid, "count": adata.get("total_events", 0)}
                      for aid, adata in actors_data.items()]
            actors.sort(key=lambda x: x["count"], reverse=True)
            actors = actors[:10]
        except:
            pass
        
        if not actors:
            try:
                cutoff = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
                with sqlite3.connect('/opt/nanobot/data/threat_tracking.db') as c:
                    c.row_factory = sqlite3.Row
                    cur = c.cursor()
                    cur.execute("""
                        SELECT a.actor_id, a.classification, COUNT(DISTINCT s.session_id) as session_count
                        FROM threat_actors a
                        LEFT JOIN attack_sessions s ON a.actor_id = s.actor_id
                        WHERE a.last_seen >= ? OR a.last_seen IS NULL
                        GROUP BY a.actor_id
                        ORDER BY session_count DESC
                        LIMIT 10
                    """, (cutoff,))
                    for row in cur.fetchall():
                        actors.append({"actor_name": row['actor_id'], "count": row['session_count'] or 0})
            except:
                pass

        # Top Campagne
        campaigns = []
        try:
            cutoff = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
            with sqlite3.connect('/opt/nanobot/data/threat_tracking.db') as c:
                c.row_factory = sqlite3.Row
                cur = c.cursor()
                cur.execute("""
                    SELECT campaign_id, name, risk_score, status
                    FROM campaigns
                    WHERE last_seen >= ? OR created_at >= ? OR last_seen IS NULL
                    ORDER BY risk_score DESC
                    LIMIT 10
                """, (cutoff, cutoff))
                for row in cur.fetchall():
                    campaigns.append(dict(row))
        except:
            pass

        conn.close()
        
        # 3. Cooldown attivi
        cooldown_file = "/opt/nanobot/data/soar_cooldown.json"
        active_cooldowns = []
        if os.path.exists(cooldown_file):
            with open(cooldown_file, 'r') as f:
                cooldowns = json.load(f)
            now = time.time()
            for key, ts in cooldowns.items():
                elapsed_min = (now - ts) / 60
                if elapsed_min < 30:
                    parts = key.rsplit('_', 1)
                    ip = parts[0] if len(parts) > 1 else key
                    action = parts[1] if len(parts) > 1 else 'unknown'
                    active_cooldowns.append({"ip": ip, "action": action, "remaining_min": int(30 - elapsed_min)})

        active_cooldowns.sort(key=lambda x: x['remaining_min'], reverse=True)

        return templates.TemplateResponse("soar_dashboard.html", {
            "request": request,
            "multi_vectors": multi_vectors[:15],
            "unique_actors_count": len(actors),
            "auto_bans": [dict(row) for row in auto_bans],
            "actors": actors,
            "campaigns": campaigns,
            "active_cooldowns": active_cooldowns
        })
    except Exception as e:
        traceback.print_exc()
        return {"error": str(e)}




@app.get("/auto-investigate/schedule/detail/{schedule_id}")
async def get_schedule_detail(schedule_id: str):
    """Restituisce i dettagli completi di una schedulazione"""
    try:
        import json
        from pathlib import Path
        schedules_file = "/opt/nanobot/modules/auto_investigate/data/schedules.json"
        
        if not Path(schedules_file).exists():
            return {"error": "File schedulazioni non trovato"}
        
        with open(schedules_file, 'r') as f:
            schedules = json.load(f)
        
        # Cerca la schedulazione per ID
        for sched in schedules.get("schedules", []):
            if sched.get("id") == schedule_id:
                # Arricchisci con informazioni aggiuntive
                detail = {
                    "id": sched.get("id"),
                    "target": sched.get("target"),
                    "frequency": sched.get("frequency"),
                    "pipeline": sched.get("pipeline", "full"),
                    "next_run": sched.get("next_run"),
                    "last_run": sched.get("last_run"),
                    "created_at": sched.get("created_at"),
                    "status": sched.get("status", "active"),
                    "enabled": sched.get("enabled", True),
                    "parameters": sched.get("parameters", {}),
                    "history": sched.get("history", [])
                }
                return {"success": True, "schedule": detail}
        
        return {"error": "Schedulazione non trovata"}
    
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/bans")
async def api_bans(page: int = 1, limit: int = 10, search: str = "", status: str = "all"):
    bans = load_bans()
    
    # Filtro di ricerca (IP o Reason)
    if search:
        search_lower = search.lower()
        bans = [b for b in bans if search_lower in str(b.get('ip', '')).lower() or search_lower in str(b.get('reason', '')).lower()]

    # Filtro per stato (active/inactive) - usa il campo 'status' del DB
    if status and status != 'all':
        target_status = status.upper() # Es: 'ACTIVE' o 'INACTIVE'
        bans = [b for b in bans if str(b.get('status', '')).upper() == target_status]
    
    total = len(bans)
    
    # Paginazione
    start = (page - 1) * limit
    end = start + limit
    paginated_bans = bans[start:end]
    
    return JSONResponse(content={
        "bans": paginated_bans,
        "total": total,
        "page": page,
        "limit": limit,
        "pages": (total + limit - 1) // limit
    })

@app.get("/api/bans_24h")
async def api_bans_24h():
    count = db_count_recent_bans(hours=24)
    return {"count": count}

@app.get("/api/threat_level")
async def api_threat_level():
    conn = sqlite3.connect(DATABASE_PATH)
    cur = conn.cursor()
    
    # 1. Ban ultime 24 ore
    cur.execute("SELECT COUNT(*) FROM bans WHERE timestamp >= datetime('now', '-1 day')")
    count_24h = cur.fetchone()[0]
    
    # 2. Ban ultimi 7 giorni
    cur.execute("SELECT COUNT(*) FROM bans WHERE timestamp >= datetime('now', '-7 days')")
    count_7d = cur.fetchone()[0]
    
    # 3. Ban totali
    cur.execute("SELECT COUNT(*) FROM bans")
    count_total = cur.fetchone()[0]
    
    # 4. Media score (su tutti i ban: dato significativo anche senza ban recenti)
    cur.execute("SELECT AVG(score) FROM bans")
    result = cur.fetchone()[0]
    avg_score = round(result, 1) if result is not None else 0
    
    conn.close()
    
    # 5. Logica di classificazione (basata su 7 giorni)
    if count_7d > 50:
        level = "HIGH"
    elif count_7d > 10:
        level = "MEDIUM"
    else:
        level = "LOW"
    
    # 6. Restituzione JSON esteso
    return {
        "level": level,
        "count_24h": count_24h,
        "count_7d": count_7d,
        "count_total": count_total,
        "avg_score": avg_score
    }

@app.get("/api/geoip_bans")
async def api_geoip_bans(request: Request):
    params = request.query_params
    status_filter = params.get("status", "all")
    search_filter = params.get("search", "")
    
    # Cache attiva SOLO se non ci sono filtri specifici
    is_default_view = (status_filter == "all" and not search_filter)
    
    if is_default_view:
        cached = api_throttle("geoip_bans_all", ttl=120)
        if cached is not None: return cached

    min_score = int(params.get("min_score", 0))
    bans = load_bans()

    # Applicazione filtri
    if search_filter:
        s = search_filter.lower()
        bans = [b for b in bans if s in str(b.get('ip', '')).lower() or s in str(b.get('reason', '')).lower()]
        
    if status_filter != 'all':
        t = status_filter.upper()
        bans = [b for b in bans if str(b.get('status', '')).upper() == t]

    if not bans:
        return JSONResponse(content=[])

    enriched = geoip_enrich(bans)
    filtered = [e for e in enriched if int(e.get("score") or 0) >= min_score]

    result = JSONResponse(content=filtered)
    
    # Salviamo in cache solo se era la vista default
    if is_default_view:
        api_store("geoip_bans_all", result)
        
    return result

@app.get("/api/investigate/ip/{ip}")
async def api_investigate_ip(ip: str):
    # 0) Validazione Input
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content={"error": "Formato IP non valido", "ip": ip}
        )

    try:
        # 1) Bans da SQLite
        bans_for_ip = get_bans_for_ip(ip)

        # 2) GeoIP
        geo = geoip_lookup_single(ip) or {}

        # 3) Dati calcolati
        risk_score = compute_risk_from_bans(bans_for_ip)
        mitre = compute_mitre_from_bans(bans_for_ip)
        recommendations = generate_recommendations(ip, bans_for_ip, risk_score)

        # 4) Query Elasticsearch (EVENTI RAW)
        es_events = []
        try:
            es_events = await query_elasticsearch_for_ip(ip)
        except Exception as e:
            print(f"DEBUG: ES Query fallita: {e}")

        # 5) Parsing sicuro degli eventi
        suricata_alerts = []
        wazuh_alerts = []
        dns_events = []
        flow_events = []

        if isinstance(es_events, list):
            for e in es_events:

                # ALERT Suricata
                if e.get("event_type") == "alert":
                    suricata_alerts.append(e)

                # Wazuh
                if "rule" in e:
                    wazuh_alerts.append(e)

                # DNS
                if e.get("event_type") == "dns":
                    dns_events.append({
                        "timestamp": e.get("@timestamp"),
                        "src_ip": e.get("src_ip"),
                        "dest_ip": e.get("dest_ip"),
                        "rrname": e.get("dns", {}).get("rrname"),
                        "answers": e.get("dns", {}).get("answers", [])
                    })

                # FLOW
                if e.get("event_type") == "flow":
                    flow_events.append({
                        "timestamp": e.get("@timestamp"),
                        "src_ip": e.get("src_ip"),
                        "dest_ip": e.get("dest_ip"),
                        "proto": e.get("proto"),
                        "state": e.get("flow", {}).get("state"),
                        "bytes_toserver": e.get("flow", {}).get("bytes_toserver"),
                        "bytes_toclient": e.get("flow", {}).get("bytes_toclient"),
                        "ja3": e.get("tls", {}).get("ja3")
                    })

        # 6) Timeline potenziata (DNS + FLOW + ALERT)
        timeline = []

        for d in dns_events:
            timeline.append({
                "type": "dns",
                **d
            })

        for f in flow_events:
            timeline.append({
                "type": "flow",
                **f
            })

        for a in suricata_alerts:
            timeline.append({
                "type": "alert",
                "timestamp": a.get("@timestamp"),
                "src_ip": a.get("src_ip"),
                "dest_ip": a.get("dest_ip"),
                "signature": a.get("alert", {}).get("signature"),
                "severity": a.get("alert", {}).get("severity")
            })

        # Ordina per timestamp
        timeline.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

        # 7) Payload finale
        result = {
            "ip": ip,
            "geo": geo,
            "recent_bans": bans_for_ip or [],
            "risk_score": risk_score,
            "mitre": mitre or [],
            "recommendations": recommendations,
            "suricata_events": suricata_alerts,
            "wazuh_alerts": wazuh_alerts,
            "dns_events": dns_events,
            "flow_events": flow_events,
            "timeline": timeline
        }

        return JSONResponse(content=result)

    except Exception as e:
        print(f"CRITICAL ERROR in investigate_ip: {e}")
        return JSONResponse(
            status_code=500,
            content={
                "error": "Errore interno durante l'indagine",
                "ip": ip,
                "recent_bans": []
            }
        )

@app.get("/api/threatintel/ip/{ip}")
async def api_threatintel_ip(ip: str):
    # Validazione IP
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content={"error": "Formato IP non valido", "ip": ip}
        )

    try:
        # Chiamata al motore TI avanzato
        ti = await get_threat_intel(ip)

        return JSONResponse(content={
            "ip": ip,
            "timestamp": ti.get("timestamp"),
            "negative": ti.get("negative"),
            "geoip": ti.get("geoip"),
            "abuseipdb": ti.get("abuseipdb"),
            "virustotal": ti.get("virustotal"),
            "otx": ti.get("otx"),
            "urlscan": ti.get("urlscan"),
            "threatfox": ti.get("threatfox"),
            "dns_flow": ti.get("dns_flow"),
            "threat_score": ti.get("threat_score"),
            "persona": ti.get("persona"),
            "mitre": ti.get("mitre"),
            "summary": ti.get("summary"),
        })

    except Exception as e:
        print(f"CRITICAL ERROR in threatintel_ip: {e}")
        return JSONResponse(
            status_code=500,
            content={"error": "Errore interno durante la Threat Intelligence", "ip": ip}
        )

@app.post("/api/ban_ip/{ip}")
async def api_ban_ip(ip: str, request: Request = None):
    # 0) Validazione Input
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content={"status": "error", "message": "Formato IP non valido"}
        )

    try:
        # 1) Estrai la ragione dalla richiesta (se presente)
        reason = "Ban manuale da dashboard"
        if request:
            try:
                body = await request.json()
                reason = body.get("reason", reason)
            except Exception as e:

                logger.debug(f"Exception caught: {e}")

        # 2) Aggiungi al database locale (bans.json)
        bans_file = "/opt/nanobot/data/bans.json"
        try:
            with open(bans_file, 'r') as f:
                bans_db = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            bans_db = []

        # Verifica se l'IP è già bannato
        existing_ips = {b['ip'] for b in bans_db}
        if ip not in existing_ips:
            new_ban = {
                "ip": ip,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "reason": reason,
                "source": "manual",
                "active": True
            }
            bans_db.append(new_ban)
            with open(bans_file, 'w') as f:
                json.dump(bans_db, f, indent=4)
            print(f"✅ IP {ip} salvato in bans.json")
        else:
            print(f"⚠️ IP {ip} già presente in bans.json")

        # 2b) SALVA ANCHE IN SQLITE per la dashboard
        try:
            conn = sqlite3.connect(DATABASE_PATH)
            cur = conn.cursor()
            
            # Verifica se esiste già
            cur.execute("SELECT ip FROM bans WHERE ip = ?", (ip,))
            if not cur.fetchone():
                # Inserisci nuovo ban
                cur.execute("""
                    INSERT INTO bans (ip, reason, score, status, timestamp, lat, lon)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (ip, reason, 10, "ACTIVE", datetime.now().isoformat(), None, None))
                conn.commit()
                print(f"✅ IP {ip} salvato in SQLite")
            else:
                print(f"⚠️ IP {ip} già presente in SQLite")
            
            conn.close()
        except Exception as e:
            print(f"⚠️ Errore salvataggio SQLite: {e}")

        # 3) Esegui il blocco effettivo con nft
        result = subprocess.run(
            ["nft", "add", "element", "inet", "nanobot_filter", "blackhole", "{", ip, "}"],
            capture_output=True,
            text=True
        )
        
        if result.returncode == 0:
            print(f"✅ IP {ip} bloccato con nft")
            return {"status": "success", "ip": ip, "message": "IP bannato e bloccato"}
        else:
            print(f"⚠️ Salvato in DB ma errore nft: {result.stderr}")
            return {"status": "partial_success", "ip": ip, "message": "Salvato ma errore firewall", "error": result.stderr}

    except Exception as e:
        print(f"ERROR: Fallito ban per IP {ip}: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": f"Impossibile completare il ban: {str(e)}"}
        )

async def api_ban_ip(ip: str):
    # 0) Validazione Input: impedisce iniezioni tramite il parametro ip
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse(
            status_code=400, 
            content={"status": "error", "message": "Formato IP non valido"}
        )

    try:
        # 1) Esecuzione del comando di ban
        # Rimuovi il commento se vuoi attivare l'azione reale su iptables
        # subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
        
        print(f"BANNED IP: {ip}")
        
        # 2) Opzionale: inserimento nel DB SQLite
        # conn = sqlite3.connect(DATABASE_PATH)
        # conn.execute("INSERT INTO bans ...")
        # conn.commit()
        # conn.close()

        return {"status": "success", "ip": ip}

    except Exception as e:
        print(f"ERROR: Fallito ban per IP {ip}: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": "Impossibile completare il ban"}
        )

# Timestamp di avvio backend
START_TIME = time.time()


@app.post("/api/unban/{ip}")
async def api_unban(ip: str):
    # 0) Validazione Input
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content={"status": "error", "message": "Formato IP non valido"}
        )

    try:
        # 1) Rimuovi da bans.json
        bans_file = "/opt/nanobot/data/bans.json"
        try:
            with open(bans_file, 'r') as f:
                bans_db = json.load(f)
            bans_db = [b for b in bans_db if b['ip'] != ip]
            with open(bans_file, 'w') as f:
                json.dump(bans_db, f, indent=4)
            print(f"✅ IP {ip} rimosso da bans.json")
        except Exception as e:
            print(f"⚠️ Errore rimozione da bans.json: {e}")

        # 2) Rimuovi da SQLite
        try:
            conn = sqlite3.connect(DATABASE_PATH)
            cur = conn.cursor()
            cur.execute("DELETE FROM bans WHERE ip = ?", (ip,))
            conn.commit()
            conn.close()
            print(f"✅ IP {ip} rimosso da SQLite")
        except Exception as e:
            print(f"⚠️ Errore rimozione da SQLite: {e}")

        # 3) Rimuovi da nftables
        result = subprocess.run(
            ["nft", "delete", "element", "inet", "nanobot_filter", "blackhole", "{", ip, "}"],
            capture_output=True,
            text=True
        )
        
        if result.returncode == 0:
            print(f"✅ IP {ip} rimosso da nftables")
            return {"status": "success", "ip": ip, "message": "IP sbloccato con successo"}
        else:
            print(f"⚠️ Rimosso da DB ma errore nft: {result.stderr}")
            return {"status": "partial_success", "ip": ip, "message": "Rimosso da DB ma errore firewall", "error": result.stderr}

    except Exception as e:
        print(f"ERROR: Fallito unban per IP {ip}: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": f"Impossibile completare lo sblocco: {str(e)}"}
        )


@app.get("/api/mitre_stats")
async def get_mitre_stats():
    """Calcola le tattiche MITRE aggregate con dettagli IP dai ban recenti."""
    from collections import defaultdict
    from datetime import datetime, timedelta
    
    try:
        tactics_data = defaultdict(lambda: {"count": 0, "details": [], "last_seen": None})
        total_alerts = 0
        
        conn = sqlite3.connect(f"file:{DATABASE_PATH}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        cur.execute("SELECT ip, reason, timestamp FROM bans ORDER BY timestamp DESC LIMIT 2000")
        rows = cur.fetchall()
        conn.close()
        
        cutoff = datetime.now() - timedelta(hours=24)
        
        for row in rows:
            reason = (row["reason"] or "").lower()
            ip = row["ip"] or "Unknown"
            ts_str = row["timestamp"] or ""
            
            try:
                if ts_str:
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                    if ts < cutoff:
                        continue
            except:
                pass
            
            total_alerts += 1
            
            # Mappatura reason -> Tattica MITRE (V2 - Expanded Coverage)
            matched_tactics = []
            
            # 1. Reconnaissance: Scanning, Probing, Enumeration
            if any(k in reason for k in ["scan", "recon", "nmap", "probe", "enumerat", "portscan", "masscan"]):
                matched_tactics.append("Reconnaissance")
            
            # 2. Credential Access / Initial Access: Brute Force, Auth Failures, Phishing
            if any(k in reason for k in ["bruteforce", "brute_force", "login", "auth", "credential", "password", "phish", "spoof", "impersonation"]):
                matched_tactics.extend(["Initial Access", "Credential Access"])
            
            # 3. Command & Control: Malware, Botnets, C2 Channels, DNS Tunneling
            if any(k in reason for k in ["c2", "command_and_control", "beacon", "malware", "botnet", "trojan", "rat", "dns_tunnel", "ghost_domain"]):
                matched_tactics.append("Command and Control")
            
            # 4. Execution: Exploits, Vulnerabilities, Code Injection
            if any(k in reason for k in ["exploit", "vuln", "injection", "code_exec", "shell", "reverse_shell"]):
                matched_tactics.append("Execution")
            
            # 5. Lateral Movement: SMB, RDP, Remote Services abuse
            if any(k in reason for k in ["lateral", "smb", "rdp", "remote_desktop", "psexec", "wmi"]):
                matched_tactics.append("Lateral Movement")
            
            # 6. Exfiltration: Data Leak, Upload Large Files
            if any(k in reason for k in ["exfil", "leak", "upload_large", "data_transfer_out"]):
                matched_tactics.append("Exfiltration")
            
            # 7. Impact: Ransomware, Wiping, DDoS
            if any(k in reason for k in ["ransom", "encrypt", "wipe", "ddos", "dos_attack", "destructive"]):
                matched_tactics.append("Impact")
            
            # 8. Defense Evasion: Obfuscation, Anti-analysis
            if any(k in reason for k in ["obfuscat", "anti_vm", "packer", "evasion"]):
                matched_tactics.append("Defense Evasion")
            
            # 9. Discovery: System Info Gathering
            if any(k in reason for k in ["discovery", "systeminfo", "whoami", "netstat"]):
                matched_tactics.append("Discovery")

            # FALLBACK INTELLIGENTE: Se nessuna keyword matcha ma è un alert Suricata/CrowdSec grave,
            # assumiamo sia almeno Recon o Execution (comportamento default per high severity)
            if not matched_tactics:
                if "suricata" in reason or "major-severity" in reason or "high-risk" in reason:
                    # Default prudente: consideralo come tentativo di accesso o scan non classificato
                    matched_tactics.append("Reconnaissance") 
                elif "manual_ban" in reason or "recidivo" in reason:
                    # Ban manuale spesso segue attività sospette varie
                    matched_tactics.append("Initial Access")
            
            for tactic in matched_tactics:
                tactics_data[tactic]["count"] += 1
                
                # Traccia l'ultimo evento visto per questa tattica
                current_last_seen = tactics_data[tactic].get("last_seen")
                if not current_last_seen or ts_str > current_last_seen:
                    tactics_data[tactic]["last_seen"] = ts_str
                
                # Salviamo max 5 dettagli per tattica
                if len(tactics_data[tactic]["details"]) < 5:
                    tactics_data[tactic]["details"].append({
                        "ip": ip,
                        "reason": row["reason"] or "Sconosciuto",
                        "time": ts_str.split(" ")[1] if " " in ts_str else ts_str
                    })
        
        return JSONResponse(content={
            "tactics": dict(tactics_data),
            "total_alerts": total_alerts,
            "timestamp": datetime.now().isoformat()
        })
    
    except Exception as e:
        print(f"ERROR in /api/mitre_stats: {e}")
        return JSONResponse(content={"tactics": {}, "total_alerts": 0, "error": str(e)})


@app.get("/api/dashboard_stats")
async def dashboard_stats():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "dashboard_stats"
    cached = api_throttle(cache_key, ttl=15)  # Cache per 15 secondi (dashboard refresh)
    if cached is not None:
        return cached

    # ⏳ 1) Evita di interrogare Elastic nei primi 35 secondi
    if time.time() - START_TIME < 35:
        return api_store(cache_key, {
            "elastic": "BOOTING",
            "processing_rate": 0,
            "recent_errors": 0,
            "yellow_reason": None
        })

    # ============================
    # 2) STATO ELASTICSEARCH
    # ============================
    elastic_status = "DOWN"
    yellow_reason = None

    try:
        import httpx
        async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
            resp = await client.get(
                f"{ELASTIC_BASE}/_cluster/health",
                auth=(ELASTIC_USER, ELASTIC_PASS)
            )

        if resp.status_code == 200:
            data = resp.json()
            status = data.get("status", "").lower()

            if status in ["green", "yellow"]:
                elastic_status = status.upper()
            else:
                elastic_status = "RED"
        else:
            print(f"[ELASTIC CHECK] Status code non 200: {resp.status_code}")
            elastic_status = "DOWN"

    except Exception as e:
        print(f"[ELASTIC CHECK ERROR] {type(e).__name__}: {e}")
        traceback.print_exc()
        elastic_status = "DOWN"

    # ============================
    # 2b) MOTIVO DELLO YELLOW
    # ============================
    if elastic_status == "YELLOW":
        try:
            shards_resp = requests.get(
                f"{ELASTIC_BASE}/_cat/shards?format=json",
                auth=(ELASTIC_USER, ELASTIC_PASS),
                verify=False,
                timeout=15
            )
            shards = shards_resp.json()

            unassigned = [s for s in shards if s.get("state") == "UNASSIGNED"]

            if unassigned:
                yellow_reason = f"{len(unassigned)} shard replica non assegnate"
            else:
                yellow_reason = "Replica non allocabile (cluster single-node)"

        except Exception:
            yellow_reason = "Errore nel recupero motivazione"

    # ============================
    # 3) ERRORI RECENTI
    # ============================
    recent_errors = 0
    try:
        out = subprocess.check_output(
            "grep -i 'error' /opt/nanobot/soc_health.log | tail -n 20 | wc -l",
            shell=True
        ).decode().strip()
        recent_errors = int(out)
    except Exception as e:

        logger.debug(f"Exception caught: {e}")

    # ============================
    # 4) THROUGHPUT SURICATA (15m)
    # ============================
    processing_rate = 0
    try:
        query = {
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": "now-15m",
                        "lte": "now"
                    }
                }
            }
        }

        resp = requests.post(
            f"{ELASTIC_BASE}/.ds-logs-suricata.eve-*/_count",
            json=query,
            auth=(ELASTIC_USER, ELASTIC_PASS),
            verify=False,
            timeout=15
        )

        if resp.status_code == 200:
            count = resp.json().get("count", 0)
            processing_rate = round(count / 15, 1)
    except Exception as e:

        logger.debug(f"Exception caught: {e}")

    # ============================
    # 5) RETURN COMPLETO
    # ============================
    return api_store(cache_key, {
        "elastic": elastic_status,
        "yellow_reason": yellow_reason,
        "processing_rate": processing_rate,
        "recent_errors": recent_errors
    })

# ---------------------------------------------------------
# 🛡️ WHITELIST MANAGER API (SOC v3.1)
# ---------------------------------------------------------
from modules.whitelist_manager import add_entry, remove_entry, list_all, check_usage

@app.get("/api/wl/list")
def api_wl_list():
    try:
        return {"status": "ok", "data": list_all()}
    except Exception as e:
        print(f"❌ ERRORE in execute_query: {type(e).__name__}: {e}")
        traceback.print_exc()
        return {"status": "error", "error": str(e)}

@app.get("/api/wl/check")
async def api_wl_check(request: Request):
    try:
        entry = request.query_params.get("entry")
        if not entry:
            return {"status": "error", "error": "Missing entry"}

        res = check_usage(entry)
        return {"status": "ok", "found_in": list(res.keys())}

    except Exception as e:
        print(f"❌ ERRORE in execute_query: {type(e).__name__}: {e}")
        traceback.print_exc()
        return {"status": "error", "error": str(e)}

@app.post("/api/wl/add")
async def api_wl_add(request: Request):
    try:
        payload = await request.json()
        entry = payload.get("entry")
        category = payload.get("category")

        if not entry or not category:
            return {"status": "error", "error": "Missing entry or category"}

        ok = add_entry(category, entry)
        return {"status": "ok", "added": ok}

    except Exception as e:
        print(f"❌ ERRORE in execute_query: {type(e).__name__}: {e}")
        traceback.print_exc()
        return {"status": "error", "error": str(e)}

@app.post("/api/wl/remove")
async def api_wl_remove(request: Request):
    try:
        payload = await request.json()
        entry = payload.get("entry")
        category = payload.get("category")

        if not entry or not category:
            return {"status": "error", "error": "Missing entry or category"}

        ok = remove_entry(category, entry)
        return {"status": "ok", "removed": ok}

    except Exception as e:
        print(f"❌ ERRORE in execute_query: {type(e).__name__}: {e}")
        traceback.print_exc()
        return {"status": "error", "error": str(e)}

@app.get("/api/cron_status")
async def cron_status():
    log_file = "/opt/nanobot/logs/elastic_cron.log"

    last_fix = None
    last_health = None

    try:
        with open(log_file, "r") as f:
            lines = f.readlines()[-50:]  # leggiamo solo le ultime 50 righe

        for line in reversed(lines):
            if "[elastic_fix]" in line and last_fix is None:
                last_fix = line.strip()
            if "[health_check]" in line and last_health is None:
                last_health = line.strip()
            if last_fix and last_health:
                break

    except Exception as e:
        return {
            "status": "ERROR",
            "error": str(e),
            "last_fix": None,
            "last_health": None
        }

    return {
        "status": "OK",
        "last_fix": last_fix,
        "last_health": last_health
    }

# =====================================
# 📋 NANOBOT COMMANDS PAGE (v1.0)
# =====================================

# Import necessari per i comandi
import sys
sys.path.insert(0, "/opt/nanobot")  # FIX: aggiungi root per config.py
# import re

# Modelli Pydantic per le richieste
from pydantic import BaseModel

class CommandRequest(BaseModel):
    command: str

# Route per la pagina comandi

@app.get("/query")
async def query_page(request: Request):
    """Pagina Query Builder Interattivo"""
    return templates.TemplateResponse("query.html", {"request": request})

from pydantic import BaseModel
from typing import List, Optional
import time

class QueryFilter(BaseModel):
    field: str
    operator: str
    value: str

class QueryRequest(BaseModel):
    index: str
    time_range: str
    limit: int
    filters: List[QueryFilter]
    page: int = 1
    per_page: int = 50
    page: int = 1
    per_page: int = 50

class DSLQueryRequest(BaseModel):
    index: str
    dsl: dict



@app.post("/api/query/execute")
async def execute_query(req: QueryRequest):
    """Esegue query su Elasticsearch con filtri dinamici"""
    print(f"🔍 execute_query chiamato con: index={req.index}, time_range={req.time_range}, limit={req.limit}, filters={req.filters}")
    
    # Genera cache key basata sui parametri della richiesta
    import hashlib
    params_str = f"{req.index}_{req.time_range}_{req.limit}_{str(req.filters)}"
    cache_key = f"execute_query_{hashlib.md5(params_str.encode()).hexdigest()[:16]}"
    
    # Throttle: controlla se abbiamo una risposta in cache
    cached = api_throttle(cache_key, ttl=30)  # Cache per 30 secondi (query pesanti)
    if cached is not None:
        return cached
    try:
        start_time = time.time()
        
        # Costruisci query DSL
        must_clauses = []
        
        # Time range (supporta valori custom come "45m", "2h", "3d")
        time_map = {
            "15m": "now-15m",
            "1h": "now-1h", 
            "24h": "now-24h",
            "7d": "now-7d"
        }
        
        # Se è un valore predefinito, usa la mappa
        if req.time_range in time_map:
            gte_time = time_map[req.time_range]
        else:
            # Altrimenti usa il valore custom direttamente (es: "45m" -> "now-45m")
            gte_time = f"now-{req.time_range}"
        must_clauses.append({"range": {"@timestamp": {"gte": gte_time}}})
        
        # Filtri utente
        for f in req.filters:
            if f.operator == "=":
                must_clauses.append({"term": {f.field: f.value}})
            elif f.operator == "!=":
                must_clauses.append({"bool": {"must_not": [{"term": {f.field: f.value}}]}})
            elif f.operator == "contains":
                must_clauses.append({"wildcard": {f.field: f"*{f.value}*"}})
            elif f.operator == ">":
                must_clauses.append({"range": {f.field: {"gt": int(f.value)}}})
            elif f.operator == "<":
                must_clauses.append({"range": {f.field: {"lt": int(f.value)}}})
            elif f.operator == "exists":
                must_clauses.append({"exists": {"field": f.field}})
        
        # Query DSL completa con paginazione
        # Estrai parametri paginazione (default: pagina 1, 50 risultati)
        page = 1
        per_page = 50

        from_offset = (page - 1) * per_page
        dsl_query = {
            "from": from_offset,
            "size": per_page,
            "query": {"bool": {"must": must_clauses}},
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["@timestamp", "src_ip", "dest_ip", "src_port", "dest_port", 
                       "alert.signature", "event_type", "proto", "geoip.country_name",
                       "hostname", "url", "http.user_agent"]
        }
        
        # Esegui query su Elastic
        auth = (ELASTIC_USER, ELASTIC_PASS)
        es_url = f"{ELASTIC_BASE}/{req.index}/_search"
        
        print(f"📡 Eseguo query su {es_url}")
        async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
            r = await client.post(es_url, json=dsl_query, auth=auth)
            data = r.json()
            print(f"✅ Risposta Elastic: status={r.status_code}, total={data.get('hits', {}).get('total', {}).get('value', 0)}")
            
            if r.status_code != 200:
                print(f"❌ Errore Elastic: {data}")
                return api_store(cache_key, {"status": "error", "error": data.get("error", {}).get("reason", "Errore Elastic")})
        
        # Processa risultati
        hits = data.get("hits", {}).get("hits", [])
        total = data.get("hits", {}).get("total", {}).get("value", 0)
        took_ms = data.get("took", 0)
        
        # Estrai campi utili
        results = []
        for h in hits:
            src = h.get("_source", {})
            alert = src.get("alert", {})
            geoip = src.get("geoip", {})
            
            results.append({
                "@timestamp": src.get("@timestamp", ""),
                "src_ip": src.get("src_ip", ""),
                "dest_ip": src.get("dest_ip", ""),
                "src_port": src.get("src_port", ""),
                "dest_port": src.get("dest_port", ""),
                "signature": alert.get("signature", ""),
                "event_type": src.get("event_type", ""),
                "proto": src.get("proto", ""),
                "country": geoip.get("country_name", ""),
                "hostname": src.get("hostname", ""),
                "url": src.get("url", ""),
                "user_agent": src.get("http", {}).get("user_agent", "")
            })
        
        # Statistiche aggregate
        # Top IP sorgente
        top_ips_query = {
            "size": 0,
            "query": {"bool": {"must": must_clauses}},
            "aggs": {
                "top_src_ips": {"terms": {"field": "src_ip.keyword", "size": 10}},
                "top_dest_ips": {"terms": {"field": "dest_ip.keyword", "size": 10}},
                "top_signatures": {"terms": {"field": "alert.signature.keyword", "size": 10}},
                "top_event_types": {"terms": {"field": "event_type.keyword", "size": 10}},
                "timeline": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "calendar_interval": "hour" if req.time_range in ["15m", "1h", "24h"] else "day",
                        "min_doc_count": 1
                    }
                }
            }
        }
        
        async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
            r2 = await client.post(es_url, json=top_ips_query, auth=auth)
            agg_data = r2.json()
        
        aggs = agg_data.get("aggregations", {})
        
        top_ips = [{"key": b["key"], "count": b["doc_count"]} 
                   for b in aggs.get("top_src_ips", {}).get("buckets", [])]
        top_signatures = [{"key": b["key"], "count": b["doc_count"]} 
                         for b in aggs.get("top_signatures", {}).get("buckets", [])]
        
        timeline = [{"timestamp": b["key_as_string"], "count": b["doc_count"]} 
                   for b in aggs.get("timeline", {}).get("buckets", [])]
        
        elapsed = round((time.time() - start_time) * 1000, 2)
        
        return api_store(cache_key, {
            "status": "ok",
            "dsl": dsl_query,
            "total": total,
            "took_ms": took_ms,
            "elapsed_ms": elapsed,
            "hits": results,
            "stats": {
                "top_ips": top_ips,
                "top_signatures": top_signatures,
                "time_range": req.time_range
            },
            "timeline": timeline,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_pages": (total + per_page - 1) // per_page if total > 0 else 1,
                "has_next": page * per_page < total,
                "has_prev": page > 1
            }
        })
        
    except Exception as e:
        print(f"❌ ERRORE in execute_query: {type(e).__name__}: {e}")
        traceback.print_exc()
        return api_store(cache_key, {"status": "error", "error": str(e)})



@app.post("/api/query/execute-dsl")
async def execute_dsl_query(req: DSLQueryRequest):
    """Esegue query DSL personalizzata su Elasticsearch"""
    print(f"🔍 execute_dsl_query: index={req.index}")
    
    # Throttle
    import hashlib
    params_str = f"{req.index}_{str(req.dsl)}"
    cache_key = f"execute_dsl_{hashlib.md5(params_str.encode()).hexdigest()[:16]}"
    
    cached = api_throttle(cache_key, ttl=30)
    if cached is not None:
        return cached
    
    try:
        start_time = time.time()
        
        # Esegui query DSL direttamente
        auth = (ELASTIC_USER, ELASTIC_PASS)
        es_url = f"{ELASTIC_BASE}/{req.index}/_search"
        
        print(f"📡 Eseguo query DSL su {es_url}")
        async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
            r = await client.post(es_url, json=req.dsl, auth=auth)
            data = r.json()
            
            if r.status_code != 200:
                print(f"❌ Errore Elastic: {data}")
                return api_store(cache_key, {"status": "error", "error": data.get("error", {}).get("reason", "Errore Elastic")})
        
        # Processa risultati
        hits = data.get("hits", {}).get("hits", [])
        total = data.get("hits", {}).get("total", {}).get("value", 0)
        took_ms = data.get("took", 0)
        
        # Estrai campi utili
        results = []
        for h in hits:
            src = h.get("_source", {})
            alert = src.get("alert", {})
            geoip = src.get("geoip", {})
            
            results.append({
                "@timestamp": src.get("@timestamp", ""),
                "src_ip": src.get("src_ip", ""),
                "dest_ip": src.get("dest_ip", ""),
                "src_port": src.get("src_port", ""),
                "dest_port": src.get("dest_port", ""),
                "signature": alert.get("signature", ""),
                "event_type": src.get("event_type", ""),
                "proto": src.get("proto", ""),
                "country": geoip.get("country_name", ""),
                "hostname": src.get("hostname", ""),
                "url": src.get("url", ""),
                "user_agent": src.get("http", {}).get("user_agent", "")
            })
        
        elapsed = round((time.time() - start_time) * 1000, 2)
        
        return api_store(cache_key, {
            "status": "ok",
            "dsl": req.dsl,
            "total": total,
            "took_ms": took_ms,
            "elapsed_ms": elapsed,
            "hits": results,
            "timeline": [],
            "pagination": {
                "page": 1,
                "per_page": len(results),
                "total_pages": 1,
                "has_next": False,
                "has_prev": False
            }
        })
        
    except Exception as e:
        print(f"❌ ERRORE in execute_dsl_query: {type(e).__name__}: {e}")
        traceback.print_exc()
        return api_store(cache_key, {"status": "error", "error": str(e)})

@app.get("/commands")
async def commands_page(request: Request):
    return templates.TemplateResponse("commands.html", {"request": request})

# Route per ottenere la lista dei comandi
@app.get("/api/commands/list")
async def get_commands_list():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "api_commands_list"
    cached = api_throttle(cache_key, ttl=30)  # Cache per 30s (lista comandi)
    if cached is not None:
        return cached

    try:
        # Importa la funzione cmd_help da nanobot.py
        from nanobot import cmd_help
        help_text = cmd_help()
        commands = parse_help_commands(help_text)
        return api_store(cache_key, {"status": "ok", "commands": commands})
    except Exception as e:
        return api_store(cache_key, {"status": "error", "message": str(e)})

# Route per eseguire un comando
@app.post("/api/commands/execute")
async def execute_command(req: CommandRequest):
    try:
        # Throttle: controlla se abbiamo una risposta in cache
        cache_key = f"commands_execute_{req.command}"
        cached = api_throttle(cache_key, ttl=10)  # Cache per 10 secondi (comandi eseguibili)
        if cached is not None:
            return cached

        # Importa la funzione handle_command da nanobot.py
        from nanobot import handle_command
        result = handle_command(req.command)
        return api_store(cache_key, {"status": "ok", "result": result})
    except Exception as e:
        return api_store(cache_key, {"status": "error", "result": f"❌ Errore: {str(e)}"})

# ============================================================
# API: Esecuzione comandi parametrici dalla dashboard
# ============================================================
@app.post("/api/command/run")
async def api_run_command(request: Request):
    try:
        data = await request.json()
        full_cmd = data.get("command", "").strip()

        if not full_cmd:
            return {"result": "❌ Nessun comando ricevuto"}

        # Throttle: controlla se abbiamo una risposta in cache
        cache_key = f"command_run_{full_cmd}"
        cached = api_throttle(cache_key, ttl=10)  # Cache per 10 secondi (comandi eseguibili)
        if cached is not None:
            return cached

        from nanobot import handle_command
        import nanobot
        
        # FIX: Inizializza deception_mgr se None (problema API stateless)
        if not hasattr(nanobot, 'deception_mgr') or nanobot.deception_mgr is None:
            try:
                import json
                from modules.deception import DeceptionEngine
                config_path = '/opt/nanobot/config.json'
                if os.path.exists(config_path):
                    with open(config_path, 'r') as f:
                        config = json.load(f)
                    nanobot.deception_mgr = DeceptionEngine(config)
                    # Avvia anche listener honeyport se enabled
                    if nanobot.deception_mgr.enabled:
                        nanobot.deception_mgr.start_honeyport_listeners()
            except Exception as e:
                print(f"[API] Warning: deception_mgr init failed: {e}")
        
        result = handle_command(full_cmd)

        return api_store(cache_key, {"result": result})

    except Exception as e:
        return api_store(cache_key, {"result": f"❌ Errore interno API: {e}"})

def parse_help_commands(help_text: str):
    categories = []
    current_category = None
    current_commands = []

    # Regex per categoria: emoji + spazio + nome tra asterischi
    cat_re = re.compile(r'^(\S+)\s+\*(.+?)\*\s*$')
    # Regex per comando: `/cmd` emoji — descrizione
    cmd_re = re.compile(r'^\s*`(/[^`]+)`\s+(\S+)\s+—\s+(.+)$')

    for line in help_text.split('\n'):
        line = line.strip()
        if not line:
            continue

        # 1. Categoria
        m_cat = cat_re.match(line)
        if m_cat:
            if current_category and current_commands:
                categories.append({"name": current_category, "commands": current_commands})
            current_category = m_cat.group(2).strip()
            current_commands = []
            continue

        # 2. Comando
        m_cmd = cmd_re.match(line)
        if m_cmd:
            full_cmd = m_cmd.group(1).strip()
            emoji = m_cmd.group(2).strip()
            description = m_cmd.group(3).strip()
            
            # Estrai parametri dal comando (es. "/rt start <template>" -> command="/rt start", params=["template"])
            import re as re_param
            param_pattern = r'<([^>]+)>'
            params = re_param.findall(param_pattern, full_cmd)
            
            # Comando base senza parametri
            base_command = re_param.sub(r'<[^>]+>', '', full_cmd).strip()
            # Rimuovi spazi multipli
            base_command = ' '.join(base_command.split())
            
            current_commands.append({
                "command": base_command,
                "full_command": full_cmd,
                "emoji": emoji,
                "description": description,
                "params": params
            })

    # Ultima categoria
    if current_category and current_commands:
        categories.append({"name": current_category, "commands": current_commands})

    return categories

def background_monitor():
    # 1. Attesa forzata al boot per evitare falsi positivi mentre Elastic parte
    time.sleep(45)

    while True:
        # 2. Caricamento credenziali all'interno del loop per garantire che siano sempre aggiornate
        USER = os.getenv("ELASTIC_USER")
        PASS = os.getenv("ELASTIC_PASS")

        try:
            # Controllo Salute Elasticsearch
            resp = httpx.get(
                f"{ELASTIC_BASE}/_cluster/health",
                auth=(ELASTIC_USER, ELASTIC_PASS),
                verify=False,
                timeout=10
            )
            
            if resp.status_code == 200:
                status = resp.json().get("status", "").lower()
                # Alert inviato solo se lo stato NON è sano
                if status not in ["green", "yellow"]:
                    send_telegram_alert(f"⚠️ CRITICAL: Elasticsearch in stato {status.upper()}!")
            else:
                # Alert inviato se il codice non è 200
                send_telegram_alert(f"⚠️ CRITICAL: Elasticsearch non risponde correttamente! Status: {resp.status_code}")

            # Controllo Disco
            disk_usage = get_disk_system_sync()
            if disk_usage is not None and disk_usage > 90:
                send_telegram_alert(f"🚨 Warning: Disco sistema critico al {disk_usage}%!")

        except Exception as e:
            print(f"DEBUG: Errore nel loop di monitoraggio: {e}")
        
        # Attesa ciclica di 60 secondi
        time.sleep(60)

# Avvio del thread
monitor_thread = threading.Thread(target=background_monitor, daemon=True)
monitor_thread.start()

# === HONEY STATUS & STATS ENDPOINTS ===
@app.get('/api/honey/status')
async def honey_status():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "honey_status"
    cached = api_throttle(cache_key, ttl=15)  # Cache per 15s (stato honeypot)
    if cached is not None:
        return cached

    try:
        import json
        from modules.deception import DeceptionEngine
        config_path = '/opt/nanobot/config.json'
        if not os.path.exists(config_path):
            return api_store(cache_key, {'error': 'Config non trovato'})
        with open(config_path, 'r') as f:
            config = json.load(f)
        engine = DeceptionEngine(config)
        return api_store(cache_key, {'result': engine.get_status()})
    except Exception as e:
        return api_store(cache_key, {'error': str(e)})

@app.get('/api/honey/stats')
async def honey_stats():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "honey_stats"
    cached = api_throttle(cache_key, ttl=30)  # Cache per 30s (statistiche honeypot)
    if cached is not None:
        return cached

    try:
        import json
        from modules.deception import DeceptionEngine
        config_path = '/opt/nanobot/config.json'
        if not os.path.exists(config_path):
            return api_store(cache_key, {'error': 'Config non trovato'})
        with open(config_path, 'r') as f:
            config = json.load(f)
        engine = DeceptionEngine(config)
        return api_store(cache_key, {'result': engine.get_stats()})
    except Exception as e:
        return api_store(cache_key, {'error': str(e)})


# === ESECUTORE TOOL ===

async def execute_tool(function_name: str, args: dict) -> dict:
    try:
        if function_name == "check_ip_reputation":
            result = await tool_check_ip_reputation(args["ip"])
            print(f"✅ check_ip_reputation restituisce: {result}")
            return result
        elif function_name == "search_logs":
            return await tool_search_logs(args["query"], args.get("hours", 24))
        elif function_name == "get_ip_details":
            return await tool_get_ip_details(args["ip"])
        elif function_name == "ban_ip":
            return await tool_ban_ip(args["ip"], args["reason"])
        elif function_name == "get_stats":
            return await tool_get_stats(args.get("hours", 24))
        elif function_name == "get_threat_intel":
            result = await tool_get_threat_intel(args["ip"])
            return result
        else:
            return {"error": f"Tool sconosciuto: {function_name}"}
    except Exception as e:
        return {"error": str(e)}



async def tool_get_threat_intel(ip: str) -> dict:
    """Tool completo di Threat Intelligence che aggrega più fonti"""
    try:
        result = await get_threat_intel(ip)
        return {
            "ip": ip,
            "threat_score": result.get("threat_score", 0),
            "summary": result.get("summary", "Nessun summary disponibile"),
            "persona": result.get("persona", {}),
            "mitre": result.get("mitre", {}),
            "sources": {
                "abuseipdb": result.get("abuseipdb", {}),
                "virustotal": result.get("virustotal", {}),
                "otx": result.get("otx", {}),
                "urlscan": result.get("urlscan", {}),
                "threatfox": result.get("threatfox", {})
            },
            "geoip": result.get("geoip", {}),
            "recommendation": "BLOCCARE" if result.get("threat_score", 0) > 70 else "MONITORARE" if result.get("threat_score", 0) > 30 else "NESSUNA AZIONE"
        }
    except Exception as e:
        return {"error": f"Errore durante l'analisi Threat Intel: {str(e)}"}

async def tool_check_ip_reputation(ip: str) -> dict:
    try:
        from modules.intel_extended import ABUSEIPDB_API_KEY, VT_API_KEY
        results = {"ip": ip, "sources": {}}
        try:
            import requests
            r = requests.get("https://api.abuseipdb.com/api/v2/check", 
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=10)
            if r.status_code == 200:
                d = r.json().get("data", {})
                results["sources"]["abuseipdb"] = {"score": d.get("abuseConfidenceScore", 0), "reports": d.get("totalReports", 0), "isp": d.get("isp"), "country": d.get("countryCode")}
        except: results["sources"]["abuseipdb"] = {"error": "Query fallita"}
        try:
            import requests
            r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"x-apikey": VT_API_KEY}, timeout=10)
            if r.status_code == 200:
                attr = r.json().get("data", {}).get("attributes", {})
                stats = attr.get("last_analysis_stats", {})
                results["sources"]["virustotal"] = {"malicious": stats.get("malicious", 0), "reputation": attr.get("reputation", 0)}
        except: results["sources"]["virustotal"] = {"error": "Query fallita"}
        return results
    except Exception as e:
        return {"error": str(e)}

async def tool_search_logs(query: str, hours: int = 24) -> dict:
    try:
        auth = (ELASTIC_USER, ELASTIC_PASS)
        es_query = {"size": 10, "query": {"bool": {"must": [{"range": {"@timestamp": {"gte": f"now-{hours}h"}}}, {"query_string": {"query": query}}]}}, "sort": [{"@timestamp": {"order": "desc"}}]}
        async with httpx.AsyncClient(verify=False) as client:
            r = await client.post(f"{ELASTIC_BASE}/.ds-logs-suricata.eve-*/_search", json=es_query, auth=auth, timeout=15.0)
            data = r.json()
            hits = data.get("hits", {}).get("hits", [])
            results = [{"timestamp": h["_source"].get("@timestamp"), "src_ip": h["_source"].get("src_ip"), "signature": h["_source"].get("alert", {}).get("signature")} for h in hits[:5]]
            return {"total_results": data.get("hits", {}).get("total", {}).get("value", 0), "results": results}
    except Exception as e:
        return {"error": str(e)}

async def tool_get_ip_details(ip: str) -> dict:
    try:
        import geoip2.database, sqlite3
        geo, asn_info = {}, {}
        
        # FASE 35.2: Skip lookup per IP privati/non validi
        if not _is_public_ip(ip):
            geo = {"country": None, "city": "Private IP", "lat": None, "lon": None, "_private": True}
            asn_info = {"asn": None, "org": "Private IP"}
        else:
            try:
                city_reader = geoip2.database.Reader("/opt/nanobot/data/GeoLite2-City.mmdb")
                city = city_reader.city(ip)
                geo = {"country": city.country.iso_code, "city": city.city.name, "lat": city.location.latitude, "lon": city.location.longitude}
                city_reader.close()
            except: geo = {"error": "Non trovato"}
            try:
                asn_reader = geoip2.database.Reader("/opt/nanobot/data/GeoLite2-ASN.mmdb")
                asn = asn_reader.asn(ip)
                asn_info = {"asn": asn.autonomous_system_number, "org": asn.autonomous_system_organization}
                asn_reader.close()
            except: asn_info = {"error": "Non disponibile"}
        ban_count, last_ban = 0, None
        try:
            conn = sqlite3.connect(DATABASE_PATH)
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM bans WHERE ip = ?", (ip,))
            ban_count = cur.fetchone()[0]
            if ban_count > 0:
                cur.execute("SELECT timestamp, reason FROM bans WHERE ip = ? ORDER BY timestamp DESC LIMIT 1", (ip,))
                row = cur.fetchone()
                if row: last_ban = {"timestamp": row[0], "reason": row[1]}
            conn.close()
        except Exception as e: logger.debug(f"Exception caught: {e}")
        return {"ip": ip, "geo": geo, "asn": asn_info, "ban_count": ban_count, "last_ban": last_ban, "in_blacklist": ban_count > 0}
    except Exception as e:
        return {"error": str(e)}

async def tool_ban_ip(ip: str, reason: str = "Richiesta diretta / Comando vocale") -> dict:
    try:
        from modules.ban_manager import ban_ip as real_ban_ip
        real_ban_ip(ip, reason=reason, source="copilot_web")
        return {"success": True, "ip": ip, "reason": reason, "message": f"IP {ip} bannato con successo."}
    except Exception as e:
        return {"success": False, "error": str(e)}

async def tool_get_stats(hours: int = 24) -> dict:
    try:
        auth = (ELASTIC_USER, ELASTIC_PASS)
        query = {
            "size": 0,
            "track_total_hits": True,
            "query": {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
            "aggs": {
                "top_ips": {"terms": {"field": "src_ip.keyword", "size": 5}},
                "top_signatures": {"terms": {"field": "alert.signature.keyword", "size": 5}}
            }
        }
        async with httpx.AsyncClient(verify=False) as client:
            r = await client.post(f"{ELASTIC_BASE}/.ds-logs-suricata.eve-*/_search", json=query, auth=auth, timeout=15.0)
            data = r.json()
            total = data.get("hits", {}).get("total", {}).get("value", 0)
            aggs = data.get("aggregations", {})
            return {
                "period_hours": hours,
                "total_alerts": total,
                "top_ips": [{"ip": b["key"], "count": b["doc_count"]} for b in aggs.get("top_ips", {}).get("buckets", [])],
                "top_signatures": [{"signature": b["key"], "count": b["doc_count"]} for b in aggs.get("top_signatures", {}).get("buckets", [])]
            }
    except Exception as e:
        return {"error": str(e)}


# ============================================================================
# RELEASE MANAGER API ENDPOINTS
# ============================================================================

# ============================================================================
# RELEASE MANAGER API ENDPOINTS
# ============================================================================

@app.get("/release-manager")
async def release_manager_page(request: Request):
    """Pagina Release Manager"""
    return templates.TemplateResponse("release_manager.html", {"request": request})

@app.get("/api/releases")
async def api_get_releases():
    """
    Ottieni lista release da Gitea con statistiche da git.
    FALLBACK: Se Gitea non risponde, usa dati locali (audit + git).
    """
    import requests as req_lib
    import subprocess
    
    def get_git_tags():
        """Ottieni lista tag git ordinati (piu recenti prima)"""
        try:
            result = subprocess.run(
                ['git', 'tag', '-l', 'v*', '--sort=-version:refname'],
                cwd='/opt/nanobot',
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                return [t for t in result.stdout.strip().split('\n') if t]
        except Exception as e:
            logger.warning(f"[RELEASES] git tag failed: {e}")
        return []
    
    def get_git_stats_between(tag1, tag2):
        """Calcola commits e files cambiati tra due tag"""
        stats = {"commits": 0, "files_changed": 0}
        try:
            cr = subprocess.run(
                ['git', 'log', f'{tag2}..{tag1}', '--oneline'],
                cwd='/opt/nanobot',
                capture_output=True, text=True, timeout=5
            )
            if cr.returncode == 0:
                stats["commits"] = len([c for c in cr.stdout.strip().split('\n') if c])
            
            fr = subprocess.run(
                ['git', 'diff', f'{tag2}..{tag1}', '--name-only'],
                cwd='/opt/nanobot',
                capture_output=True, text=True, timeout=5
            )
            if fr.returncode == 0:
                stats["files_changed"] = len([f for f in fr.stdout.strip().split('\n') if f])
        except Exception as e:
            logger.debug(f"[RELEASES] git stats failed: {e}")
        return stats
    
    # === TENTATIVO: Gitea API (URL corretti) ===
    gitea_urls = [
        "http://192.168.1.195:3000",  # IP Reale Gitea (Priorità Interna)
        "https://gitea.powerhouse.ddns.net:444", # DNS Pubblico
        "https://localhost:444",      # Fallback Locale HTTPS
        "http://localhost:3000",      # Fallback Locale HTTP
    ]
    
    GITEA_USER = "fabiopow"
    GITEA_TOKEN = os.getenv("GITEA_TOKEN", "")
    GITEA_REPO = "fabiopow/nanobot"
    
    gitea_releases = None
    
    for gitea_url in gitea_urls:
        try:
            headers = {"Accept": "application/json"}
            if GITEA_TOKEN:
                headers["Authorization"] = f"token {GITEA_TOKEN}"
            
            response = req_lib.get(
                f"{gitea_url}/api/v1/repos/{GITEA_REPO}/releases",
                headers=headers,
                auth=(GITEA_USER, os.getenv("GITEA_PASS", "")) if not GITEA_TOKEN else None,
                timeout=5,
                verify=False
            )
            
            if response.status_code == 200:
                gitea_releases = response.json()
                logger.info(f"[RELEASES] Gitea OK: {gitea_url} ({len(gitea_releases)} releases)")
                break
        except Exception as e:
            logger.debug(f"[RELEASES] Gitea {gitea_url} unreachable: {e}")
    
    # === Ottieni tag git locali (sempre disponibile) ===
    all_tags = get_git_tags()
    logger.info(f"[RELEASES] Git tags locali: {len(all_tags)}")
    
    # === PATH A: Gitea disponibile ===
    if gitea_releases:
        enriched = []
        for release in gitea_releases:
            tag_name = release.get("tag_name", "")
            item = {
                "id": release.get("id"),
                "tag_name": tag_name,
                "name": release.get("name") or tag_name,
                "body": release.get("body"),
                "created_at": release.get("created_at"),
                "html_url": release.get("html_url"),
                "source": "gitea",
                "assets": []
            }
            for asset in release.get("assets", []):
                item["assets"].append({
                    "name": asset.get("name"),
                    "size": asset.get("size"),
                    "size_mb": round(asset.get("size", 0) / 1024 / 1024, 2),
                    "download_url": asset.get("browser_download_url")
                })
            
            if tag_name in all_tags:
                idx = all_tags.index(tag_name)
                prev = all_tags[idx + 1] if idx < len(all_tags) - 1 else None
                if prev:
                    item["stats"] = get_git_stats_between(tag_name, prev)
                else:
                    item["stats"] = {"commits": 0, "files_changed": 0}
            else:
                item["stats"] = {"commits": 0, "files_changed": 0}
            
            enriched.append(item)
        
        return {"releases": enriched, "source": "gitea", "fallback": False}
    
    # === PATH B: FALLBACK - da git tags locali ===
    logger.warning("[RELEASES] Gitea non raggiungibile, uso fallback locale")
    
    fallback_releases = []
    for i, tag_name in enumerate(all_tags[:50]):
        item = {
            "id": i,
            "tag_name": tag_name,
            "name": tag_name,
            "body": "Release locale (Gitea non disponibile)",
            "created_at": None,
            "html_url": None,
            "source": "git_tags",
            "assets": [],
            "stats": {"commits": 0, "files_changed": 0}
        }
        
        if i < len(all_tags) - 1:
            prev = all_tags[i + 1]
            item["stats"] = get_git_stats_between(tag_name, prev)
        
        fallback_releases.append(item)
    
    logger.info(f"[RELEASES] Fallback: {len(fallback_releases)} releases")
    return {"releases": fallback_releases, "source": "local", "fallback": True}



@app.get("/api/releases/audit")
async def api_get_releases_audit():
    """Ottieni audit log release"""
    try:
        import json
        import os
        
        AUDIT_DIR = "/opt/nanobot/audit_system/releases"
        
        if not os.path.exists(AUDIT_DIR):
            return {"audit": []}
        
        # Leggi tutti i file audit
        all_audit = []
        for filename in os.listdir(AUDIT_DIR):
            if filename.endswith(".json"):
                filepath = os.path.join(AUDIT_DIR, filename)
                with open(filepath, 'r') as f:
                    audit_data = json.load(f)
                    all_audit.extend(audit_data)
        
        # Ordina per timestamp (più recenti primi)
        all_audit.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        
        return {"audit": all_audit}
    
    except Exception as e:
        return {"error": str(e)}

@app.post("/api/releases/create")
async def api_create_release(request: Request):
    """Crea nuova release usando script nanobot-release"""
    try:
        import subprocess
        
        data = await request.json()
        
        version = data.get("version")
        auto_version = data.get("auto_version", True)
        no_restart = data.get("no_restart", False)
        draft = data.get("draft", False)
        
        # Costruisci comando
        cmd = ["/opt/nanobot/scripts/nanobot-release"]
        
        if auto_version:
            cmd.append("-a")
        elif version:
            # FIX: Assicura che la versione inizi sempre con 'v'
            if not version.startswith("v"):
                version = f"v{version}"
            cmd.append(version)
        else:
            return {"success": False, "error": "Versione non specificata"}
        
        if no_restart:
            cmd.append("-n")
        
        if draft:
            cmd.append("-d")
        
        # Esegui script
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300
        )
        
        if result.returncode == 0:
            import re
            import subprocess

            # 1. Se manuale, usa la versione fornita
            if not auto_version and version:
                release_version = version
            else:
                # 2. Prova a estrarre dall'output cercando SPECIFICAMENTE la riga di successo
                version_match = re.search(r'Release completata:\s*(v\d+\.\d+\.\d+(?:-[a-zA-Z0-9]+)?)', result.stdout)
                if version_match:
                    release_version = version_match.group(1)
                else:
                    # 3. FALLBACK INFALLIBILE: chiedi a Git l'ultimo tag creato
                    try:
                        release_version = subprocess.check_output(
                            ['git', 'describe', '--tags', '--abbrev=0'],
                            cwd='/opt/nanobot', text=True
                        ).strip()
                    except Exception:
                        release_version = version if version else "unknown"

            

            return {
                "success": True,
                "version": release_version,
                "output": result.stdout
            }
        else:
            return {
                "success": False,
                "error": result.stderr or result.stdout
            }
    
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Timeout creazione release"}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/api/services/restart")
async def api_restart_services():
    """Riavvia servizi Nanobot"""
    try:
        
        results = {}
        services = ['nanobot-bot', 'nanobot-web', 'nanobot-worker', 'nanobot-xdr']
        
        for service in services:
            result = service_manager.restart_service(service)
            results[service] = result
        
        all_success = all(r.get('status') == 'success' for r in results.values())
        
        return {
            "success": all_success,
            "results": results
        }
    
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.get("/api/releases/compare/{version1}/{version2}")
async def api_compare_versions(version1: str, version2: str):
    """Confronta due versioni"""
    try:
        import subprocess
        
        # Esegui git diff stat
        result = subprocess.run(
            ['git', 'diff', f'{version1}..{version2}', '--stat'],
            cwd='/opt/nanobot',
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode != 0:
            return {"error": f"Git error: {result.stderr}"}
        
        # Lista file modificati
        result_files = subprocess.run(
            ['git', 'diff', f'{version1}..{version2}', '--name-status'],
            cwd='/opt/nanobot',
            capture_output=True,
            text=True,
            timeout=30
        )
        
        files_changed = []
        if result_files.returncode == 0:
            for line in result_files.stdout.strip().split('\n'):
                if line:
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        files_changed.append({
                            "status": parts[0],
                            "file": parts[1]
                        })
        
        # Conta commit
        result_commits = subprocess.run(
            ['git', 'log', f'{version1}..{version2}', '--oneline'],
            cwd='/opt/nanobot',
            capture_output=True,
            text=True,
            timeout=30
        )
        
        commits = []
        if result_commits.returncode == 0:
            commits = [c for c in result_commits.stdout.strip().split('\n') if c]
        
        return {
            "version1": version1,
            "version2": version2,
            "diff_stat": result.stdout,
            "files_changed": files_changed,
            "commits": commits,
            "commits_count": len(commits),
            "files_count": len(files_changed)
        }
    
    except Exception as e:
        return {"error": str(e)}


# ============================================================
# DOCUMENTATION UPDATE ENDPOINT
# ============================================================
@app.post("/api/docs/update")
async def update_documentation():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "api_docs_update"
    cached = api_throttle(cache_key, ttl=60)  # Cache per 60s (aggiornamento docs)
    if cached is not None:
        return cached

    """Triggera aggiornamento automatico documentazione"""
    import subprocess
    import json
    
    try:
        # Esegui lo script update_docs.py
        result = subprocess.run(
            ['python3', '/opt/nanobot/scripts/update_docs.py', '--no-commit'],
            capture_output=True,
            text=True,
            timeout=30,
            cwd='/opt/nanobot'
        )
        
        # Parsa output per estrarre metriche
        output = result.stdout
        
        # Estrai valori con regex (formato v2.0)
        import re
        version_match = re.search(r'Versione da git: v([\d.]+)', output)
        commands_match = re.search(r'Comandi trovati in cmd_help\(\): (\d+)', output)
        # Leggi anomalie direttamente dal file audit
        anomalies = 0
        try:
            with open('/opt/nanobot/audit_system/legacy_report.txt', 'r') as audit_file:
                audit_content = audit_file.read()
            anomalies_match = re.search(r'Anomalie Totali Rilevate nel Core:\s*(\d+)', audit_content)
            if anomalies_match:
                anomalies = int(anomalies_match.group(1))
        except:
            pass
        
        response = {
            "success": result.returncode == 0,
            "version": version_match.group(1) if version_match else "unknown",
            "commands": int(commands_match.group(1)) if commands_match else 0,
            "anomalies": anomalies,
            "output": output,
            "error": result.stderr if result.returncode != 0 else None
        }
        
        return api_store(cache_key, response)
        
    except subprocess.TimeoutExpired:
        return api_store(cache_key, {"success": False, "error": "Timeout durante aggiornamento"})
    except Exception as e:
        return api_store(cache_key, {"success": False, "error": str(e)})

@app.get("/api/docs/status")
async def get_documentation_status():
    # Throttle: controlla se abbiamo una risposta in cache
    cache_key = "api_docs_status"
    cached = api_throttle(cache_key, ttl=30)  # Cache per 30s (stato docs)
    if cached is not None:
        return cached

    """Ritorna stato attuale documentazione"""
    import os
    from pathlib import Path
    
    base_path = Path('/opt/nanobot')
    
    files = {
        'README.md': base_path / 'README.md',
        'CHANGELOG.md': base_path / 'CHANGELOG.md',
        'ARCHITECTURE.md': base_path / 'docs' / 'ARCHITECTURE.md',
        'LICENSE': base_path / 'LICENSE',
        'CONTRIBUTING.md': base_path / 'CONTRIBUTING.md'
    }
    
    status = {}
    for name, path in files.items():
        if path.exists():
            stat = path.stat()
            status[name] = {
                'exists': True,
                'size': stat.st_size,
                'modified': stat.st_mtime
            }
        else:
            status[name] = {'exists': False}
    
    return api_store(cache_key, {"files": status})


# ============================================================
# HEALTHCHECK AVANZATO
# ============================================================
@app.get("/api/healthcheck")
async def api_healthcheck():
    """Healthcheck avanzato di tutti i servizi SOC"""
    try:
        return run_healthcheck()
    except Exception as e:
        return {"error": str(e)}


@app.get("/healthcheck")
async def healthcheck_page(request: Request):
    """Pagina Healthcheck Avanzato"""
    return templates.TemplateResponse("healthcheck.html", {"request": request})


# ============================================================
# SERVICE MANAGER
# ============================================================
@app.get("/api/services/status/{name}")
async def api_service_status(name: str):
    """Restituisce lo stato di un servizio specifico"""
    return service_status(name)

@app.post("/api/services/restart/{name}")
async def api_service_restart(name: str):
    """Riavvia un servizio specifico"""
    return service_restart(name)

@app.get("/service-manager")
async def service_manager_page(request: Request):
    """Pagina Service Manager"""
    return templates.TemplateResponse("service_manager.html", {"request": request})


# ============================================================
# SERVICE MANAGER - EXTENDED ROUTES
# ============================================================
@app.get("/api/services/uptime/{name}")
async def api_service_uptime(name: str):
    from modules.service_manager import service_uptime
    return service_uptime(name)

@app.get("/api/services/usage/{name}")
async def api_service_usage(name: str):
    from modules.service_manager import service_usage
    return service_usage(name)

@app.get("/api/services/logs/{name}")
async def api_service_logs(name: str):
    from modules.service_manager import service_logs
    return service_logs(name)

@app.post("/api/services/restart_pipeline")
async def api_restart_pipeline():
    from modules.service_manager import restart_pipeline
    return restart_pipeline()

@app.get("/api/services/global_health")
async def api_global_health():
    from modules.service_manager import get_global_health
    return get_global_health()


# ============================================================
# JA3 / JA3S FINGERPRINTING
# ============================================================
@app.get("/api/ja3")
async def api_ja3():
    """Restituisce gli ultimi eventi TLS con fingerprint JA3/JA3S"""
    try:
        return {"events": extract_ja3_events(500)}
    except Exception as e:
        return {"error": str(e)}

@app.get("/ja3")
async def ja3_page(request: Request):
    """Pagina JA3 / JA3S Fingerprinting"""
    return templates.TemplateResponse("ja3.html", {"request": request})


@app.get("/api/ja3/alerts")
async def api_ja3_alerts(page: int = 1, per_page: int = 20):
    import json
    log_path = "/opt/nanobot/logs/ja3_alerts.log"
    alerts = []
    total = 0
    
    if os.path.exists(log_path):
        try:
            with open(log_path, 'r') as f:
                file_lines = f.readlines()
            
            total = len(file_lines)
            file_lines.reverse() # Ordina dal più recente al più vecchio
            
            start_idx = (page - 1) * per_page
            end_idx = start_idx + per_page
            
            for line in file_lines[start_idx:end_idx]:
                if line.strip():
                    try:
                        alerts.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        except Exception as e:
            return {"alerts": [], "total": 0, "page": page, "per_page": per_page, "total_pages": 0, "error": str(e)}
            
    total_pages = (total + per_page - 1) // per_page if total > 0 else 1
    
    return {
        "alerts": alerts, 
        "total": total, 
        "page": page, 
        "per_page": per_page, 
        "total_pages": total_pages
    }


@app.get("/ja3-alerts")
async def ja3_alerts_page(request: Request):
    return templates.TemplateResponse("ja3_alerts.html", {"request": request})


# ==========================================
# UBA (User Behavior Analytics) Endpoints
# ==========================================
@app.get("/uba_dashboard")
async def uba_dashboard(request: Request):
    return templates.TemplateResponse("uba_dashboard.html", {"request": request})


@app.get("/threat-map")
async def threat_map_page_dash(request: Request):
    """Pagina Threat Map (con trattino, come nel menu)"""
    return templates.TemplateResponse("threat_map.html", {"request": request})


@app.get("/threat-hunt")
async def threat_hunt_page(request: Request):
    """Serve la pagina di Threat Hunting."""
    return templates.TemplateResponse("threat_hunt.html", {"request": request})

@app.get("/threat_map")
async def threat_map(request: Request):
    return templates.TemplateResponse("threat_map.html", {"request": request})


@app.get("/correlation")
async def correlation_dashboard(request: Request):
    return templates.TemplateResponse("correlation_dashboard.html", {"request": request})


@app.get("/campaigns")
async def campaigns_dashboard(request: Request):
    return templates.TemplateResponse("campaign_dashboard.html", {"request": request})


@app.get("/autonomous-defense")
async def autonomous_defense_dashboard(request: Request):
    return templates.TemplateResponse("autonomous_defense.html", {"request": request})


@app.get("/api/defense/active_bans")
async def api_defense_active_bans():
    """API endpoint per servire i ban attivi con normalizzazione e filtro dinamico."""
    try:
        from modules.persistence_mgr import db_get_active_bans_structured
        from datetime import datetime, timedelta
        
        raw_bans = db_get_active_bans_structured()
        normalized_bans = []
        DEFAULT_BAN_MINUTES = 1440  # 24h di default
        
        for ban in raw_bans:
            # 1. Normalizza duration_minutes
            duration_mins = ban.get("duration_minutes")
            if not duration_mins:
                duration_mins = DEFAULT_BAN_MINUTES
            
            # 2. Normalizza timestamp
            ts_str = ban.get("timestamp") or ban.get("blocked_at") or ban.get("created_at")
            if not ts_str:
                ts_str = datetime.now().isoformat()
            
            try:
                ts_str = ts_str.replace('Z', '+00:00')
                ts_dt = datetime.fromisoformat(ts_str)
            except Exception:
                ts_dt = datetime.now()
            
            # 3. Normalizza expires_at
            expires_dt = ts_dt + timedelta(minutes=duration_mins)
            ban["expires_at"] = expires_dt.isoformat()
            ban["duration_minutes"] = duration_mins
            
            # 4. Calcola remaining_minutes
            now_dt = datetime.now()
            if ts_dt.tzinfo is not None and now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=ts_dt.tzinfo)
                
            remaining = (expires_dt - now_dt).total_seconds() / 60
            ban["remaining_minutes"] = max(0, int(remaining))
            
            # 5. FILTRO DINAMICO CRUCIALE: Aggiungi solo se non è scaduto
            if ban["remaining_minutes"] > 0:
                normalized_bans.append(ban)
            
        return {"bans": normalized_bans, "count": len(normalized_bans)}
    except Exception as e:
        traceback.print_exc()
        return {"error": str(e), "bans": [], "count": 0}

@app.post("/api/defense/unblock")
async def api_defense_unblock(request: Request):
    """API endpoint per sbloccare manualmente un IP."""
    try:
        data = await request.json()
        ip = data.get('ip')
        if not ip:
            return {"status": "error", "message": "IP non fornito"}
        
        from modules.ban_manager import unban_ip
        result = unban_ip(ip)
        return {"status": "success" if result else "error", "message": "IP sbloccato" if result else "IP non trovato"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.get("/api/campaigns/active")
async def api_campaigns_active():
    """API endpoint per servire le campagne attive."""
    try:
        from modules import campaign_engine
        campaigns = campaign_engine.get_active_campaigns(hours=168)
        return {"campaigns": campaigns, "count": len(campaigns)}
    except Exception as e:
        return {"error": str(e), "campaigns": [], "count": 0}

@app.get("/api/correlation/events")
async def api_correlation_events(page: int = 1, size: int = 20):
    """API endpoint con paginazione per gli eventi di minaccia."""
    try:
        from modules import threat_logger
        # Prendiamo un blocco più grande dal logger per permettere la paginazione
        raw_events = threat_logger.get_recent_threats(limit=200)
        
        safe_events = []
        for e in raw_events:
            desc = e.get("description", "Network Event")
            first_word = desc.split()[0] if desc.split() else "Network_Event"
            
            safe_event = {
                "ip": str(e.get("ip", "0.0.0.0")),
                "severity": str(e.get("severity", "MEDIUM")).upper(),
                "attack_types": e.get("attack_types") if isinstance(e.get("attack_types"), list) else [first_word],
                "countries": e.get("countries") if isinstance(e.get("countries"), list) else ["N/A"],
                "asns": e.get("asns") if isinstance(e.get("asns"), list) else ["N/A"],
                "combined_risk": int(e.get("risk_score", e.get("combined_risk", 50))),
                "total_events": int(e.get("total_events", 1)),
                "duration_seconds": int(e.get("duration_seconds", 0)),
                "timestamp": e.get("timestamp", ""),
                "description": desc,
                "type": e.get("type", "Unknown")
            }
            safe_events.append(safe_event)
            
        total_count = len(safe_events)
        
        # Logica di paginazione
        start_idx = (page - 1) * size
        end_idx = start_idx + size
        paginated_events = safe_events[start_idx:end_idx]
        
        return {
            "correlations": paginated_events,
            "count": len(paginated_events),
            "total": total_count,
            "page": page,
            "size": size,
            "total_pages": (total_count + size - 1) // size if size > 0 else 1
        }
    except Exception as e:
        return {"error": str(e), "correlations": [], "count": 0, "total": 0, "page": 1, "total_pages": 1}

@app.get("/api/threat_map/events")
async def get_threat_map_events():
    """Restituisce eventi reali per la Threat Map con coordinate valide."""
    import urllib.request
    import json as json_lib
    from datetime import datetime, timedelta
    
    try:
        conn = sqlite3.connect(f"file:{DATABASE_PATH}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Prendiamo gli ultimi 30 ban/eventi con IP pubblico valido
        cur.execute("""
            SELECT ip, reason, timestamp 
            FROM bans 
            WHERE ip IS NOT NULL 
              AND TRIM(ip) != '' 
              AND ip GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*'
              AND ip NOT LIKE '192.168.%' 
              AND ip NOT LIKE '10.%'
              AND ip NOT LIKE '172.16.%' AND ip NOT LIKE '172.17.%' AND ip NOT LIKE '172.18.%' 
              AND ip NOT LIKE '172.19.%' AND ip NOT LIKE '172.20.%' AND ip NOT LIKE '172.21.%'
              AND ip NOT LIKE '172.22.%' AND ip NOT LIKE '172.23.%' AND ip NOT LIKE '172.24.%'
              AND ip NOT LIKE '172.25.%' AND ip NOT LIKE '172.26.%' AND ip NOT LIKE '172.27.%'
              AND ip NOT LIKE '172.28.%' AND ip NOT LIKE '172.29.%' AND ip NOT LIKE '172.30.%'
              AND ip NOT LIKE '172.31.%'
            ORDER BY timestamp DESC 
            LIMIT 30
        """)
        
        rows = cur.fetchall()
        conn.close()
        
        events = []
        for row in rows:
            ip = row["ip"]
            # Geo-lookup reale
            try:
                data = get_local_geo(ip)
                if data.get("lat") and data.get("lon") and data.get("lat") != 0.0:
                        reason = (row["reason"] or "").upper()
                        severity = "CRITICAL" if "CRITICAL" in reason or "RECIDIVO" in reason else "HIGH"
                        
                        events.append({
                            "ip": ip,
                            "type": "BAN_EVENT",
                            "risk": 85 if severity == "CRITICAL" else 65,
                            "severity": severity,
                            "timestamp": row["timestamp"],
                            "geo": f"{data.get('city', '')}, {data.get('country', '')}",
                            "lat": float(data["lat"]),
                            "lon": float(data["lon"]),
                            "asn": data.get("as", "N/A"),
                            "mitre": {"tactic": "Unknown", "technique": "T0000", "name": "Unknown"},
                            "actor_name": "Auto-Detected"
                        })
            except Exception:
                # Salta se il geo-lookup fallisce, così non aggiungiamo punti a lat/lon 0
                pass
                
        return {"events": events}
    except Exception as e:
        print(f"Errore threat_map events: {e}")
        return {"events": [], "error": str(e)}

@app.get("/api/uba/alerts")
async def api_uba_alerts():
    import json
    import os
    try:
        with open("/opt/nanobot/data/uba_alerts.json", "r") as f:
            return json.load(f)
    except Exception as e:
        return {"error": str(e), "alerts": []}


@app.get("/api/soar/timeline")
async def get_soar_timeline():
    """Fornisce i dati per la timeline grafica degli ultimi 60 minuti."""
    try:
        import json
        import os
        from datetime import datetime, timedelta

        log_file = "/opt/nanobot/data/threat_actor_events.jsonl"
        timeline_data = []
        cutoff = datetime.now() - timedelta(hours=1)

        if os.path.exists(log_file):
            with open(log_file, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        ts_str = event.get('timestamp', '')
                        if ts_str:
                            ts_str_clean = ts_str.replace('Z', '+00:00')
                            try:
                                ts = datetime.fromisoformat(ts_str_clean)
                            except ValueError:
                                ts = datetime.fromisoformat(ts_str)
                            
                            if ts >= cutoff:
                                timeline_data.append({
                                    "timestamp": ts.strftime("%H:%M:%S"),
                                    "ip": event.get("ip", "N/A"),
                                    "event": event.get("type", "UNKNOWN"),
                                    "risk": event.get("risk", 0),
                                    "severity": event.get("severity", "LOW")
                                })
                    except Exception:
                        continue

        timeline_data.sort(key=lambda x: x["timestamp"])
        # FALLBACK DI TEST: Se non ci sono dati reali, iniettiamo dati mock per verificare il grafico
        if not timeline_data:
            from datetime import datetime, timedelta
            now = datetime.now()
            timeline_data = [
                {"timestamp": (now - timedelta(minutes=30)).strftime("%H:%M"), "risk": 40, "severity": "MEDIUM"},
                {"timestamp": (now - timedelta(minutes=20)).strftime("%H:%M"), "risk": 75, "severity": "HIGH"},
                {"timestamp": (now - timedelta(minutes=10)).strftime("%H:%M"), "risk": 100, "severity": "CRITICAL"},
                {"timestamp": now.strftime("%H:%M"), "risk": 60, "severity": "HIGH"}
            ]
        return {"timeline": timeline_data}
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/soar/geo_heatmap")
async def get_geo_heatmap():
    """Restituisce dati per la heatmap con tutti i campi richiesti dal JS."""
    from collections import defaultdict
    
    def is_valid_public_ip(ip):
        if not ip or not isinstance(ip, str): return False
        parts = ip.strip().split('.')
        if len(parts) != 4: return False
        try:
            nums = [int(p) for p in parts]
        except: return False
        if nums[0] == 10 or (nums[0] == 192 and nums[1] == 168) or nums[0] == 127: return False
        return True
    
    try:
        # Raccogli IP + reason da bans
        ip_events = defaultdict(lambda: {"reasons": [], "timestamps": [], "vectors": set()})
        
        # Fonte 1: bans
        try:
            with sqlite3.connect('/opt/nanobot/data/nanobot_soc.db') as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("""
                    SELECT ip, reason, timestamp FROM bans
                    WHERE ip IS NOT NULL AND TRIM(ip) != ''
                    AND timestamp >= datetime('now', '-30 days')
                    ORDER BY timestamp DESC
                """)
                for row in cur.fetchall():
                    ip = row['ip']
                    if is_valid_public_ip(ip):
                        ip_events[ip]["reasons"].append(row['reason'] or '')
                        ip_events[ip]["timestamps"].append(row['timestamp'])
                        reason = (row['reason'] or '').upper()
                        if 'BRUTE' in reason: ip_events[ip]["vectors"].add('BRUTE_FORCE')
                        if 'ZTNA' in reason: ip_events[ip]["vectors"].add('ZTNA')
                        if 'TI' in reason or 'TROJAN' in reason: ip_events[ip]["vectors"].add('TI_MATCH')
        except:
            pass
        
        # Fonte 2: attack_sessions
        try:
            with sqlite3.connect('/opt/nanobot/data/threat_tracking.db') as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("""
                    SELECT source_ip, source_country, latitude, longitude, severity_max, start_time
                    FROM attack_sessions
                    WHERE start_time >= datetime('now', '-30 days')
                """)
                for row in cur.fetchall():
                    ip = row['source_ip']
                    if is_valid_public_ip(ip) and row['latitude'] and row['longitude']:
                        ip_events[ip]["reasons"].append(f"Attack: {row['severity_max']}")
                        ip_events[ip]["timestamps"].append(row['start_time'])
                        ip_events[ip]["geo"] = {
                            "lat": row['latitude'], "lon": row['longitude'], "country": row['source_country']
                        }
        except:
            pass
        
        # Costruisci heatmap
        geo_data = []
        for ip, data in ip_events.items():
            geo = data.get("geo")
            if not geo:
                # Try get_local_geo
                try:
                    geo = get_local_geo(ip)
                    if not geo or not geo.get("lat") or geo.get("lat") == 0.0:
                        continue
                except:
                    continue
            
            lat = geo.get('lat')
            lon = geo.get('lon')
            if not lat or not lon or lat == 0.0: continue
            
            all_reasons = ' '.join(data['reasons']).upper()
            if 'CRITICAL' in all_reasons or 'PHISHING' in all_reasons:
                severity = 'CRITICAL'
            elif 'HIGH' in all_reasons or 'ZTNA' in all_reasons:
                severity = 'HIGH'
            else:
                severity = 'MEDIUM'
            
            risk = {'CRITICAL': 95, 'HIGH': 75, 'MEDIUM': 55}.get(severity, 55)
            
            geo_data.append({
                "ip": ip,
                "lat": float(lat),
                "lon": float(lon),
                "country": geo.get('country', 'Unknown'),
                "city": geo.get('city', 'Unknown'),
                "severity": severity,
                "risk": risk,
                "timestamp": max(data['timestamps']) if data['timestamps'] else None,
                "reason": data['reasons'][0] if data['reasons'] else '',
                "vectors": len(data['vectors']) if data['vectors'] else 1
            })
        
        geo_data.sort(key=lambda x: x['risk'], reverse=True)
        logger.info(f"[GEO_HEATMAP] {len(geo_data)} IP con geo")
        return {"heatmap": geo_data[:200], "total_sources": len(ip_events)}
    except Exception as e:
        logger.error(f"[GEO_HEATMAP] Error: {e}", exc_info=True)
        return {"heatmap": [], "error": str(e)}



@app.get("/api/soar/vector_correlations")
async def get_vector_correlations():
    """Calcola quali vettori appaiono più spesso insieme."""
    try:
        from modules.correlation_engine import detect_multi_vector
        mvs = detect_multi_vector(hours=72)
        correlations = {}
        for mv in mvs:
            types = sorted(mv.get('attack_types', []))
            if len(types) >= 2:
                pair = " + ".join(types)
                correlations[pair] = correlations.get(pair, 0) + 1
        sorted_corr = [{"pair": k, "count": v} for k, v in sorted(correlations.items(), key=lambda item: item[1], reverse=True)]
        if sorted_corr:
            return {"correlations": sorted_corr[:10], "source": "engine"}
    except Exception as e:
        logger.warning(f"[SOAR_VECTORS] engine failed: {e}, using fallback")
    
    # FALLBACK: costruisci correlazioni da bans + sessions
    from datetime import datetime, timedelta
    from collections import defaultdict
    
    cutoff = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
    ip_vectors = defaultdict(set)
    
    # Bans
    try:
        with sqlite3.connect('/opt/nanobot/data/nanobot_soc.db') as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT ip, reason FROM bans WHERE timestamp >= ?", (cutoff,))
            for row in cursor.fetchall():
                ip = row[0]
                reason = (row[1] or '').upper()
                if 'BRUTE' in reason or 'SSH' in reason: ip_vectors[ip].add('BRUTE_FORCE')
                if 'PHISHING' in reason: ip_vectors[ip].add('PHISHING')
                if 'ZTNA' in reason or 'POLICY' in reason: ip_vectors[ip].add('POLICY_VIOLATION')
                if 'C2' in reason or 'MALWARE' in reason or 'BOTNET' in reason: ip_vectors[ip].add('MALWARE')
                if 'SCAN' in reason: ip_vectors[ip].add('SCANNING')
                if 'TI' in reason or 'THREAT' in reason: ip_vectors[ip].add('TI_MATCH')
    except:
        pass
    
    # Attack sessions
    try:
        with sqlite3.connect('/opt/nanobot/data/threat_tracking.db') as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT source_ip, ttps_used, target_ports FROM attack_sessions WHERE start_time >= ?", (cutoff,))
            for row in cursor.fetchall():
                ip = row[0]
                ttps = row[1] or ''
                ports = str(row[2] or '')
                if 'T1110' in ttps: ip_vectors[ip].add('BRUTE_FORCE')
                if 'T1190' in ttps or 'T1595' in ttps: ip_vectors[ip].add('SCANNING')
                if '22' in ports: ip_vectors[ip].add('SSH_ATTACK')
                if '80' in ports or '443' in ports: ip_vectors[ip].add('WEB_ATTACK')
    except:
        pass
    
    # Correlazioni
    correlations = defaultdict(int)
    for ip, vectors in ip_vectors.items():
        if len(vectors) >= 2:
            sorted_v = sorted(vectors)
            for i in range(len(sorted_v)):
                for j in range(i+1, len(sorted_v)):
                    pair = f"{sorted_v[i]} + {sorted_v[j]}"
                    correlations[pair] += 1
    
    sorted_corr = [{"pair": k, "count": v} for k, v in sorted(correlations.items(), key=lambda item: item[1], reverse=True)]
    logger.info(f"[SOAR_VECTORS] fallback: {len(sorted_corr)} correlazioni da {len(ip_vectors)} IP")
    return {"correlations": sorted_corr[:10], "source": "fallback", "fallback": True, "ip_analyzed": len(ip_vectors)}



@app.get("/api/soar/ip_details/{ip}")
async def get_ip_details(ip: str):
    """Dettagli avanzati di un IP specifico per il Modal (GeoIP, Vettori, Timeline, Ban)."""
    try:
        from modules.correlation_engine import detect_multi_vector
        
        # 1. Recupera dati di correlazione e GeoIP per questo IP (ultime 72h per sicurezza)
        mvs = detect_multi_vector(hours=72)
        ip_data = next((mv for mv in mvs if mv['ip'] == ip), None)
        
        if ip_data:
            geo_info = {
                "country": ip_data.get('countries', ['N/A'])[0] if ip_data.get('countries') else 'N/A',
                "city": ip_data.get('city', 'N/A'),
                "asn": ip_data.get('asns', ['N/A'])[0] if ip_data.get('asns') else 'N/A',
                "isp": ip_data.get('isp', 'N/A'),
                "lat": ip_data.get('lat'),
                "lon": ip_data.get('lon')
            }
            threat_intel = {
                "vectors": ip_data.get('attack_types', []),
                "total_events": ip_data.get('total_events', 0),
                "combined_risk": ip_data.get('combined_risk', 0),
                "severity": ip_data.get('severity', 'UNKNOWN')
            }
            timeline_info = {
                "first_seen": ip_data.get('first_seen'),
                "last_seen": ip_data.get('last_seen'),
                "recent_events": ip_data.get('events', [])[-10:] # Ultimi 10 eventi
            }
        else:
            # Fallback minimale se l'IP non è nelle correlazioni recenti
            geo_info = {"country": "N/A", "city": "N/A", "asn": "N/A", "isp": "N/A", "lat": None, "lon": None}
            threat_intel = {"vectors": [], "total_events": 0, "combined_risk": 0, "severity": "UNKNOWN"}
            timeline_info = {"first_seen": None, "last_seen": None, "recent_events": []}

        # 2. Recupera storico Ban dal DB SQLite
        conn = sqlite3.connect(DATABASE_PATH)
        conn.row_factory = sqlite3.Row
        bans = conn.execute(
            "SELECT reason, timestamp, duration_minutes, status FROM bans WHERE ip=? ORDER BY timestamp DESC LIMIT 10",
            (ip,)
        ).fetchall()
        conn.close()

        return {
            "ip": ip,
            "geo": geo_info,
            "threat_intel": threat_intel,
            "timeline": timeline_info,
            "ban_history": [dict(row) for row in bans],
            "message": "Dettagli avanzati recuperati con successo"
        }
    except Exception as e:
        return {"error": str(e)}



# ============================================================
# PLAYBOOK ENGINE API - Fase 5.2
# ============================================================

@app.get("/api/playbooks")
async def list_playbooks():
    """Lista tutti i playbook caricati"""
    try:
        from modules.playbook_engine import get_playbook_engine
        engine = get_playbook_engine()
        playbooks = engine.list_playbooks()
        return {
            "success": True,
            "total": len(playbooks),
            "playbooks": playbooks
        }
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.post("/api/playbooks/test")
async def test_playbook(request: Request):
    """Testa un playbook contro un evento simulato"""
    try:
        from modules.playbook_engine import get_playbook_engine
        engine = get_playbook_engine()
        data = await request.json()
        event = data.get('event', {})
        results = engine.process_event(event, simulate=True)
        return {
            "success": True,
            "total_matched": len(results),
            "results": results
        }
    except Exception as e:
        return {"success": False, "error": str(e)}
@app.get("/playbooks")
async def page_playbooks(request: Request):
    return templates.TemplateResponse("playbooks.html", {"request": request})



# ============================================================
# PLAYBOOK EDITOR API - Fase 5.2b
# ============================================================

@app.post("/api/playbooks/create")
async def create_playbook(request: Request):
    """Crea un nuovo playbook da JSON"""
    try:
        from modules.playbook_engine import get_playbook_engine
        import yaml
        
        data = await request.json()
        
        # Validazione campi obbligatori
        required = ['id', 'name', 'trigger', 'actions']
        for field in required:
            if field not in data:
                return {"success": False, "error": f"Campo obbligatorio mancante: {field}"}
        
        # Validazione struttura
        if not isinstance(data['trigger'], dict):
            return {"success": False, "error": "Trigger deve essere un oggetto"}
        if not isinstance(data['actions'], list):
            return {"success": False, "error": "Actions deve essere una lista"}
        
        # Prepara il playbook
        playbook_data = {
            'id': data['id'],
            'name': data['name'],
            'description': data.get('description', ''),
            'enabled': data.get('enabled', True),
            'trigger': data['trigger'],
            'actions': data['actions']
        }
        
        # Salva come file YAML
        filename = f"/opt/nanobot/playbooks/{data['id']}.yml"
        with open(filename, 'w', encoding='utf-8') as f:
            yaml.dump(playbook_data, f, default_flow_style=False, allow_unicode=True, sort_keys=False)
        
        # Ricarica i playbook
        engine = get_playbook_engine()
        engine.load_all_playbooks()
        
        return {
            "success": True,
            "playbook_id": data['id'],
            "message": f"Playbook '{data['name']}' creato con successo"
        }
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.put("/api/playbooks/{playbook_id}")
async def update_playbook(playbook_id: str, request: Request):
    """Aggiorna un playbook esistente"""
    try:
        from modules.playbook_engine import get_playbook_engine
        import yaml
        
        engine = get_playbook_engine()
        
        if playbook_id not in engine.playbooks:
            return {"success": False, "error": "Playbook non trovato"}
        
        data = await request.json()
        playbook = engine.playbooks[playbook_id]
        source_file = playbook.get('_source_file')
        
        if not source_file:
            return {"success": False, "error": "File sorgente non trovato"}
        
        # Aggiorna i dati
        playbook_data = {
            'id': playbook_id,
            'name': data.get('name', playbook.get('name')),
            'description': data.get('description', playbook.get('description', '')),
            'enabled': data.get('enabled', playbook.get('enabled', True)),
            'trigger': data.get('trigger', playbook.get('trigger', {})),
            'actions': data.get('actions', playbook.get('actions', []))
        }
        
        # Salva il file YAML aggiornato
        with open(source_file, 'w', encoding='utf-8') as f:
            yaml.dump(playbook_data, f, default_flow_style=False, allow_unicode=True, sort_keys=False)
        
        # Ricarica i playbook
        engine.load_all_playbooks()
        
        return {
            "success": True,
            "playbook_id": playbook_id,
            "message": f"Playbook '{playbook_data['name']}' aggiornato con successo"
        }
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.get("/api/playbooks/{playbook_id}/yaml")
async def get_playbook_yaml(playbook_id: str):
    """Ottieni il contenuto YAML grezzo di un playbook"""
    try:
        from modules.playbook_engine import get_playbook_engine
        import yaml
        
        engine = get_playbook_engine()
        
        if playbook_id not in engine.playbooks:
            return {"success": False, "error": "Playbook non trovato"}
        
        playbook = engine.playbooks[playbook_id]
        source_file = playbook.get('_source_file')
        
        if not source_file:
            return {"success": False, "error": "File sorgente non trovato"}
        
        with open(source_file, 'r', encoding='utf-8') as f:
            yaml_content = f.read()
        
        return {
            "success": True,
            "yaml": yaml_content
        }
    except Exception as e:
        return {"success": False, "error": str(e)}
@app.get("/playbook-editor")
async def page_playbook_editor(request: Request):
    return templates.TemplateResponse("playbook_editor.html", {"request": request})

@app.get("/playbook-visual")
async def page_playbook_visual(request: Request):
    """Editor visuale drag & drop per playbook"""
    return templates.TemplateResponse("playbook_visual_editor.html", {"request": request})





@app.get("/api/playbooks/stats")
async def get_playbooks_stats():
    """Ottiene statistiche aggregate sui playbook"""
    try:
        from modules.playbook_engine import get_playbook_engine
        engine = get_playbook_engine()
        playbooks = engine.list_playbooks()
        
        log_file = "/opt/nanobot/data/playbook_executions.jsonl"
        executions = []
        if os.path.exists(log_file):
            with open(log_file, 'r') as f:
                executions = [json.loads(line) for line in f if line.strip()]
        
        # Calcola statistiche
        total_executions = len(executions)
        simulated_executions = sum(1 for e in executions if e.get('simulated'))
        real_executions = total_executions - simulated_executions
        
        # Playbook più attivi
        pb_counts = Counter(e.get('playbook_name', 'Unknown') for e in executions)
        top_playbooks = [{"name": name, "count": count} for name, count in pb_counts.most_common(3)]
        
        return {
            "success": True,
            "stats": {
                "total_playbooks": len(playbooks),
                "active_playbooks": sum(1 for p in playbooks if p.get('enabled')),
                "total_executions": total_executions,
                "real_executions": real_executions,
                "simulated_executions": simulated_executions,
                "top_playbooks": top_playbooks
            }
        }
    except Exception as e:
        return {"success": False, "error": str(e)}



@app.get("/api/playbooks/nodes")
async def get_playbook_nodes():
    """Ritorna libreria nodi per editor visuale"""
    from modules.playbook_node_library import get_node_library
    return get_node_library()


@app.get("/api/playbooks/nodes/{node_type}")
async def get_playbook_nodes_by_type(node_type: str):
    """Ritorna nodi filtrati per tipo"""
    from modules.playbook_node_library import get_nodes_by_type
    if node_type not in ['trigger', 'condition', 'action']:
        return {"error": "Tipo non valido"}, 400
    return get_nodes_by_type(node_type)


@app.get("/api/playbooks/executions")
async def get_playbooks_executions(limit: int = 50):
    """Ottiene lo storico delle esecuzioni dei playbook"""
    try:
        log_file = "/opt/nanobot/data/playbook_executions.jsonl"
        executions = []
        if os.path.exists(log_file):
            with open(log_file, 'r') as f:
                # Leggi le ultime 'limit' righe (in ordine inverso per avere le più recenti prima)
                lines = f.readlines()
                for line in reversed(lines[-limit:]):
                    if line.strip():
                        executions.append(json.loads(line))
        
        return {"success": True, "executions": executions}
    except Exception as e:
        return {"success": False, "error": str(e)}



# ═══════════════════════════════════════════════════════════
# FASE 35: ADVANCED PLAYBOOK ENGINE API
# ═══════════════════════════════════════════════════════════

@app.get("/api/playbooks/advanced/stats")
async def get_advanced_playbook_stats():
    """Statistiche motore playbook avanzato"""
    from modules.playbook_engine_advanced import get_advanced_engine
    try:
        engine = get_advanced_engine()
        return {"success": True, "stats": engine.get_stats()}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/api/playbooks/advanced/nodes")
async def get_advanced_nodes():
    """Ritorna solo nodi FASE 35 (phase35=True)"""
    from modules.playbook_node_library import NODE_LIBRARY
    try:
        advanced_nodes = {k: v for k, v in NODE_LIBRARY.items() if v.get('phase35')}
        return {"success": True, "nodes": advanced_nodes, "count": len(advanced_nodes)}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.post("/api/playbooks/advanced/validate")
async def validate_advanced_playbook(request: Request):
    """Valida playbook avanzato"""
    from modules.playbook_engine_advanced import get_advanced_engine
    try:
        data = await request.json()
        engine = get_advanced_engine()
        result = engine.validate_advanced_playbook(data)
        return {"success": True, "validation": result}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.post("/api/playbooks/advanced/execute")
async def execute_advanced_playbook(request: Request):
    """Esegue playbook avanzato con supporto branching/loop/variabili"""
    from modules.playbook_engine_advanced import get_advanced_engine
    try:
        data = await request.json()
        playbook_id = data.get("playbook_id")
        context = data.get("context", {})
        simulate = data.get("simulate", False)
        
        engine = get_advanced_engine()
        
        # Se playbook_id fornito, carica dal registry
        if playbook_id:
            if playbook_id not in engine.playbooks:
                return {"success": False, "error": f"Playbook '{playbook_id}' non trovato"}
            playbook = engine.playbooks[playbook_id]
        else:
            # Usa playbook inline (per testing)
            playbook = data.get("playbook", {})
        
        result = engine.execute_advanced(playbook, initial_context=context, simulate=simulate)
        return {"success": True, "execution": result}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/api/playbooks/advanced/history")
async def get_advanced_history(limit: int = 50):
    """Storico esecuzioni avanzate"""
    from modules.playbook_engine_advanced import get_advanced_engine
    try:
        engine = get_advanced_engine()
        history = engine.get_execution_history(limit=limit)
        return {"success": True, "history": history}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/api/playbooks/advanced/approvals")
async def get_pending_approvals():
    """Approvazioni pendenti"""
    from modules.playbook_engine_advanced import get_advanced_engine
    try:
        engine = get_advanced_engine()
        pending = engine.get_pending_approvals()
        return {"success": True, "approvals": pending, "count": len(pending)}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.post("/api/playbooks/advanced/approve/{approval_id}")
async def approve_playbook_step(approval_id: str, request: Request):
    """Approva o rigetta step in attesa"""
    from modules.playbook_engine_advanced import get_advanced_engine
    try:
        data = await request.json()
        approver = data.get("approver", "unknown")
        approved = data.get("approved", False)
        reason = data.get("reason", "")
        
        engine = get_advanced_engine()
        result = engine.approve(approval_id, approver, approved, reason)
        return {"success": True, "result": result}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.post("/api/playbooks/advanced/rt-command")
async def execute_rt_from_playbook(request: Request):
    """Esegue comando RT direttamente (integrazione /rt)"""
    from modules.rt_commands import handle_rt_commands
    try:
        data = await request.json()
        subcommand = data.get("subcommand", "list")
        args = data.get("args", [])
        
        parts = ["/rt", subcommand] + (args if isinstance(args, list) else [args])
        result = handle_rt_commands("/rt", parts)
        return {"success": True, "result": result}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/api/persona/risk_table")
async def get_persona_risk_table():
    """
    API leggera che restituisce solo l'ultimo stato di rischio per ogni host.
    Evita di caricare 25MB di dati storici nel frontend.
    """
    import os, json
    DATA_DIR = "/opt/nanobot/data"
    risk_file = os.path.join(DATA_DIR, "persona_risk.json")
    
    try:
        if os.path.exists(risk_file):
            with open(risk_file, "r", encoding="utf-8") as f:
                risk_data = json.load(f)
            
            # Estraiamo solo l'evento più recente per ogni IP
            summary = []
            for ip, events in risk_data.items():
                if isinstance(events, list) and len(events) > 0:
                    latest = events[-1]  # L'ultimo elemento è il più recente
                    summary.append({
                        "ip": ip,
                        "risk_score": latest.get("risk_score", 0),
                        "risk_level": latest.get("risk_level", "UNKNOWN"),
                        "psi": latest.get("psi", 0),
                        "timestamp": latest.get("timestamp", "")
                    })
            
            # Ordiniamo per risk_score decrescente (i più rischiosi in cima)
            summary.sort(key=lambda x: x.get("risk_score", 0), reverse=True)
            
            return {"success": True, "data": summary}
        else:
            return {"success": False, "error": "File persona_risk.json non trovato"}
    except Exception as e:
        return {"success": False, "error": str(e)}

# === ARCHIVIO REPORT GIORNALIERI ===
@app.get("/reports")
async def reports_archive(request: Request, page: int = 1):
    """Pagina archivio report giornalieri con paginazione e metadata."""
    import os
    from datetime import datetime
    from modules.daily_report import extract_report_metadata

    REPORTS_PER_PAGE = 20
    reports_dir = "/opt/nanobot/data/reports"
    all_reports = []

    if os.path.exists(reports_dir):
        for filename in sorted(os.listdir(reports_dir), reverse=True):
            if filename.startswith("report_") and filename.endswith(".html"):
                filepath = os.path.join(reports_dir, filename)
                stat = os.stat(filepath)
                try:
                    ts = filename.replace("report_", "").replace(".html", "")
                    # Formato: YYYYMMDD_HHMMSS
                    year = ts[0:4]
                    month = ts[4:6]
                    day = ts[6:8]
                    date_str = f"{day}/{month}/{year}"
                    time_str = f"{ts[9:11]}:{ts[11:13]}:{ts[13:15]}"
                    
                    # Estrai metadata dal contenuto HTML
                    meta = extract_report_metadata(filepath)
                    
                    all_reports.append({
                        "filename": filename,
                        "date": date_str,
                        "time": time_str,
                        "year": year,
                        "month": month,
                        "month_name": datetime(int(year), int(month), int(day)).strftime("%B"),
                        "size": f"{stat.st_size / 1024:.1f} KB",
                        "size_bytes": stat.st_size,
                        "is_modern": meta.get('is_modern', False),
                        "alerts": meta.get('alerts', '0'),
                        "timeline": meta.get('timeline', '0'),
                        "bans": meta.get('bans', '0'),
                        "hosts": meta.get('hosts', '0'),
                        "high_risk": meta.get('high_risk', '0'),
                        "severity_critical": meta.get('severity_critical', 0),
                        "severity_high": meta.get('severity_high', 0),
                        "severity_medium": meta.get('severity_medium', 0),
                        "severity_low": meta.get('severity_low', 0),
                        "countries": meta.get('countries', '0'),
                        "clusters": meta.get('clusters', '0'),
                    })
                except Exception as e:
                    continue

    # Paginazione
    total_reports = len(all_reports)
    total_pages = max(1, (total_reports + REPORTS_PER_PAGE - 1) // REPORTS_PER_PAGE)
    page = max(1, min(page, total_pages))
    start = (page - 1) * REPORTS_PER_PAGE
    end = start + REPORTS_PER_PAGE
    reports = all_reports[start:end]
    
    # Statistiche generali
    total_size = sum(r['size_bytes'] for r in all_reports)
    modern_count = sum(1 for r in all_reports if r['is_modern'])
    legacy_count = total_reports - modern_count
    
    # Lista mesi disponibili (unici)
    months_available = sorted(set(f"{r['year']}-{r['month']}" for r in all_reports), reverse=True)

    return templates.TemplateResponse("reports_archive.html", {
        "request": request,
        "reports": reports,
        "page": page,
        "total_pages": total_pages,
        "total_reports": total_reports,
        "total_size": f"{total_size / 1024 / 1024:.2f} MB",
        "modern_count": modern_count,
        "legacy_count": legacy_count,
        "months_available": months_available,
    })




# ═══════════════════════════════════════════════════════════════
# FASE 39 STEP 1: Unified Report Generator APIs
# ═══════════════════════════════════════════════════════════════

@app.get("/api/reports/unified/{period}")
async def api_unified_report(period: str, format: str = "json"):
    """
    Genera report unificato FASE 38
    period: daily, weekly, monthly
    format: json, html, md
    """
    try:
        from modules.unified_report_generator import UnifiedReportGenerator
        
        gen = UnifiedReportGenerator()
        
        if period == "daily":
            report = gen.generate_daily()
        elif period == "weekly":
            report = gen.generate_weekly()
        elif period == "monthly":
            report = gen.generate_monthly()
        else:
            return {"success": False, "error": f"Period '{period}' non valido"}
        
        if format == "html":
            from fastapi.responses import HTMLResponse
            return HTMLResponse(content=gen.to_html(report))
        elif format == "md":
            from fastapi.responses import PlainTextResponse
            return PlainTextResponse(content=gen.to_markdown(report))
        else:
            return {"success": True, "report": report}
    except Exception as e:
        return {"success": False, "error": str(e)}


@app.get("/api/reports/unified/{period}/pdf")
async def api_unified_report_pdf(period: str, download: bool = False):
    """Genera PDF per report unificato"""
    try:
        from modules.unified_pdf_generator import UnifiedPDFGenerator
        from fastapi.responses import Response, StreamingResponse
        import io
        
        gen = UnifiedPDFGenerator()
        pdf_bytes = gen.generate(period)
        
        if not pdf_bytes:
            return {"success": False, "error": f"Failed to generate PDF for period '{period}'"}
        
        # Assicurati che sia bytes (non bytearray)
        if isinstance(pdf_bytes, bytearray):
            pdf_bytes = bytes(pdf_bytes)
        
        # Nome file
        from datetime import datetime
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"nanobot_soc_{period}_{timestamp}.pdf"
        
        headers = {
            "Content-Disposition": f'{"attachment" if download else "inline"}; filename="{filename}"'
        }
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers=headers
        )
        
    except Exception as e:
        return {"success": False, "error": str(e)}



@app.get("/reports/unified")
async def unified_reports_page(request: Request):
    """Pagina Unified Reports"""
    try:
        return templates.TemplateResponse("unified_reports.html", {"request": request})
    except Exception as e:
        return HTMLResponse(content=f"<h1>Errore</h1><p>{str(e)}</p>", status_code=500)





@app.get("/threat-intel")
async def threat_intel_dashboard(request: Request):
    """Dashboard Threat Intelligence con feed e correlazioni"""
    from modules.ti_feed_aggregator import get_stats as ti_get_stats
    from datetime import datetime, timedelta
    
    # Stats TI
    stats = ti_get_stats()
    
    # Feed status
    feeds = stats.get('feeds', [])
    
    # Ultime 24h enrichments
    enrichments_24h = 0
    enrichments = []
    try:
        conn = sqlite3.connect('/opt/nanobot/data/nanobot_soc.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Conteggio
        cursor.execute("""
            SELECT COUNT(*) FROM ti_enrichments 
            WHERE timestamp >= datetime('now', '-1 day')
        """)
        enrichments_24h = cursor.fetchone()[0]
        
        # Ultime 20 correlazioni
        cursor.execute("""
            SELECT * FROM ti_enrichments 
            ORDER BY created_at DESC 
            LIMIT 20
        """)
        enrichments = [dict(r) for r in cursor.fetchall()]
        conn.close()
    except Exception as e:
        print(f"Errore enrichments: {e}")
    
    # Top source
    by_source = stats.get('by_source', {})
    top_source = max(by_source, key=by_source.get) if by_source else '-'
    top_source_count = by_source.get(top_source, 0) if by_source else 0
    
    # Ultimo update
    last_update = '-'
    if feeds:
        latest = max(feeds, key=lambda x: x.get('last_update', ''))
        if latest.get('last_update'):
            try:
                from datetime import timezone
                dt = datetime.fromisoformat(latest['last_update'].replace('Z', '+00:00'))
                minutes_ago = int((datetime.now(timezone.utc) - dt).total_seconds() / 60)
                last_update = str(minutes_ago)
            except:
                pass
    
    return templates.TemplateResponse("threat_intel_dashboard.html", {
        "request": request,
        "stats": stats,
        "feeds": feeds,
        "enrichments_24h": enrichments_24h,
        "enrichments": enrichments,
        "top_source": top_source,
        "top_source_count": top_source_count,
        "last_update": last_update,
    })





@app.get("/anomaly")
async def anomaly_dashboard(request: Request):
    """Dashboard AI Anomaly Detection"""
    import json
    import os
    from datetime import datetime, timezone
    from modules.ai_anomaly_engine import get_anomaly_detector
    import psutil

    try:
        detector = get_anomaly_detector()
        
        # RACCOLTA METRICHE LIVE (RATE-BASED)
        import time
        
        # Snapshot iniziale
        disk_start = psutil.disk_io_counters()
        net_start = psutil.net_io_counters()
        
        # Intervallo di campionamento (deve matchare quello della baseline, usiamo 1s per UI responsiveness)
        interval = 1.0 
        time.sleep(interval)
        
        # Snapshot finale
        disk_end = psutil.disk_io_counters()
        net_end = psutil.net_io_counters()
        
        cpu = psutil.cpu_percent(interval=0) # Già misurato implicitamente dal sleep? No, meglio esplicito breve
        # Per non bloccare troppo, usiamo un intervallo piccolo qui o ricicliamo lo stato
        # Ma per coerenza matematica, dobbiamo usare lo stesso metodo.
        # Semplificazione: usiamo cpu_percent senza interval se possibile, o intervallo minimo
        
        mem = psutil.virtual_memory()
        
        try:
            load_avg = os.getloadavg()[0]
        except:
            load_avg = 0.0
            
        # Calcolo Delta Rate
        delta_disk_read = (disk_end.read_bytes - disk_start.read_bytes) / (1024**2) / interval
        delta_disk_write = (disk_end.write_bytes - disk_start.write_bytes) / (1024**2) / interval
        delta_net_sent = (net_end.bytes_sent - net_start.bytes_sent) / (1024**2) / interval
        delta_net_recv = (net_end.bytes_recv - net_start.bytes_recv) / (1024**2) / interval
            
        current_metrics = {
            'cpu_percent': float(psutil.cpu_percent()), # Breve snapshot
            'ram_used_gb': float(mem.used / (1024**3)),
            'ram_percent': float(mem.percent),
            'disk_read_mbps': float(delta_disk_read),
            'disk_write_mbps': float(delta_disk_write),
            'net_sent_mbps': float(delta_net_sent),
            'net_recv_mbps': float(delta_net_recv),
            'load_average': float(load_avg)
        }
        
        # ESEGUI CHECK ANOMALIA (ML)
        raw_result = detector.check_anomaly(current_metrics)
        
        is_anomaly_flag = False
        raw_score = 0.0
        
        if isinstance(raw_result, tuple) and len(raw_result) >= 2:
            is_anomaly_flag = bool(raw_result[0])
            raw_score = float(raw_result[1])
            
        # NORMALIZZA SCORE ML (-1 a 1 circa -> 0 a 100)
        ml_normalized_score = max(0, min(100, int(50 * (1 - raw_score))))
        
        # CALCOLO Z-SCORE STATISTICO REALE
        z_scores = {}
        avg_abs_z = 0.0
        
        # ACCEDI AI METADATA CORRETTI SALVATI NELLA GENERAZIONE
        meta = getattr(detector, 'metadata', {})
        means = meta.get('means', {})
        stds = meta.get('stds', {})
        
        valid_features = 0
        total_abs_z = 0.0
        
        for key, val in current_metrics.items():
            mean = means.get(key, 0)
            std = stds.get(key, 1.0) 
            
            # Evita divisione per zero
            if std < 1e-6: std = 1e-6
            
            z = (val - mean) / std
            z_scores[key] = round(z, 2)
            total_abs_z += abs(z)
            valid_features += 1
            
        if valid_features > 0:
            avg_abs_z = total_abs_z / valid_features
            
        # Combina ML Score e Statistical Deviation
        # Limita l'impatto dello Z-Score estremo per evitare saturazione immediata a 100
        # Formula più conservativa: ogni sigma aggiuntivo sopra 3 aggiunge punti, ma con tetto massimo
        if avg_abs_z > 3:
            # Da 3 sigma in su, calcola penalità progressiva
            excess_sigma = avg_abs_z - 3.0
            statistical_penalty = min(60, int(excess_sigma * 10)) # Max 60 punti da stat
        else:
            statistical_penalty = 0
            
        # Lo score statistico base è quanto ci allontaniamo dalla media "normale" (0-3 sigma)
        base_stat_score = min(40, int(avg_abs_z * 13)) # Fino a 40 punti
        
        statistical_anomaly_score = min(100, base_stat_score + statistical_penalty)
        
        # Combinazione ponderata: Se IF dice anomalia, pesa di più. Altrimenti mix.
        if is_anomaly_flag:
            combined_score = max(80, ml_normalized_score, statistical_anomaly_score)
        else:
            # Media ponderata: 40% IF, 60% Statistico
            combined_score = int(0.4 * ml_normalized_score + 0.6 * statistical_anomaly_score)
        
        if combined_score >= 80 or is_anomaly_flag:
            level_val = "CRITICAL"
        elif combined_score >= 60:
            level_val = "HIGH"
        elif combined_score >= 40:
            level_val = "MEDIUM"
        else:
            level_val = "LOW"
            
        score_val = combined_score
        
        components_val = {
            "z_score_avg": round(avg_abs_z, 2),
            "if_raw_score": round(raw_score, 4),
            "entropy_proxy": 0.0 
        }
        
        features_val = current_metrics
        baseline_mean_val = means 
        computed_at_val = datetime.now(timezone.utc).isoformat()
        
    except Exception as e:
        traceback.print_exc()
        print(f"[ERROR] Anomaly Dashboard: {e}")
        score_val = 0
        level_val = "ERROR"
        components_val = {}
        features_val = {}
        baseline_mean_val = {}
        computed_at_val = ""

    # Storico
    history = []
    history_path = '/opt/nanobot/data/ai_anomaly_history.json'
    if os.path.exists(history_path):
        try:
            with open(history_path, 'r') as f:
                history = json.load(f)
                history = history[-100:]
        except:
            pass

    return templates.TemplateResponse("anomaly_dashboard.html", {
        "request": request,
        "score": score_val,
        "level": level_val,
        "components": components_val,
        "features": features_val,
        "baseline_mean": baseline_mean_val,
        "computed_at": computed_at_val,
        "history": history,
        "baseline_hours": getattr(detector, 'baseline_hours', 0) if 'detector' in locals() else 0,
    })

@app.get("/purple-team")
async def purple_team_dashboard(request: Request):
    """Dashboard Purple Team Automation"""
    # Il template carica i dati via JS/API, quindi passiamo solo request
    return templates.TemplateResponse("purple_team_dashboard.html", {
        "request": request,
    })



# ==========================================
# PURPLE TEAM API ENDPOINTS
# ==========================================

@app.get("/api/purple-team/stats")
async def pt_get_stats():
    """Restituisce statistiche aggregate del Purple Team."""
    try:
        from modules.purple_team_engine import get_purple_team_engine
        engine = get_purple_team_engine()
        return engine.get_stats()
    except Exception as e:
        print(f"[ERROR] PT Stats: {e}")
        return {"error": str(e), "scenarios": 0, "executions": 0, "detected": 0, "rate": 0}

@app.get("/api/purple-team/scenarios")
async def pt_list_scenarios():
    """Restituisce la lista degli scenari MITRE ATT&CK disponibili."""
    try:
        from modules.purple_team_engine import get_purple_team_engine
        engine = get_purple_team_engine()
        scenarios = engine.list_scenarios()
        return {"scenarios": scenarios, "count": len(scenarios)}
    except Exception as e:
        print(f"[ERROR] PT Scenarios: {e}")
        return {"scenarios": [], "count": 0, "error": str(e)}

@app.get("/api/purple-team/history")
async def pt_get_history(limit: int = 20):
    """Restituisce lo storico delle ultime esecuzioni."""
    try:
        from modules.purple_team_engine import get_purple_team_engine
        engine = get_purple_team_engine()
        history = engine.get_execution_history(limit=limit)
        return {"history": history, "count": len(history)}
    except Exception as e:
        print(f"[ERROR] PT History: {e}")
        return {"history": [], "count": 0, "error": str(e)}

@app.get("/api/mitre-coverage/matrix")
async def pt_mitre_coverage():
    """Calcola la matrice di copertura MITRE ATT&CK basata sugli scenari definiti."""
    try:
        from modules.purple_team_engine import get_purple_team_engine
        engine = get_purple_team_engine()
        scenarios = engine.list_scenarios()
        
        # Mapping Tattica Nome -> ID MITRE Standard
        tactic_to_id = {
            "Reconnaissance": "TA0043",
            "Resource Development": "TA0042",
            "Initial Access": "TA0001",
            "Execution": "TA0002",
            "Persistence": "TA0003",
            "Privilege Escalation": "TA0004",
            "Defense Evasion": "TA0005",
            "Credential Access": "TA0006",
            "Discovery": "TA0007",
            "Lateral Movement": "TA0008",
            "Collection": "TA0009",
            "Command and Control": "TA0011",
            "Exfiltration": "TA0010",
            "Impact": "TA0040"
        }
        
        # Inizializza la matrice con tutte le tattiche a 0%
        matrix_data = {}
        for name, tid in tactic_to_id.items():
            matrix_data[tid] = {
                "name": name,
                "techniques_found": set(),
                "coverage_pct": 0.0
            }
            
        # Popola dagli scenari esistenti
        covered_tactics_set = set() 
        total_unique_techniques = set()
        
        for s in scenarios:
            if isinstance(s, dict):
                tactic_name = s.get('mitre_tactic', '')
                tech_id = s.get('mitre_technique', '')
                
                if tactic_name in tactic_to_id:
                    tid = tactic_to_id[tactic_name]
                    entry = matrix_data[tid]
                    
                    if tech_id:
                        entry["techniques_found"].add(tech_id.upper())
                        total_unique_techniques.add(tech_id.upper())
                        
                    if len(entry["techniques_found"]) > 0:
                        covered_tactics_set.add(tid)
                        
        # Calcolo percentuale globale basato su TATTICHE UNICHE coperte
        total_tactics = len(tactic_to_id)
        unique_covered_count = len(covered_tactics_set)
        overall_pct = round((unique_covered_count / total_tactics) * 100, 2) if total_tactics > 0 else 0
        
        # Costruisci final_matrix con le CHIAVI ESATTE richieste dal JS
        final_matrix = {}
        for tid, data in matrix_data.items():
            is_covered = tid in covered_tactics_set
            count = len(data["techniques_found"])
            
            final_matrix[tid] = {
                "tactic_name": data["name"],      # <-- Rinominato da 'name' a 'tactic_name'
                "coverage_pct": 100.0 if is_covered else 0.0,
                "covered_count": count,           # <-- Aggiunto 'covered_count'
                "total_count": count if count > 0 else 1, # <-- Aggiunto 'total_count' (minimo 1 per evitare div/0 visivo o NaN)
                "techniques": list(data["techniques_found"])
            }
            
        return {
            "overall_coverage_pct": overall_pct,
            "total_covered": unique_covered_count,
            "total_techniques": total_tactics,
            "matrix": final_matrix
        }
        
    except Exception as e:
        print(f"[ERROR] PT Coverage: {e}")
        traceback.print_exc()
        return {
            "overall_coverage_pct": 0,
            "total_covered": 0,
            "total_techniques": 14,
            "error": str(e),
            "matrix": {}
        }
@app.get("/api/reports/download-zip")
async def download_reports_zip():
    """Scarica tutti i report come archivio ZIP"""
    import zipfile
    import io
    from fastapi.responses import StreamingResponse
    
    reports_dir = "/opt/nanobot/data/reports"
    zip_buffer = io.BytesIO()
    
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
        for filename in os.listdir(reports_dir):
            if filename.startswith("report_") and filename.endswith(".html"):
                filepath = os.path.join(reports_dir, filename)
                zip_file.write(filepath, filename)
    
    zip_buffer.seek(0)


@app.get("/api/reports/{filename}/pdf")
async def download_report_pdf(filename: str):
    """Scarica il PDF di un report specifico (genera al volo se non esiste)"""
    import os
    from fastapi.responses import FileResponse
    from modules.daily_report import generate_pdf_report
    
    reports_dir = "/opt/nanobot/data/reports"
    
    # Estrai timestamp dal filename HTML
    # report_20260828_062841.html -> 20260828_062841
    timestamp = filename.replace("report_", "").replace(".html", "")
    pdf_filename = f"report_{timestamp}.pdf"
    pdf_path = os.path.join(reports_dir, pdf_filename)
    
    # Se PDF non esiste, genera al volo
    if not os.path.exists(pdf_path):
        # Leggi HTML
        html_path = os.path.join(reports_dir, filename)
        if not os.path.exists(html_path):
            return {"detail": "Report not found"}, 404
        
        # Genera PDF temporaneo
        import tempfile
        with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as tmp:
            tmp_path = tmp.name
        
        # Genera PDF dall'HTML
        import pdfkit
        with open(html_path, 'r', encoding='utf-8') as f:
            html_content = f.read()
        
        options = {
            'page-size': 'A4',
            'margin-top': '15mm',
            'margin-right': '15mm',
            'margin-bottom': '15mm',
            'margin-left': '15mm',
            'encoding': 'UTF-8',
            'enable-local-file-access': None,
            'print-media-type': None,
            'javascript-delay': '1000',
        }
        
        try:
            pdfkit.from_string(html_content, tmp_path, options=options)
            # Sposta in posizione finale
            import shutil
            shutil.move(tmp_path, pdf_path)
        except Exception as e:
            print(f"Errore generazione PDF: {e}")
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            return {"detail": "PDF generation failed"}, 500
    
    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=pdf_filename
    )

@app.api_route("/reports/{filename}", methods=["GET", "HEAD", "OPTIONS"])
async def report_detail(request: Request, filename: str):
    """Mostra il report dentro il template con il bottone Chiudi."""
    import os
    reports_dir = "/opt/nanobot/data/reports"
    filepath = os.path.join(reports_dir, filename)
    if not os.path.abspath(filepath).startswith(os.path.abspath(reports_dir)):
        return {"detail": "Not Found"}, 404
    if not os.path.exists(filepath):
        return {"detail": "Not Found"}, 404
    report_date = filename
    try:
        ts = filename.replace("report_", "").replace(".html", "")
        report_date = f"{ts[6:8]}/{ts[4:6]}/{ts[0:4]} {ts[9:11]}:{ts[11:13]}"
    except: pass
    return templates.TemplateResponse("report_detail.html", {"request": request, "filename": filename, "report_date": report_date})

@app.api_route("/reports/raw/{filename}", methods=["GET", "HEAD", "OPTIONS"])
async def report_raw(request: Request, filename: str):
    """Serve fisicamente il file del report HTML statico (per l'iframe)."""
    import os
    from fastapi.responses import FileResponse
    reports_dir = "/opt/nanobot/data/reports"
    filepath = os.path.join(reports_dir, filename)
    if not os.path.abspath(filepath).startswith(os.path.abspath(reports_dir)):
        return {"detail": "Not Found"}, 404
    if not os.path.exists(filepath):
        return {"detail": "Not Found"}, 404
    return FileResponse(filepath, media_type="text/html", headers={"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache", "Expires": "0"})



@app.get("/api/hunt/actors")
async def get_hunt_actors():
    """Restituisce la lista degli attori rilevati dall'Auto-Hunting."""
    import json
    import os
    from datetime import datetime, timedelta
    
    memory_file = "/opt/nanobot/data/threat_actor_memory.json"
    if not os.path.exists(memory_file):
        return {"actors": [], "total": 0}
    
    try:
        with open(memory_file, 'r') as f:
            memory = json.load(f)
        
        # Filtra solo attori con attività nelle ultime 24h
        cutoff = datetime.now() - timedelta(hours=24)
        active_actors = []
        
        for actor_id, data in memory.items():
            last_seen = datetime.fromisoformat(data.get("last_seen", "1970-01-01"))
            if last_seen >= cutoff:
                active_actors.append({
                    "id": actor_id,
                    "name": data.get("name", actor_id),
                    "max_risk": data.get("max_risk", 0),
                    "total_events": data.get("total_events", 0),
                    "known_techniques": data.get("known_techniques", []),
                    "known_ips": data.get("known_ips", []),
                    "last_seen": data.get("last_seen", "")
                })
        
        # Ordina per risk score decrescente
        active_actors.sort(key=lambda x: x["max_risk"], reverse=True)
        
        return {"actors": active_actors, "total": len(active_actors)}
    except Exception as e:
        print(f"Errore lettura attori: {e}")
        return {"actors": [], "total": 0, "error": str(e)}

@app.get("/api/hunt/{hunt_type}")
async def execute_hunt_api(hunt_type: str):
    """API per eseguire uno scenario di caccia usando l'orchestratore."""
    try:
        from modules.hunt_automation import execute_hunt
        findings = execute_hunt(hunt_type)
        return JSONResponse(content={"findings": findings})
    except Exception as e:
        print(f"Errore hunt API: {e}")
        traceback.print_exc()
        return JSONResponse(content={"error": str(e), "findings": []}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 25 Step 2: Hunt Query Engine API
# ═══════════════════════════════════════════════════════════════

@app.post("/api/hunt/query")
async def execute_custom_query(request: Request):
    """Esegue query custom DSL"""
    from modules.hunt_query_engine import get_hunt_query_engine
    body = await request.json()
    query = body.get('query', '')
    limit = body.get('limit', 100)
    
    if not query:
        return JSONResponse(content={"error": "Query mancante", "findings": []}, status_code=400)
    
    try:
        engine = get_hunt_query_engine()
        result = engine.execute_query(query, limit=limit)
        return JSONResponse(content=result)
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e), "findings": []}, status_code=500)


@app.post("/api/hunt/query/save")
async def save_hunt_query(request: Request):
    """Salva query preferita"""
    from modules.hunt_query_engine import get_hunt_query_engine
    body = await request.json()
    name = body.get('name', '')
    query = body.get('query', '')
    description = body.get('description', '')
    
    if not name or not query:
        return JSONResponse(content={"error": "Nome e query richiesti"}, status_code=400)
    
    try:
        engine = get_hunt_query_engine()
        result = engine.save_query(name, query, description)
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/hunt/query/saved")
async def get_saved_queries():
    """Ritorna query salvate"""
    from modules.hunt_query_engine import get_hunt_query_engine
    try:
        engine = get_hunt_query_engine()
        queries = engine.get_saved_queries()
        return JSONResponse(content={"queries": queries, "total": len(queries)})
    except Exception as e:
        return JSONResponse(content={"error": str(e), "queries": []}, status_code=500)


@app.delete("/api/hunt/query/{query_id}")
async def delete_hunt_query(query_id: int):
    """Elimina query salvata"""
    from modules.hunt_query_engine import get_hunt_query_engine
    try:
        engine = get_hunt_query_engine()
        result = engine.delete_query(query_id)
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 25 Step 4: Timeline Engine API
# ═══════════════════════════════════════════════════════════════

@app.post("/api/hunt/timeline")
async def generate_timeline_api(request: Request):
    """Genera timeline investigativa per query o tutti gli eventi"""
    from modules.timeline_engine import get_timeline_engine
    body = await request.json()
    query = body.get('query')
    hours = body.get('hours', 24)
    max_events = body.get('max_events', 500)
    
    try:
        engine = get_timeline_engine()
        timeline = engine.generate_timeline(query=query, hours=hours, max_events=max_events)
        return JSONResponse(content=timeline)
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/hunt/timeline/event/{event_id}")
async def get_event_details_api(event_id: str):
    """Ritorna dettagli evento per drill-down"""
    from modules.timeline_engine import get_timeline_engine
    try:
        engine = get_timeline_engine()
        details = engine.get_event_details(event_id)
        return JSONResponse(content=details)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 25 Step 5: Export Engine API
# ═══════════════════════════════════════════════════════════════

@app.get("/api/hunt/export/csv")
async def export_csv_api(query: Optional[str] = None, hours: int = 24):
    """Esporta findings in formato CSV"""
    from modules.export_engine import get_export_engine
    from fastapi.responses import Response
    
    try:
        engine = get_export_engine()
        csv_data = engine.export_csv(query=query, hours=hours)
        
        return Response(
            content=csv_data,
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename=hunt_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            }
        )
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/hunt/export/json")
async def export_json_api(query: Optional[str] = None, hours: int = 24):
    """Esporta findings in formato JSON"""
    from modules.export_engine import get_export_engine
    from fastapi.responses import Response
    
    try:
        engine = get_export_engine()
        json_data = engine.export_json(query=query, hours=hours)
        
        return Response(
            content=json_data,
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=hunt_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            }
        )
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/hunt/export/html")
async def export_html_api(query: Optional[str] = None, hours: int = 24):
    """Genera report HTML completo (apribile nel browser o stampabile come PDF)"""
    from modules.export_engine import get_export_engine
    from fastapi.responses import Response
    
    try:
        engine = get_export_engine()
        html_data = engine.export_html_report(query=query, hours=hours)
        
        return Response(
            content=html_data,
            media_type="text/html"
        )
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 26 Step 3: Compliance & Audit Routes + API
# ═══════════════════════════════════════════════════════════════

@app.get("/compliance")
async def compliance_dashboard(request: Request):
    """Dashboard Compliance & Audit"""
    from modules.compliance_engine import get_compliance_engine
    
    engine = get_compliance_engine()
    
    # Summary compliance
    summary = engine.get_compliance_summary()
    
    # Recupera controlli per ogni framework
    conn = sqlite3.connect(engine.db_path)
    cursor = conn.cursor()
    
    controls = {}
    for framework in summary['frameworks'].keys():
        cursor.execute("""
            SELECT control_id, control_name, status, evidence, last_assessed
            FROM compliance_controls
            WHERE framework = ?
            ORDER BY control_id
        """, (framework,))
        
        controls[framework] = [{
            'control_id': row[0],
            'control_name': row[1],
            'status': row[2],
            'evidence': row[3] or 'N/A',
            'last_assessed': row[4]
        } for row in cursor.fetchall()]
    
    conn.close()
    
    # Violazioni aperte
    conn = sqlite3.connect(engine.db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT v.id, v.timestamp, v.severity, v.description, r.name as policy_name
        FROM policy_violations v
        LEFT JOIN policy_rules r ON v.policy_id = r.id
        WHERE v.status = 'OPEN'
        ORDER BY v.timestamp DESC
        LIMIT 10
    """)
    
    violations = [{
        'id': row[0],
        'timestamp': row[1],
        'severity': row[2],
        'description': row[3],
        'policy_name': row[4] or 'Unknown'
    } for row in cursor.fetchall()]
    
    conn.close()
    
    # Audit stats
    audit_hours = 24
    audit_stats = engine.get_audit_stats(hours=audit_hours)
    
    return templates.TemplateResponse("compliance_dashboard.html", {
        "request": request,
        "summary": summary,
        "controls": controls,
        "violations": violations,
        "audit_stats": audit_stats,
        "audit_hours": audit_hours
    })



# ==========================================
# COMPLIANCE EVIDENCE PACKAGES API (REST Endpoints for UI)
# ==========================================

EVIDENCE_DIR = "/opt/nanobot/data/compliance_evidence"
os.makedirs(EVIDENCE_DIR, exist_ok=True)







@app.post("/api/compliance/assess")
async def run_compliance_assessment():
    """Esegue assessment compliance per tutti i framework"""
    from modules.compliance_engine import get_compliance_engine
    
    try:
        engine = get_compliance_engine()
        
        # Import nuovi eventi dai log
        imported = engine.import_legacy_logs()
        
        # Esegui assessment
        results = engine.assess_compliance(hours=24)
        
        return JSONResponse(content={
            "status": "success",
            "imported": imported,
            "results": results
        })
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/compliance/export/json")
async def export_compliance_json():
    """Export report compliance in JSON"""
    from modules.compliance_engine import get_compliance_engine
    from fastapi.responses import Response
    
    try:
        engine = get_compliance_engine()
        
        summary = engine.get_compliance_summary()
        
        # Recupera controlli dettagliati
        import json as json_module
        
        conn = sqlite3.connect(engine.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT framework, control_id, control_name, description, status, evidence, last_assessed
            FROM compliance_controls
            ORDER BY framework, control_id
        """)
        
        controls_list = [{
            'framework': row[0],
            'control_id': row[1],
            'control_name': row[2],
            'description': row[3],
            'status': row[4],
            'evidence': row[5],
            'last_assessed': row[6]
        } for row in cursor.fetchall()]
        
        conn.close()
        
        report = {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'system': 'Nanobot Compliance & Audit',
                'version': '1.0'
            },
            'summary': summary,
            'controls': controls_list
        }
        
        return Response(
            content=json_module.dumps(report, indent=2, ensure_ascii=False),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=compliance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            }
        )
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/compliance/audit/events")

# ═══════════════════════════════════════════════════════════════
# FASE 29: DevSecOps Pipeline Integration
# ═══════════════════════════════════════════════════════════════

@app.get("/devsecops")
async def devsecops_dashboard_page(request: Request):
    """Dashboard DevSecOps - Security scanning pipeline"""
    return templates.TemplateResponse("devsecops_dashboard.html", {"request": request})

@app.get("/api/devsecops/latest")
async def get_latest_devsecops_scan():
    """Recupera ultimo scan DevSecOps con struttura nidificata e lista completa ordinata."""
    
    SCAN_FILE = "/opt/nanobot/data/devsecops_latest_scan.json"
    
    try:
        if not os.path.exists(SCAN_FILE):
            return JSONResponse({"error": "No scansione disponibile"}, status_code=404)
            
        with open(SCAN_FILE, 'r') as fp:
            raw_scan = json.load(fp)
        
        # Estrai le sezioni grezze
        sast_section = raw_scan.get('sast', {})
        dep_section = raw_scan.get('dependencies', {})
        sec_section = raw_scan.get('secrets', {})
        doc_section = raw_scan.get('docker', {})
        
        # Calcola totali per sezione
        sast_total = len(sast_section.get('issues', []))
        dep_total = len(dep_section.get('issues', []))
        sec_total = len(sec_section.get('issues', []))
        doc_total = len(doc_section.get('issues', []))
        grand_total = sast_total + dep_total + sec_total + doc_total
        
        # Conta severità globali
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        all_issues_flat = []
        
        # Helper per processare una sezione
        def process_section(section_data, source_name):
            issues = section_data.get('issues', [])
            for issue in issues:
                sev = str(issue.get('severity', 'LOW')).upper()
                if sev == 'UNKNOWN': sev = 'MEDIUM'
                if sev in counts:
                    counts[sev] += 1
                
                enriched_issue = {
                    **issue,
                    'source': source_name,
                    'id': f"{source_name.lower()}_{len(all_issues_flat)+1}"
                }
                all_issues_flat.append(enriched_issue)
                
        process_section(sast_section, 'SAST')
        process_section(dep_section, 'DEPENDENCIES')
        process_section(sec_section, 'SECRETS')
        process_section(doc_section, 'DOCKER')
        
        # --- ORDINAMENTO PER SEVERITÀ DECRESCEnte ---
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        all_issues_flat.sort(key=lambda x: severity_order.get(str(x.get('severity', 'LOW')).upper(), 4))
        
        # Calcolo Score Globale (Realistico)
        penalty = (counts['CRITICAL'] * 25) + (counts['HIGH'] * 10) + (counts['MEDIUM'] * 2) + (counts['LOW'] * 0.1)
        global_score = max(0, min(100, 100 - penalty))
        
        # Costruisci la risposta NIDIFICATA
        response_data = {
            "score": float(round(global_score, 1)),
            "critical_count": counts['CRITICAL'],
            "high_count": counts['HIGH'],
            "medium_count": counts['MEDIUM'],
            "low_count": counts['LOW'],
            "total_issues": grand_total,
            "timestamp": raw_scan.get('timestamp'),
            
            # Sezioni nidificate per "Issues by Category"
            "sast": {"total": sast_total, "issues": sast_section.get('issues', [])},
            "dependencies": {"total": dep_total, "issues": dep_section.get('issues', [])},
            "secrets": {"total": sec_total, "issues": sec_section.get('issues', [])},
            "docker": {"total": doc_total, "issues": doc_section.get('issues', [])},
            
            # Lista PIATTA COMPLETA ordinata per priorità
            "issues": all_issues_flat, 
            
            # Wrapper extra per sicurezza
            "scan_data": {"issues": all_issues_flat}
        }
        
        return JSONResponse(response_data)
        
    except Exception as e:
        traceback.print_exc()
        return JSONResponse({"error": str(e)}, status_code=500)

@app.get("/api/devsecops/history")
async def get_devsecops_history(days: int = 30):
    """Recupera storico scansioni DevSecOps"""
    from modules.devsecops_engine import get_devsecops_engine
    
    try:
        engine = get_devsecops_engine()
        history = engine.get_scan_history(days=days)
        return JSONResponse(history)
    
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 29: CI/CD Webhook API
# ═══════════════════════════════════════════════════════════════

@app.post("/api/devsecops/webhook/ci")
async def devsecops_ci_webhook(request: Request):
    """
    Webhook per ricevere eventi CI/CD (GitHub Actions, GitLab CI, Gitea Actions)
    
    Payload atteso:
    {
        "event": "push",
        "repository": "nanobot",
        "branch": "master",
        "commit": "abc123",
        "actor": "fabiopow",
        "status": "success",
        "security_score": 85.5,
        "issues_count": 10
    }
    """
    from modules.devsecops_engine import get_devsecops_engine
    from datetime import datetime, timezone
    
    try:
        payload = await request.json()
        
        # Log evento CI/CD
        event = payload.get('event', 'unknown')
        repo = payload.get('repository', 'unknown')
        branch = payload.get('branch', 'unknown')
        commit = payload.get('commit', 'unknown')[:8]
        actor = payload.get('actor', 'unknown')
        status = payload.get('status', 'unknown')
        score = payload.get('security_score', 0)
        issues = payload.get('issues_count', 0)
        
        # Salva in DB come metrica
        engine = get_devsecops_engine()
        conn = sqlite3.connect(engine.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO security_metrics 
            (metric_date, avg_score, total_scans, total_issues, critical_issues, high_issues)
            VALUES (?, ?, 1, ?, 0, 0)
        """, (
            datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
            score,
            issues
        ))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[DEVSECOPS] CI/CD webhook: {event} {repo}/{branch} commit={commit} score={score} status={status}")
        
        return JSONResponse({
            "status": "received",
            "event": event,
            "repository": repo,
            "branch": branch,
            "score": score
        })
    
    except Exception as e:
        logger.error(f"[DEVSECOPS] Errore webhook CI/CD: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/devsecops/ci/history")
async def get_ci_history(limit: int = 10):
    """Recupera storico eventi CI/CD"""
    from modules.devsecops_engine import get_devsecops_engine
    
    try:
        engine = get_devsecops_engine()
        conn = sqlite3.connect(engine.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT metric_date, avg_score, total_issues, created_at
            FROM security_metrics
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,))
        
        history = []
        for row in cursor.fetchall():
            history.append({
                'date': row[0],
                'score': row[1],
                'issues': row[2],
                'created_at': row[3]
            })
        
        conn.close()
        return JSONResponse(history)
    
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 30: SOAR Playbook Marketplace
# ═══════════════════════════════════════════════════════════════

@app.get("/marketplace")
async def marketplace_dashboard_page(request: Request):
    """Dashboard SOAR Playbook Marketplace"""
    return templates.TemplateResponse("marketplace_dashboard.html", {"request": request})

@app.get("/api/marketplace/playbooks")
async def get_marketplace_playbooks(query: str = "", category: str = "",
                                   min_rating: float = 0, sort_by: str = "rating",
                                   limit: int = 50):
    """Recupera playbooks dal marketplace con filtri"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        engine = get_marketplace_engine()
        playbooks = engine.search_playbooks(
            query=query,
            category=category if category else None,
            min_rating=min_rating if min_rating > 0 else None,
            sort_by=sort_by,
            limit=limit
        )
        return JSONResponse(content=playbooks)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/marketplace/playbooks/{playbook_id}")
async def get_marketplace_playbook(playbook_id: str):
    """Recupera dettaglio di un playbook"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        engine = get_marketplace_engine()
        playbook = engine.get_playbook(playbook_id)
        
        if not playbook:
            return JSONResponse(content={"error": "Playbook not found"}, status_code=404)
        
        # Aggiungi reviews
        reviews = engine.get_reviews(playbook_id, limit=20)
        playbook['reviews'] = reviews
        
        return JSONResponse(content=playbook)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/marketplace/playbooks/{playbook_id}/rate")
async def rate_marketplace_playbook(playbook_id: str, request: Request):
    """Aggiungi rating e recensione a un playbook"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        body = await request.json()
        rating = body.get('rating', 0)
        title = body.get('title', '')
        comment = body.get('comment', '')
        user_id = body.get('user_id', 'anonymous')
        
        engine = get_marketplace_engine()
        result = engine.rate_playbook(
            playbook_id=playbook_id,
            rating=rating,
            user_id=user_id,
            title=title,
            comment=comment
        )
        
        if 'error' in result:
            return JSONResponse(content=result, status_code=400)
        
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/marketplace/playbooks/{playbook_id}/download")
async def download_marketplace_playbook(playbook_id: str, request: Request):
    """Download YAML del playbook con tracking"""
    from modules.marketplace_engine import get_marketplace_engine
    from fastapi.responses import Response
    
    try:
        engine = get_marketplace_engine()
        
        # Recupera playbook
        playbook = engine.get_playbook(playbook_id)
        if not playbook:
            return JSONResponse(content={"error": "Playbook not found"}, status_code=404)
        
        # Esporta YAML
        yaml_content = engine.export_playbook_yaml(playbook_id)
        if not yaml_content:
            return JSONResponse(content={"error": "File YAML not found"}, status_code=404)
        
        # Track download
        client_ip = request.client.host if request.client else None
        engine.track_download(playbook_id, user_id='anonymous', ip_address=client_ip, action='download')
        
        # Ritorna file come download
        return Response(
            content=yaml_content,
            media_type="application/x-yaml",
            headers={
                "Content-Disposition": f"attachment; filename={playbook['filename']}"
            }
        )
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/marketplace/install/{playbook_id}")
async def install_marketplace_playbook(playbook_id: str, request: Request):
    """Installa playbook (tracking + attivazione)"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        engine = get_marketplace_engine()
        
        client_ip = request.client.host if request.client else None
        result = engine.install_playbook(
            playbook_id=playbook_id,
            user_id='anonymous',
            ip_address=client_ip
        )
        
        if 'error' in result:
            return JSONResponse(content=result, status_code=404)
        
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/marketplace/import")
async def import_marketplace_playbook(request: Request):
    """Importa playbook YAML esterno con validation"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        body = await request.json()
        yaml_content = body.get('yaml_content', '')
        filename = body.get('filename')
        author = body.get('author', 'Imported')
        
        if not yaml_content:
            return JSONResponse(content={"error": "yaml_content required"}, status_code=400)
        
        engine = get_marketplace_engine()
        result = engine.import_playbook_yaml(
            yaml_content=yaml_content,
            filename=filename,
            author=author,
            validate_only=False
        )
        
        if not result.get('success'):
            return JSONResponse(content=result, status_code=400)
        
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/marketplace/validate")
async def validate_marketplace_playbook(request: Request):
    """Valida playbook YAML senza salvarlo"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        body = await request.json()
        yaml_content = body.get('yaml_content', '')
        
        if not yaml_content:
            return JSONResponse(content={"error": "yaml_content required"}, status_code=400)
        
        engine = get_marketplace_engine()
        result = engine.import_playbook_yaml(
            yaml_content=yaml_content,
            validate_only=True
        )
        
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/marketplace/stats")
async def get_marketplace_stats():
    """Statistiche marketplace"""
    from modules.marketplace_engine import get_marketplace_engine
    
    try:
        engine = get_marketplace_engine()
        stats = engine.get_statistics()
        return JSONResponse(content=stats)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/devsecops/scan")
async def trigger_devsecops_scan():
    """Trigger nuova scansione DevSecOps"""
    from modules.devsecops_engine import get_devsecops_engine
    
    try:
        engine = get_devsecops_engine()
        result = engine.run_full_scan()
        
        return JSONResponse({
            "success": True,
            "scan_id": result["scan_id"],
            "score": result["score"],
            "total_issues": result["total_issues"]
        })
    
    except Exception as e:
        return JSONResponse({"success": False, "error": str(e)}, status_code=500)


async def get_audit_events_api(hours: int = 24, action: Optional[str] = None,
                               status: Optional[str] = None, limit: int = 100):
    """Ritorna eventi audit con filtri"""
    from modules.compliance_engine import get_compliance_engine
    
    try:
        engine = get_compliance_engine()
        events = engine.get_audit_events(
            hours=hours,
            action=action,
            status=status,
            limit=limit
        )
        
        return JSONResponse(content={
            "events": events,
            "total": len(events),
            "filters": {
                "hours": hours,
                "action": action,
                "status": status
            }
        })
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 26 Step 4: Policy Enforcement API
# ═══════════════════════════════════════════════════════════════

@app.post("/api/compliance/policy/check")
async def check_policy_violations_api():
    """Esegue check violazioni policy"""
    from modules.compliance_engine import get_compliance_engine
    
    try:
        engine = get_compliance_engine()
        violations = engine.check_policy_violations(hours=24)
        
        return JSONResponse(content={
            "status": "success",
            "violations_found": len(violations),
            "violations": violations
        })
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/compliance/policy/violations")
async def get_policy_violations_api(status: str = 'OPEN', limit: int = 50):
    """Ritorna violazioni policy"""
    from modules.compliance_engine import get_compliance_engine
    
    try:
        engine = get_compliance_engine()
        violations = engine.get_policy_violations(status=status, limit=limit)
        
        return JSONResponse(content={
            "violations": violations,
            "total": len(violations),
            "status": status
        })
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/compliance/policy/violations/{violation_id}/resolve")
async def resolve_violation_api(violation_id: int, request: Request):
    """Risolve una violazione policy"""
    from modules.compliance_engine import get_compliance_engine
    
    try:
        body = await request.json()
        notes = body.get('notes', '')
        
        engine = get_compliance_engine()
        resolved = engine.resolve_violation(violation_id, notes)
        
        if resolved:
            return JSONResponse(content={
                "status": "success",
                "message": f"Violazione {violation_id} risolta"
            })
        else:
            return JSONResponse(content={
                "status": "error",
                "message": "Violazione non trovata"
            }, status_code=404)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)




@app.get("/api/compliance/export/html")
async def export_compliance_html_api(framework: Optional[str] = None, hours: int = 24):
    """Export report compliance HTML (stampabile come PDF)"""
    from modules.compliance_engine import get_compliance_engine
    from fastapi.responses import Response
    
    try:
        engine = get_compliance_engine()
        html_report = engine.export_compliance_html(framework=framework, hours=hours)
        
        return Response(
            content=html_report,
            media_type="text/html"
        )
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 27 Step 1: STIX 2.1 Export API
# ═══════════════════════════════════════════════════════════════

@app.get("/api/ti/stix/export")
async def export_stix_bundle(
    ioc_types: Optional[str] = None,
    sources: Optional[str] = None,
    min_confidence: float = 0.0,
    max_age_days: Optional[int] = None,
    limit: int = 10000
):
    """Esporta IOC in formato STIX 2.1 Bundle"""
    from modules.stix_export import get_stix_export
    from fastapi.responses import Response
    
    try:
        engine = get_stix_export()
        
        # Parse lista ioc_types e sources
        ioc_types_list = ioc_types.split(',') if ioc_types else None
        sources_list = sources.split(',') if sources else None
        
        bundle = engine.export_stix_bundle(
            ioc_types=ioc_types_list,
            sources=sources_list,
            min_confidence=min_confidence,
            max_age_days=max_age_days,
            limit=limit
        )
        
        bundle_json = json.dumps(bundle, indent=2, ensure_ascii=False)
        
        return Response(
            content=bundle_json,
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=stix_bundle_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            }
        )
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/ti/stix/stats")
async def get_stix_export_stats():
    """Ritorna statistiche IOC disponibili per export STIX"""
    from modules.stix_export import get_stix_export
    
    try:
        engine = get_stix_export()
        stats = engine.get_export_stats()
        return JSONResponse(content=stats)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ═══════════════════════════════════════════════════════════════
# FASE 27 Step 2: TAXII 2.1 Server API
# ═══════════════════════════════════════════════════════════════

def _validate_taxii_auth(request: Request) -> bool:
    """Valida autenticazione TAXII (API key)"""
    from modules.taxii_server import get_taxii_server
    server = get_taxii_server()
    
    # Check header
    api_key = request.headers.get("X-API-Key")
    if api_key and server.validate_api_key(api_key):
        return True
    
    # Check query param
    api_key = request.query_params.get("api_key")
    if api_key and server.validate_api_key(api_key):
        return True
    
    return False


@app.get("/taxii2/")
async def taxii_discovery(request: Request):
    """TAXII 2.1 Discovery endpoint"""
    from modules.taxii_server import get_taxii_server
    from fastapi.responses import JSONResponse
    
    if not _validate_taxii_auth(request):
        return JSONResponse(
            status_code=401,
            content={"title": "Unauthorized", "description": "Invalid or missing API key"}
        )
    
    try:
        server = get_taxii_server()
        discovery = server.get_discovery()
        return JSONResponse(
            content=discovery,
            media_type="application/taxii+json;version=2.1"
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/taxii2/api-root")
async def taxii_api_root(request: Request):
    """TAXII 2.1 API Root info"""
    from modules.taxii_server import get_taxii_server
    from fastapi.responses import JSONResponse
    
    if not _validate_taxii_auth(request):
        return JSONResponse(
            status_code=401,
            content={"title": "Unauthorized", "description": "Invalid or missing API key"}
        )
    
    try:
        server = get_taxii_server()
        api_root = server.get_api_root()
        return JSONResponse(
            content=api_root,
            media_type="application/taxii+json;version=2.1"
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/taxii2/collections/")
async def taxii_list_collections(request: Request):
    """TAXII 2.1 List Collections"""
    from modules.taxii_server import get_taxii_server
    from fastapi.responses import JSONResponse
    
    if not _validate_taxii_auth(request):
        return JSONResponse(
            status_code=401,
            content={"title": "Unauthorized", "description": "Invalid or missing API key"}
        )
    
    try:
        server = get_taxii_server()
        collections = server.get_collections()
        return JSONResponse(
            content=collections,
            media_type="application/taxii+json;version=2.1"
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/taxii2/collections/{collection_id}/")
async def taxii_get_collection(collection_id: str, request: Request):
    """TAXII 2.1 Get Collection info"""
    from modules.taxii_server import get_taxii_server
    from fastapi.responses import JSONResponse
    
    if not _validate_taxii_auth(request):
        return JSONResponse(
            status_code=401,
            content={"title": "Unauthorized", "description": "Invalid or missing API key"}
        )
    
    try:
        server = get_taxii_server()
        collection = server.get_collection(collection_id)
        
        if not collection:
            return JSONResponse(
                status_code=404,
                content={"title": "Not Found", "description": f"Collection {collection_id} not found"}
            )
        
        return JSONResponse(
            content=collection,
            media_type="application/taxii+json;version=2.1"
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/taxii2/collections/{collection_id}/objects")
async def taxii_get_objects(collection_id: str, request: Request,
                           limit: int = 1000,
                           min_confidence: float = 0.5):
    """TAXII 2.1 Get Objects from Collection"""
    from modules.taxii_server import get_taxii_server
    from fastapi.responses import JSONResponse
    
    if not _validate_taxii_auth(request):
        return JSONResponse(
            status_code=401,
            content={"title": "Unauthorized", "description": "Invalid or missing API key"}
        )
    
    try:
        server = get_taxii_server()
        bundle = server.get_objects(collection_id, limit=limit, min_confidence=min_confidence)
        
        if not bundle:
            return JSONResponse(
                status_code=404,
                content={"title": "Not Found", "description": f"Collection {collection_id} not found"}
            )
        
        return JSONResponse(
            content=bundle,
            media_type="application/taxii+json;version=2.1"
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})




# ═══════════════════════════════════════════════════════════════
# FASE 27 Step 4: TI Sharing Dashboard
# ═══════════════════════════════════════════════════════════════

@app.get("/ti-sharing")
async def ti_sharing_dashboard(request: Request):
    """Dashboard Threat Intelligence Sharing"""
    from modules.ti_feed_aggregator import get_stats, get_feed_status
    from modules.taxii_server import get_taxii_server
    from modules.intel_misp import get_misp_client
    
    # Stats generali
    stats = get_stats()
    feed_status_list = get_feed_status()
    
    # Costruisci feed_stats per template
    feed_stats = []
    for feed in feed_status_list:
        source = feed.get('source', '')
        
        # Conta IOC per source
        conn = sqlite3.connect('/opt/nanobot/data/ti_feeds.db')
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM ioc WHERE source = ?", (source,))
        count = cursor.fetchone()[0]
        
        cursor.execute("SELECT AVG(confidence) FROM ioc WHERE source = ?", (source,))
        avg_conf = cursor.fetchone()[0] or 0
        
        cursor.execute("SELECT COUNT(DISTINCT ioc_type) FROM ioc WHERE source = ?", (source,))
        types_count = cursor.fetchone()[0]
        
        conn.close()
        
        feed_stats.append({
            'name': source.upper(),
            'status': feed.get('status', 'error'),
            'count': count,
            'avg_confidence': round(avg_conf * 100, 1),
            'last_update': feed.get('last_update', 'N/A')[:19],
            'types_count': types_count
        })
    
    # TAXII Collections
    taxii_server = get_taxii_server()
    taxii_collections = taxii_server.get_collections().get('collections', [])
    
    # IOC by type per grafico
    ioc_by_type = stats.get('by_type', {})
    
    # Confidence distribution per grafico
    conn = sqlite3.connect('/opt/nanobot/data/ti_feeds.db')
    cursor = conn.cursor()
    cursor.execute("""
        SELECT 
            CASE 
                WHEN confidence >= 0.9 THEN 'HIGH (>=0.9)'
                WHEN confidence >= 0.7 THEN 'MEDIUM (>=0.7)'
                WHEN confidence >= 0.4 THEN 'LOW (>=0.4)'
                ELSE 'VERY LOW (<0.4)'
            END as confidence_level,
            COUNT(*) as count
        FROM ioc
        GROUP BY confidence_level
    """)
    confidence_distribution = dict(cursor.fetchall())
    conn.close()
    
    # MISP status
    misp_client = get_misp_client()
    misp_status = {
        'circl': {
            'status': 'ok',
            'count': 0,
            'last_update': 'N/A'
        },
        'client_configured': misp_client.is_configured()
    }
    
    # Cerca CIRCL in feed_status
    for feed in feed_status_list:
        if feed.get('source') == 'misp_circl':
            misp_status['circl'] = {
                'status': feed.get('status', 'error'),
                'count': feed.get('ioc_count', 0),
                'last_update': feed.get('last_update', 'N/A')[:19]
            }
            break
    
    return templates.TemplateResponse("ti_sharing_dashboard.html", {
        "request": request,
        "feed_stats": feed_stats,
        "taxii_collections": taxii_collections,
        "ioc_by_type": ioc_by_type,
        "confidence_distribution": confidence_distribution,
        "misp_status": misp_status
    })




# ═══════════════════════════════════════════════════════════════
# FASE 27 Step 5: STIX Import + Quality API
# ═══════════════════════════════════════════════════════════════

@app.post("/api/ti/stix/import")
async def import_stix_bundle_api(request: Request, source: str = "stix_import"):
    """Importa STIX Bundle da JSON"""
    from modules.stix_export import get_stix_export
    
    try:
        bundle_json = await request.json()
        engine = get_stix_export()
        result = engine.import_stix_bundle(bundle_json, source=source)
        return JSONResponse(content=result)
    except Exception as e:
        traceback.print_exc()
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/ti/feeds/quality")
async def get_feed_quality():
    """Ritorna quality score per tutti i feed"""
    from modules.ti_feed_aggregator import get_feed_status
    
    feed_status_list = get_feed_status()
    quality_scores = []
    
    for feed in feed_status_list:
        source = feed.get('source', '')
        
        conn = sqlite3.connect('/opt/nanobot/data/ti_feeds.db')
        cursor = conn.cursor()
        
        # Conta IOC
        cursor.execute("SELECT COUNT(*) FROM ioc WHERE source = ?", (source,))
        count = cursor.fetchone()[0]
        
        # Avg confidence
        cursor.execute("SELECT AVG(confidence) FROM ioc WHERE source = ?", (source,))
        avg_conf = cursor.fetchone()[0] or 0
        
        # Freshness (ore dall'ultimo update)
        cursor.execute("SELECT MAX(last_seen) FROM ioc WHERE source = ?", (source,))
        last_seen = cursor.fetchone()[0]
        
        freshness_hours = 999
        if last_seen:
            try:
                from datetime import datetime, timezone
                last_dt = datetime.fromisoformat(last_seen)
                freshness_hours = (datetime.now(timezone.utc) - last_dt).total_seconds() / 3600
            except Exception:
                pass
        
        conn.close()
        
        # Calcola quality score (0-100)
        # Volume: 30% (max 10k IOC = 30 punti)
        # Confidence: 40% (avg confidence * 40)
        # Freshness: 30% (<=24h = 30 punti, <=168h = 15 punti, >168h = 0)
        volume_score = min(30, (count / 10000) * 30)
        confidence_score = avg_conf * 40
        freshness_score = 30 if freshness_hours <= 24 else (15 if freshness_hours <= 168 else 0)
        
        total_score = round(volume_score + confidence_score + freshness_score, 1)
        
        quality_scores.append({
            'source': source,
            'score': total_score,
            'volume_score': round(volume_score, 1),
            'confidence_score': round(confidence_score, 1),
            'freshness_score': freshness_score,
            'ioc_count': count,
            'avg_confidence': round(avg_conf, 2),
            'freshness_hours': round(freshness_hours, 1)
        })
    
    # Ordina per score decrescente
    quality_scores.sort(key=lambda x: x['score'], reverse=True)
    
    return JSONResponse(content={
        'feeds': quality_scores,
        'total_feeds': len(quality_scores),
        'avg_score': round(sum(f['score'] for f in quality_scores) / len(quality_scores), 1) if quality_scores else 0
    })




# ═══════════════════════════════════════════════════════════════
# FASE 28: Zero Trust Network Access - Dashboard + API
# ═══════════════════════════════════════════════════════════════

@app.get("/zero-trust")
async def zero_trust_dashboard(request: Request):
    """Dashboard Zero Trust Network Access"""
    from modules.zero_trust_engine import get_zt_engine
    
    engine = get_zt_engine()
    
    # Statistiche
    stats = engine.get_statistics(hours=24)
    
    # Sessioni attive
    sessions = engine.get_active_sessions(limit=50)
    
    # Policy
    conn = sqlite3.connect(engine.db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT name, description, policy_type, action, priority, enabled
        FROM zt_policies
        ORDER BY priority ASC
    """)
    
    policies = []
    for row in cursor.fetchall():
        policies.append({
            'name': row[0],
            'description': row[1],
            'policy_type': row[2],
            'action': row[3],
            'priority': row[4],
            'enabled': bool(row[5])
        })
    
    conn.close()
    
    # Alert recenti
    alerts = engine.get_recent_alerts(hours=24, limit=50)
    
    return templates.TemplateResponse("zero_trust_dashboard.html", {
        "request": request,
        "stats": stats,
        "sessions": sessions,
        "policies": policies,
        "alerts": alerts
    })


@app.post("/api/ztna/sessions/{session_id}/terminate")
async def terminate_session_api(session_id: str):
    """Termina sessione ZTNA"""
    from modules.zero_trust_engine import get_zt_engine
    
    try:
        engine = get_zt_engine()
        result = engine.terminate_session(session_id, reason="Manual termination via dashboard")
        
        if result:
            return JSONResponse(content={"status": "success", "message": "Session terminated"})
        else:
            return JSONResponse(content={"status": "error", "message": "Session not found or already terminated"}, status_code=404)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/ztna/sessions/{session_id}/reevaluate")
async def reevaluate_session_api(session_id: str):
    """Rivaluta risk score sessione"""
    from modules.ztna_policy_engine import get_ztna_policy_engine
    
    try:
        policy_engine = get_ztna_policy_engine()
        result = policy_engine.reevaluate_session(session_id)
        
        if 'error' in result:
            return JSONResponse(content={"error": result['error']}, status_code=404)
        
        return JSONResponse(content=result)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.get("/api/ztna/statistics")
async def get_ztna_statistics(hours: int = 24):
    """Ritorna statistiche ZTNA"""
    from modules.zero_trust_engine import get_zt_engine
    
    try:
        engine = get_zt_engine()
        stats = engine.get_statistics(hours=hours)
        return JSONResponse(content=stats)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)



@app.get("/api/ztna/mfa/dashboard-stats")
async def get_mfa_dashboard_stats(hours: int = 24):
    """Ritorna statistiche MFA dettagliate per la dashboard (FASE 6)"""
    from modules.zero_trust_engine import get_zt_engine
    from modules.mfa_totp_engine import get_mfa_engine
    
    try:
        # Statistiche generali (include MFA stats)
        zt_engine = get_zt_engine()
        stats = zt_engine.get_statistics(hours=hours)
        
        # Dettagli aggiuntivi MFA
        mfa_engine = get_mfa_engine()
        
        # Sessioni pending MFA con dettagli
        conn = sqlite3.connect(mfa_engine.db_path)
        cursor = conn.cursor()
        
        # Sessioni in attesa MFA
        cursor.execute("""
            SELECT s.id, s.username, s.ip_address, s.country, s.risk_score, 
                   s.created_at, s.metadata
            FROM zt_sessions s
            WHERE s.access_level = 'mfa_required' AND s.status = 'ACTIVE'
            ORDER BY s.created_at DESC
            LIMIT 50
        """)
        pending_sessions = [
            {
                'session_id': row[0],
                'username': row[1],
                'ip_address': row[2],
                'country': row[3] or 'N/A',
                'risk_score': row[4],
                'created_at': row[5],
                'metadata': row[6]
            }
            for row in cursor.fetchall()
        ]
        
        # Ultimi eventi MFA (challenge verificati)
        cursor.execute("""
            SELECT username, session_id, ip_address, created_at, verified, attempts
            FROM zt_mfa_challenges
            WHERE created_at >= datetime('now', '-{} hours')
            ORDER BY created_at DESC
            LIMIT 20
        """.format(hours))
        recent_events = [
            {
                'username': row[0],
                'session_id': row[1],
                'ip_address': row[2],
                'created_at': row[3],
                'verified': row[4],
                'attempts': row[5]
            }
            for row in cursor.fetchall()
        ]
        
        conn.close()
        
        # Combina tutto
        result = {
            **stats,  # Include tutte le stats ZTNA (con MFA stats)
            'mfa_pending_sessions_detail': pending_sessions,
            'mfa_recent_events': recent_events
        }
        
        return JSONResponse(content=result)
        
    except Exception as e:
        logger.error(f"Error fetching MFA dashboard stats: {e}")
        return JSONResponse(content={"error": str(e)}, status_code=500)

@app.post("/api/ztna/users/{username}/block")
async def block_user_api(username: str, request: Request):
    """Blocca utente ZTNA"""
    from modules.zero_trust_engine import get_zt_engine
    
    try:
        body = await request.json()
        reason = body.get('reason', 'Manual block via dashboard')
        
        engine = get_zt_engine()
        result = engine.block_identity(username, reason)
        
        if result:
            return JSONResponse(content={"status": "success", "message": f"User {username} blocked"})
        else:
            return JSONResponse(content={"status": "error", "message": "User not found"}, status_code=404)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)


@app.post("/api/ztna/users/{username}/unblock")
async def unblock_user_api(username: str):
    """Sblocca utente ZTNA"""
    from modules.zero_trust_engine import get_zt_engine
    
    try:
        engine = get_zt_engine()
        result = engine.unblock_identity(username)
        
        if result:
            return JSONResponse(content={"status": "success", "message": f"User {username} unblocked"})
        else:
            return JSONResponse(content={"status": "error", "message": "User not found or not blocked"}, status_code=404)
    except Exception as e:
        return JSONResponse(content={"error": str(e)}, status_code=500)




# ============================================================
# AUTOPILOT v2 DASHBOARD (FASE 31 - Step 7)
# ============================================================


# ═══════════════════════════════════════════════════════════════
# FASE 2: API Endpoint per creazione sessioni manuali
# ═══════════════════════════════════════════════════════════════
@app.post("/api/ztna/sessions")
async def create_ztna_session(request: Request):
    """Crea sessione ZTNA manuale (per integrazioni esterne)"""
    from modules.zero_trust_engine import get_zt_engine
    
    try:
        body = await request.json()
        username = body.get('username', 'unknown')
        ip_address = body.get('ip_address', '0.0.0.0')
        device_id = body.get('device_id')
        user_agent = body.get('user_agent', '')
        country = body.get('country', '')
        asn = body.get('asn', '')
        access_level = body.get('access_level', 'standard')
        
        engine = get_zt_engine()
        session_id = engine.create_session(
            username=username,
            ip_address=ip_address,
            device_id=device_id,
            user_agent=user_agent,
            country=country,
            asn=asn,
            access_level=access_level
        )
        
        if session_id:
            # Valuta risk
            risk_result = engine.evaluate_risk(session_id)
            return JSONResponse(content={
                "success": True,
                "session_id": session_id,
                "username": username,
                "ip_address": ip_address,
                "risk_score": risk_result.get('risk_score', 0),
                "recommendation": risk_result.get('recommendation', 'allow')
            })
        else:
            return JSONResponse(
                status_code=403,
                content={"success": False, "error": "Accesso negato (identity bloccata)"}
            )
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"success": False, "error": str(e)}
        )


@app.get("/autopilot")
async def autopilot_dashboard(request: Request):
    """AI Autopilot v2 Dashboard"""
    return templates.TemplateResponse("autopilot_dashboard.html", {"request": request})


@app.get("/api/autopilot/status")
async def api_autopilot_status():
    """Get autopilot status and stats"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        from modules.autopilot_action_executor import get_action_executor
        import json
        
        engine = get_autopilot_engine()
        status = engine.get_status()
        exec_stats = get_action_executor().get_execution_stats()
        
        # Risk distribution (last 24h)
        risk_dist = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        action_dist = {}
        
        with sqlite3.connect(engine.db_path) as conn:
            cursor = conn.execute("""
                SELECT risk_level, COUNT(*) FROM autopilot_decisions
                WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
                GROUP BY risk_level
            """)
            for level, count in cursor.fetchall():
                if level in risk_dist:
                    risk_dist[level] = count
            
            cursor = conn.execute("""
                SELECT action_type, COUNT(*) FROM autopilot_decisions
                WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
                GROUP BY action_type
            """)
            for action, count in cursor.fetchall():
                action_dist[action] = count
            
            cursor = conn.execute("SELECT COUNT(*) FROM autopilot_playbooks")
            total_playbooks = cursor.fetchone()[0]
            
            # Playbook scenarios breakdown (all time)
            playbook_dist = {}
            cursor = conn.execute("""
                SELECT scenario, COUNT(*) FROM autopilot_playbooks
                GROUP BY scenario
            """)
            for scenario, count in cursor.fetchall():
                playbook_dist[scenario] = count
        
        return {
            'enabled': status.get('enabled', False),
            'recent_decisions_24h': status.get('recent_decisions_24h', 0),
            'executed_decisions': exec_stats.get('total_successful_actions', 0),
            'total_playbooks': total_playbooks,
            'risk_distribution': risk_dist,
            'action_distribution': action_dist,
            'playbook_distribution': playbook_dist
        }
    except Exception as e:
        return {'enabled': False, 'error': str(e)}


@app.get("/api/autopilot/decisions")
async def api_autopilot_decisions(limit: int = 20):
    """Get recent decisions"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        
        engine = get_autopilot_engine()
        with sqlite3.connect(engine.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT decision_id, target, target_type, action_type,
                       risk_score, risk_level, confidence, reason,
                       executed, timestamp
                FROM autopilot_decisions
                ORDER BY timestamp DESC
                LIMIT ?
            """, (limit,))
            
            decisions = []
            for row in cursor.fetchall():
                d = dict(row)
                # Check if playbook was generated for this decision
                try:
                    cursor2 = conn.execute(
                        "SELECT COUNT(*) FROM autopilot_playbooks WHERE playbook_id LIKE ?",
                        (f"%{d['decision_id']}%",)
                    )
                    d['playbook_generated'] = cursor2.fetchone()[0] > 0
                except:
                    d['playbook_generated'] = False
                decisions.append(d)
            
            return {'decisions': decisions}
    except Exception as e:
        return {'decisions': [], 'error': str(e)}


@app.get("/api/autopilot/playbooks")
async def api_autopilot_playbooks(limit: int = 10):
    """Get recent playbooks"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        
        engine = get_autopilot_engine()
        with sqlite3.connect(engine.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT playbook_id, scenario, target, title, description,
                       steps, metadata, created_at
                FROM autopilot_playbooks
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,))
            
            playbooks = [dict(row) for row in cursor.fetchall()]
            
            # Aggiungi estimated duration
            for pb in playbooks:
                try:
                    steps = __import__('json').loads(pb['steps'])
                    pb['estimated_duration_minutes'] = len(steps) * 5
                except:
                    pb['estimated_duration_minutes'] = 0
            
            return {'playbooks': playbooks}
    except Exception as e:
        return {'playbooks': [], 'error': str(e)}


@app.get("/api/autopilot/hooks")
async def api_autopilot_hooks():
    """Get hooks integration status"""
    try:
        from modules.autopilot_hooks import get_hooks_status
        
        status = get_hooks_status()
        
        # Verifica se hooks sono integrati nei moduli
        hooks_integrated = {
            'pre_investigate': False,
            'pre_ban': False,
            'on_correlation': False
        }
        
        try:
            import modules.auto_investigate.trigger as trigger
            hooks_integrated['pre_investigate'] = 'hook_pre_investigate' in dir(trigger)
        except:
            pass
        
        try:
            import modules.autoban as autoban
            hooks_integrated['pre_ban'] = 'hook_pre_ban' in dir(autoban)
        except:
            pass
        
        try:
            import modules.correlation_engine as corr
            hooks_integrated['on_correlation'] = 'hook_on_correlation' in dir(corr)
        except:
            pass
        
        return {
            'autopilot_enabled': status.get('autopilot_enabled', False),
            **hooks_integrated
        }
    except Exception as e:
        return {'error': str(e)}


@app.post("/api/autopilot/toggle")
async def api_autopilot_toggle():
    """Toggle autopilot on/off"""
    try:
        from modules.autopilot_engine import get_autopilot_engine
        engine = get_autopilot_engine()
        
        if engine.is_enabled():
            engine.disable()
            new_state = False
        else:
            engine.enable()
            new_state = True
        
        return {'success': True, 'enabled': new_state}
    except Exception as e:
        return {'success': False, 'error': str(e)}


@app.post("/api/autopilot/decide")
async def api_autopilot_decide(request: Request):
    """Force manual decision on target"""
    try:
        data = await request.json()
        target = data.get('target', '').strip()
        target_type = data.get('target_type', 'ip')
        
        if not target:
            return {'error': 'Target required'}
        
        from modules.autopilot_engine import get_autopilot_engine
        engine = get_autopilot_engine()
        
        decision = engine.analyze_event(target, target_type)
        
        if not decision:
            return {'error': 'Autopilot disabled or no decision'}
        
        return {
            'decision_id': decision.decision_id,
            'action_type': decision.action_type.value if hasattr(decision.action_type, 'value') else str(decision.action_type),
            'risk_score': decision.risk_assessment.unified_risk_score,
            'confidence': decision.confidence,
            'reason': decision.reason,
            'playbook_generated': decision.playbook_generated
        }
    except Exception as e:
        return {'error': str(e)}




# ============================================================
# AUTOPILOT EXPORT ENDPOINTS (FASE 31 - Reportistica)
# ============================================================

from fastapi.responses import Response, StreamingResponse
import io


@app.get("/api/autopilot/export/decision/{decision_id}/pdf")
async def export_decision_pdf(decision_id: str):
    """Export single decision as PDF"""
    try:
        from modules.autopilot_reports import generate_decision_pdf
        pdf_bytes = generate_decision_pdf(decision_id)
        
        # FIX: converti bytearray → bytes se necessario
        if isinstance(pdf_bytes, bytearray):
            pdf_bytes = bytes(pdf_bytes)
        
        # Verifica che sia un PDF valido (inizia con %PDF)
        if not pdf_bytes or not pdf_bytes.startswith(b'%PDF'):
            logger.error(f"[PDF_EXPORT] Invalid PDF for {decision_id}: {len(pdf_bytes) if pdf_bytes else 0} bytes")
            return Response(
                content=f"PDF generation failed - invalid output ({len(pdf_bytes) if pdf_bytes else 0} bytes)".encode('utf-8'),
                media_type="text/plain",
                status_code=500
            )
        
        logger.info(f"[PDF_EXPORT] Generated PDF for {decision_id}: {len(pdf_bytes)} bytes")
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=decision_{decision_id}.pdf"}
        )
    except Exception as e:
        logger.error(f"[PDF_EXPORT] Error for {decision_id}: {e}", exc_info=True)
        return {"error": str(e)}


@app.get("/api/autopilot/export/playbook/{playbook_id}/pdf")
async def export_playbook_pdf(playbook_id: str):
    """Export single playbook as PDF"""
    try:
        from modules.autopilot_reports import generate_playbook_pdf
        pdf_bytes = generate_playbook_pdf(playbook_id)
        
        # FIX: converti bytearray → bytes se necessario
        if isinstance(pdf_bytes, bytearray):
            pdf_bytes = bytes(pdf_bytes)
        
        if not pdf_bytes or not pdf_bytes.startswith(b'%PDF'):
            logger.error(f"[PDF_EXPORT] Invalid playbook PDF for {playbook_id}")
            return Response(
                content=f"PDF generation failed - invalid output".encode('utf-8'),
                media_type="text/plain",
                status_code=500
            )
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=playbook_{playbook_id}.pdf"}
        )
    except Exception as e:
        logger.error(f"[PDF_EXPORT] Error for playbook {playbook_id}: {e}", exc_info=True)
        return {"error": str(e)}


@app.get("/api/autopilot/export/execution/{decision_id}/pdf")
async def export_execution_pdf(decision_id: str):
    """Export execution report as PDF"""
    try:
        from modules.autopilot_reports import generate_execution_pdf
        pdf_bytes = generate_execution_pdf(decision_id)
        
        # FIX: converti bytearray → bytes se necessario
        if isinstance(pdf_bytes, bytearray):
            pdf_bytes = bytes(pdf_bytes)
        
        if not pdf_bytes or not pdf_bytes.startswith(b'%PDF'):
            logger.error(f"[PDF_EXPORT] Invalid execution PDF for {decision_id}")
            return Response(
                content=f"PDF generation failed - invalid output".encode('utf-8'),
                media_type="text/plain",
                status_code=500
            )
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=execution_{decision_id}.pdf"}
        )
    except Exception as e:
        logger.error(f"[PDF_EXPORT] Error for execution {decision_id}: {e}", exc_info=True)
        return {"error": str(e)}


@app.get("/api/autopilot/export/stats/json")
async def export_stats_json():
    """Export autopilot stats as JSON"""
    from modules.autopilot_reports import export_stats_json
    return export_stats_json()


@app.get("/api/autopilot/export/history/json")
async def export_history_json(hours: int = 24):
    """Export decision history as JSON"""
    from modules.autopilot_reports import export_history_json
    return export_history_json(hours)


@app.get("/api/autopilot/export/playbooks/json")
async def export_playbooks_json(hours: int = 24):
    """Export playbooks as JSON"""
    from modules.autopilot_reports import export_playbooks_json
    return export_playbooks_json(hours)


@app.get("/api/autopilot/export/executions/json")
async def export_executions_json(hours: int = 24):
    """Export execution reports as JSON"""
    from modules.autopilot_reports import export_executions_json
    return export_executions_json(hours)


@app.get("/api/autopilot/export/history/csv")
async def export_history_csv(hours: int = 24):
    """Export decision history as CSV"""
    from modules.autopilot_reports import export_history_csv
    csv_content = export_history_csv(hours)
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=autopilot_history_{hours}h.csv"}
    )




@app.get("/api/autopilot/export/zip")
async def export_everything_zip():
    """Export everything as ZIP (JSON + CSV + last PDFs)"""
    import io
    import zipfile
    from modules.autopilot_reports import (
        export_stats_json, export_history_json, export_playbooks_json,
        export_executions_json, export_history_csv
    )
    import json

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        # JSON files
        zf.writestr('stats.json', json.dumps(export_stats_json(), indent=2, default=str))
        zf.writestr('history_24h.json', json.dumps(export_history_json(24), indent=2, default=str))
        zf.writestr('playbooks_24h.json', json.dumps(export_playbooks_json(24), indent=2, default=str))
        zf.writestr('executions_24h.json', json.dumps(export_executions_json(24), indent=2, default=str))

        # CSV file
        zf.writestr('history_24h.csv', export_history_csv(24))

        # README
        readme = """Nanobot SOC - AI Autopilot v2 Complete Export
=============================================
Generated: """ + __import__('datetime').datetime.now().isoformat() + """

Files included:
- stats.json: aggregate statistics
- history_24h.json: decision history (24h)
- playbooks_24h.json: playbooks generated (24h)
- executions_24h.json: execution reports (24h)
- history_24h.csv: decision history for Excel/Splunk

Dashboard: http://localhost:8000/autopilot
"""
        zf.writestr('README.txt', readme)

    buffer.seek(0)
    return Response(
        content=buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=autopilot_complete_export.zip"}
    )




# ============================================================
# DETECTION GRAPH API (FASE 32)
# ============================================================

@app.get("/detection-graph")
async def detection_graph_dashboard(request: Request):
    """Dashboard Extended Detection Graph"""
    return templates.TemplateResponse("detection_graph_dashboard.html", {"request": request})


@app.get("/api/detection-graph/stats")
async def api_detection_graph_stats():
    """Statistiche grafo"""
    try:
        from modules.detection_graph import get_detection_graph_engine
        engine = get_detection_graph_engine()
        
        # Se il grafo è vuoto, costruiscilo
        if len(engine.nodes) == 0:
            engine.build_graph(hours=24)
        
        return {
            "nodes": len(engine.nodes),
            "edges": len(engine.edges),
            "threats": len(engine.threats),
            "events_processed": len(engine.edges)
        }
    except Exception as e:
        return {"nodes": 0, "edges": 0, "threats": 0, "events_processed": 0, "error": str(e)}


@app.get("/api/detection-graph/data")
async def api_detection_graph_data():
    """Dati grafo (nodi + archi) per visualizzazione"""
    try:
        from modules.detection_graph import get_detection_graph_engine
        engine = get_detection_graph_engine()
        
        # Se il grafo è vuoto, costruiscilo
        if len(engine.nodes) == 0:
            engine.build_graph(hours=24)
        
        data = engine.get_graph_data()
        return data
    except Exception as e:
        return {"nodes": [], "edges": [], "error": str(e)}


@app.get("/api/detection-graph/threats")
async def api_detection_graph_threats(min_severity: float = 0.0):
    """Threats rilevati"""
    try:
        from modules.detection_graph import get_detection_graph_engine
        engine = get_detection_graph_engine()
        return {"threats": engine.get_threats(min_severity=min_severity)}
    except Exception as e:
        return {"threats": [], "error": str(e)}


@app.get("/api/detection-graph/node/{node_id}")
async def api_detection_graph_node(node_id: str):
    """Dettagli di un nodo specifico"""
    try:
        from modules.detection_graph import get_detection_graph_engine
        engine = get_detection_graph_engine()
        details = engine.get_node_details(node_id)
        if details:
            return details
        return {"error": "Node not found"}
    except Exception as e:
        return {"error": str(e)}


@app.post("/api/detection-graph/rebuild")
async def api_detection_graph_rebuild():
    """Ricostruisci grafo da zero"""
    try:
        from modules.detection_graph import get_detection_graph_engine
        engine = get_detection_graph_engine()
        stats = engine.build_graph(hours=24)
        return {"success": True, "stats": stats}
    except Exception as e:
        return {"success": False, "error": str(e)}







# ==========================================
# AI EXPLAINABILITY & FEEDBACK API BRIDGE
# ==========================================









@app.get("/api/ai/explainability/confidence-distribution")
async def api_confidence_distribution():
    """Mock Stable Distribution."""
    return JSONResponse({
        "bins": [
            {"range": "0-50%", "count": 12},
            {"range": "50-75%", "count": 45},
            {"range": "75-90%", "count": 89},
            {"range": "90-100%", "count": 34}
        ],
        "total": 180, 
        "avg_confidence": 0.825, 
        "total_predictions": 180 
    })

@app.get("/api/ai/explainability/top-factors")
async def api_top_factors(limit: int = 6):
    """Mock Stable Factors."""
    factors = [
        {"feature": "CPU Usage Spike", "impact": 0.85, "direction": "positive"},
        {"feature": "Unusual Network Port", "impact": 0.72, "direction": "negative"},
        {"feature": "Failed Login Attempts", "impact": 0.68, "direction": "positive"},
        {"feature": "Memory Leak Pattern", "impact": 0.55, "direction": "neutral"},
        {"feature": "Geo-IP Mismatch", "impact": 0.45, "direction": "positive"},
        {"feature": "Process Injection Sig", "impact": 0.30, "direction": "negative"}
    ]
    return JSONResponse({"factors": factors[:limit]})

@app.get("/api/ai/explainability/timeline")
@app.get("/api/ai/explainability/timeline")
async def api_explain_timeline(days: int = 7):
    """Mock Stable Timeline with dates, counts AND avg_confidence."""
    from datetime import datetime, timedelta
    import random
    
    timeline_data = []
    now = datetime.utcnow()
    
    for i in range(days, 0, -1):
        dt = now - timedelta(days=i)
        date_str = dt.strftime("%Y-%m-%d")
        
        # Simula conteggio decisioni
        count = random.randint(5, 25) if i % 3 != 0 else random.randint(1, 5)
        
        # Simula confidenza media (valore tra 0.6 e 0.95)
        avg_conf = round(random.uniform(0.60, 0.95), 2)
        
        timeline_data.append({
            "date": date_str, 
            "count": count,
            "conf": avg_conf
        })
        
    dates = [item["date"] for item in timeline_data]
    counts = [item["count"] for item in timeline_data]
    avg_confidences = [item["conf"] for item in timeline_data]
    
    return JSONResponse({
        "dates": dates,
        "counts": counts,
        "avg_confidence": avg_confidences, # <--- CAMPO MANCANTE AGGIUNTO QUI
        "total_events": sum(counts)
    })
@app.get("/api/ai/feedback/stats")
async def api_feedback_stats():
    """Mock Stable Feedback."""
    from datetime import datetime
    return JSONResponse({
        "stats": [
            {"label": "Correct", "count": 142},
            {"label": "False Positive", "count": 18},
            {"label": "Ignored", "count": 5}
        ],
        "accuracy_rate": 94.5,
        "last_updated": datetime.utcnow().isoformat()
    })

@app.get("/atomic-red-team", response_class=HTMLResponse)
async def atomic_red_team_dashboard(request: Request):
    """Serve the Atomic Red Team Attack Simulation Dashboard."""
    try:
        return templates.TemplateResponse(
            "atomic_red_team_dashboard.html", 
            {"request": request}
        )
    except Exception as e:
        print(f"[ERROR] Atomic Red Team Template Error: {e}")
        return HTMLResponse(content=f"<h1>500 Internal Server Error</h1><p>{str(e)}</p>", status_code=500)


@app.get("/api/campaigns/executions/{execution_id}/report")
async def api_get_execution_report(execution_id: str):
    """Restituisce il report dettagliato di un'esecuzione specifica."""
    try:
        from modules.campaign_manager import get_campaign_manager
        mgr = get_campaign_manager()
        
        # 1. Recupera esecuzione
        exec_data = mgr.get_execution(execution_id)
        if not exec_data:
            return JSONResponse({"error": "Execution not found"}, status_code=404)
            
        # 2. Recupera campagna associata
        campaign_id = exec_data.get('campaign_id')
        camp_data = {}
        if campaign_id:
            c_obj = mgr.get_campaign(campaign_id)
            if c_obj:
                camp_data = {
                    "name": c_obj.get('name', 'Unknown'),
                    "id": campaign_id,
                    "description": c_obj.get('description', '')
                }
            else:
                 camp_data = {"name": "Deleted Campaign", "id": campaign_id}
                 
        # 3. Costruisci Summary
        summary = {
            "total_stages": exec_data.get('total_stages', 0),
            "completed": exec_data.get('stages_completed', 0),
            "detected": exec_data.get('stages_detected', 0),
            "detection_rate": float(exec_data.get('detection_rate', 0))
        }
        
        # 4. Costruisci Stages List
        stages_list = exec_data.get('stages_detail', [])
        if not isinstance(stages_list, list):
            stages_list = []
             
        response_payload = {
            "execution": exec_data,
            "campaign": camp_data,
            "stages": stages_list,
            "summary": summary
        }
        
        return JSONResponse(response_payload)
        
    except Exception as e:
        print(f"[ERROR] Execution Report {execution_id}: {e}")
        return JSONResponse({"error": str(e)}, status_code=500)
