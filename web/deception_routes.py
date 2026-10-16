"""
Deception Routes - API endpoints per Canary Tokens e Dashboard
"""

from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from typing import Optional, Dict
import json
import os
import sqlite3
import logging
import datetime

from modules.canary_tokens import get_canary_engine

logger = logging.getLogger("nanobot")

router = APIRouter()
templates = Jinja2Templates(directory="web/templates")


# ============================================================
# MODELS
# ============================================================

class GenerateTokenRequest(BaseModel):
    type: str  # 'aws', 'ssh', 'jwt', 'env'
    metadata: Optional[Dict] = None


class ValidateTokenRequest(BaseModel):
    type: str
    value: str


# ============================================================
# DASHBOARD
# ============================================================

@router.get("/deception", response_class=HTMLResponse)
async def deception_dashboard(request: Request):
    """Dashboard principale Deception."""
    return templates.TemplateResponse("deception_dashboard.html", {"request": request})


# ============================================================
# API: TOKENS MANAGEMENT
# ============================================================

@router.get("/api/deception/tokens")
async def get_all_tokens(page: int = 1, limit: int = 20):
    """Ritorna canary tokens con paginazione."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    all_tokens = engine.get_all_tokens()
    
    total = len(all_tokens)
    offset = (page - 1) * limit
    tokens = all_tokens[offset:offset + limit]
    
    return {
        "tokens": tokens,
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit if limit > 0 else 0
    }


@router.get("/api/deception/tokens/{token_id}")
async def get_token(token_id: str):
    """Ritorna un token specifico."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    token = engine.get_token(token_id)
    
    if not token:
        raise HTTPException(status_code=404, detail="Token not found")
    
    return token


@router.post("/api/deception/tokens/generate")
async def generate_token(request: GenerateTokenRequest):
    """Genera un nuovo canary token."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    
    token_type = request.type.lower()
    metadata = request.metadata or {}
    
    try:
        if token_type == "aws":
            result = engine.generate_aws_credentials(metadata)
        elif token_type == "ssh":
            result = engine.generate_ssh_keypair(metadata=metadata)
        elif token_type == "jwt":
            result = engine.generate_jwt_token(metadata=metadata)
        elif token_type == "env":
            result = engine.generate_env_file(metadata=metadata)
        elif token_type == "docker":
            result = engine.generate_docker_config(metadata)
        elif token_type == "kubeconfig":
            result = engine.generate_kubeconfig(metadata)
        elif token_type == "vault":
            result = engine.generate_vault_token(metadata)
        elif token_type == "known_hosts":
            result = engine.generate_ssh_known_hosts(metadata)
        elif token_type == "pgpass":
            result = engine.generate_pgpass(metadata)
        else:
            raise HTTPException(status_code=400, detail=f"Unknown token type: {token_type}")
        
        return {"success": True, "token": result}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/api/deception/tokens/{token_id}")
async def delete_token(token_id: str):
    """Elimina un token."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    
    success = engine.delete_token(token_id)
    if not success:
        raise HTTPException(status_code=404, detail="Token not found")
    
    return {"success": True, "message": "Token deleted"}


@router.post("/api/deception/tokens/{token_id}/disable")
async def disable_token(token_id: str):
    """Disabilita un token."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    
    success = engine.disable_token(token_id)
    if not success:
        raise HTTPException(status_code=404, detail="Token not found")
    
    return {"success": True, "message": "Token disabled"}


# ============================================================
# API: VALIDATION (trigger canary)
# ============================================================

@router.post("/api/canary/validate")
async def validate_token(request: Request, validation: ValidateTokenRequest):
    """
    Valida un token. Se corrisponde a un canary, triggera alert CRITICAL.
    
    Questo endpoint viene chiamato quando un attacker usa credenziali/token fake.
    """
    from modules.canary_tokens import get_canary_engine
    from modules.telegram_alert import send_alert
    
    engine = get_canary_engine()
    
    # Estrai IP sorgente
    src_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    # Valida il token
    is_valid, token_id = engine.validate_token(
        token_type=validation.type,
        value=validation.value,
        src_ip=src_ip,
        user_agent=user_agent,
        endpoint=str(request.url)
    )
    
    if is_valid:
        # Token valido! Triggera alert CRITICAL
        token = engine.get_token(token_id)
        
        # GeoIP enrichment
        geo_info = "Unknown"
        if src_ip:
            try:
                from modules.net_utils import get_geo_info
                info = get_geo_info(src_ip)
                geo_info = info.get("geo", "Unknown")
            except:
                pass
        
        # Invia alert Telegram
        alert_msg = f"""
🚨 <b>CANARY TOKEN TRIGGERED!</b>

━━━━━━━━━━━━━━━━━━━━━━━━━━━━
<b>Token ID:</b> <code>{token_id}</code>
<b>Token Type:</b> {validation.type.upper()}
<b>Source IP:</b> <code>{src_ip or 'Unknown'}</code>
<b>Geo:</b> {geo_info}
<b>User-Agent:</b> <code>{user_agent or 'N/A'}</code>
<b>Endpoint:</b> <code>{request.url.path}</code>
━━━━━━━━━━━━━━━━━━━━━━━━━━━━

⚠️ <b>SEVERITY: CRITICAL</b>

Un attaccante ha utilizzato credenziali/token fake.
Questo indica <b>lateral movement</b> o <b>credential theft</b>.

🔍 <b>Azioni immediate:</b>
• Isola l'host sorgente
• Analizza timeline attività
• Verifica altri sistemi compromessi
        """.strip()
        
        try:
            send_alert(alert_msg)
        except Exception as e:
            import logging
            logging.getLogger("nanobot").error(f"Failed to send canary alert: {e}")
        
        # Trigger SOAR playbook (opzionale)
        try:
            from modules.playbook_engine import trigger_playbook
            trigger_playbook("canary_triggered", {
                "src_ip": src_ip,
                "token_id": token_id,
                "token_type": validation.type,
                "severity": "critical"
            })
        except Exception as e:
            import logging
            logging.getLogger("nanobot").debug(f"SOAR playbook not triggered: {e}")
        
        return {
            "valid": True,
            "token_id": token_id,
            "message": "Token validated successfully"
        }
    
    return {
        "valid": False,
        "message": "Invalid token"
    }


# ============================================================
# API: HITS & STATS
# ============================================================

@router.get("/api/deception/hits")
async def get_hits(token_id: Optional[str] = None, page: int = 1, limit: int = 20):
    """Ritorna hits con paginazione."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    all_hits = engine.get_hits(token_id=token_id, limit=10000)  # Prendo tutti
    
    total = len(all_hits)
    offset = (page - 1) * limit
    hits = all_hits[offset:offset + limit]
    
    return {
        "hits": hits,
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit if limit > 0 else 0
    }


@router.get("/api/deception/stats")
async def get_stats():
    """Ritorna le statistiche."""
    from modules.canary_tokens import get_canary_engine
    engine = get_canary_engine()
    stats = engine.get_stats()
    return stats


# ============================================================
# API: HONEY PORTS MANAGEMENT
# ============================================================

@router.get("/api/deception/honeyports")
async def get_honeyports():
    """Ritorna stato e stats delle honey ports."""
    try:
        import json
        with open('/opt/nanobot/config.json', 'r') as f:
            config = json.load(f)
        
        deception_config = config.get('deception', {})
        honey_ports = deception_config.get('honey_ports', [])
        enabled = deception_config.get('enabled', False)
        
        # Carica hits
        hits_data = {}
        try:
            with open('/opt/nanobot/data/honey_hits.json', 'r') as f:
                hits_data = json.load(f)
        except:
            pass
        
        # Calcola stats
        total_hits = sum(len(hits) for hits in hits_data.values())
        unique_ips = len(hits_data)
        
        return {
            "enabled": enabled,
            "ports": honey_ports,
            "total_hits": total_hits,
            "unique_attackers": unique_ips,
            "hits_by_ip": hits_data
        }
    except Exception as e:
        return {"error": str(e), "enabled": False, "ports": []}


@router.post("/api/deception/honeyports/add")
async def add_honeyport(request: Request):
    """Aggiunge una honey port."""
    try:
        data = await request.json()
        port = int(data.get('port'))
        
        import json
        config_path = '/opt/nanobot/config.json'
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        if 'deception' not in config:
            config['deception'] = {}
        
        ports = config['deception'].get('honey_ports', [])
        if port not in ports:
            ports.append(port)
            config['deception']['honey_ports'] = ports
            
            with open(config_path, 'w') as f:
                json.dump(config, f, indent=2)
            
            return {"success": True, "message": f"Port {port} added"}
        else:
            return {"success": False, "message": f"Port {port} already exists"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/api/deception/honeyports/remove")
async def remove_honeyport(request: Request):
    """Rimuove una honey port."""
    try:
        data = await request.json()
        port = int(data.get('port'))
        
        import json
        config_path = '/opt/nanobot/config.json'
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        ports = config.get('deception', {}).get('honey_ports', [])
        if port in ports:
            ports.remove(port)
            config['deception']['honey_ports'] = ports
            
            with open(config_path, 'w') as f:
                json.dump(config, f, indent=2)
            
            return {"success": True, "message": f"Port {port} removed"}
        else:
            return {"success": False, "message": f"Port {port} not found"}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# API: FAKE HTTP SERVER
# ============================================================

@router.get("/api/deception/fakehttp")
async def get_fakehttp_hits():
    """Ritorna gli hits del Fake HTTP Server."""
    try:
        import json
        log_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
        
        hits = []
        if os.path.exists(log_file):
            with open(log_file, 'r') as f:
                lines = f.readlines()
                for line in lines[-50:]:  # Ultimi 50 hits
                    try:
                        hits.append(json.loads(line))
                    except:
                        pass
        
        return {"hits": hits, "total": len(hits)}
    except Exception as e:
        return {"hits": [], "error": str(e)}


# ============================================================
# API: FAKE DNS
# ============================================================

@router.get("/api/deception/fakedns")
async def get_fakedns_hits():
    """Ritorna le query DNS verso domini esca (da Elasticsearch)."""
    try:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        
        query = {
            "size": 50,
            "query": {
                "bool": {
                    "should": [
                        {"wildcard": {"dns.rrname": "*admin.internal.local*"}},
                        {"wildcard": {"dns.rrname": "*update.malware-c2.fake*"}},
                        {"wildcard": {"dns.rrname": "*panel.botnet.test*"}},
                        {"wildcard": {"dns.rrname": "*login.microsoft-update.fake*"}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}]
        }
        
        elastic_pass = os.environ.get("ELASTIC_PASS", "changeme")
        url = "https://127.0.0.1:9200/.ds-logs-suricata.eve-*/_search"
        
        response = requests.post(url, json=query, auth=("elastic", elastic_pass), verify=False, timeout=10)
        
        if response.status_code == 200:
            hits = response.json().get('hits', {}).get('hits', [])
            results = []
            for hit in hits:
                src = hit.get('_source', {})
                results.append({
                    "timestamp": src.get('@timestamp', ''),
                    "src_ip": src.get('src_ip', 'N/A'),
                    "domain": src.get('dns', {}).get('rrname', 'N/A'),
                    "type": src.get('dns', {}).get('type', 'N/A')
                })
            return {"hits": results, "total": len(results)}
        else:
            return {"hits": [], "error": f"Elasticsearch returned {response.status_code}"}
    except Exception as e:
        return {"hits": [], "error": str(e)}


# ============================================================
# API: DECEPTION OVERALL STATS
# ============================================================

@router.get("/api/deception/overview")
async def get_overview():
    """Ritorna statistiche generali di tutto il modulo Deception."""
    from modules.canary_tokens import get_canary_engine
    
    # Canary Tokens stats
    canary_engine = get_canary_engine()
    canary_stats = canary_engine.get_stats()
    
    # Honey Ports stats
    try:
        import json
        with open('/opt/nanobot/config.json', 'r') as f:
            config = json.load(f)
        honey_ports = config.get('deception', {}).get('honey_ports', [])
        honey_enabled = config.get('deception', {}).get('enabled', False)
    except:
        honey_ports = []
        honey_enabled = False
    
    try:
        with open('/opt/nanobot/data/honey_hits.json', 'r') as f:
            honey_hits = json.load(f)
            honey_hits_count = sum(len(hits) for hits in honey_hits.values())
            honey_unique_ips = len(honey_hits)
    except:
        honey_hits_count = 0
        honey_unique_ips = 0
    
    # Fake HTTP stats
    try:
        fakehttp_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
        if os.path.exists(fakehttp_file):
            with open(fakehttp_file, 'r') as f:
                fakehttp_count = len(f.readlines())
        else:
            fakehttp_count = 0
    except:
        fakehttp_count = 0
    
    return {
        "canary_tokens": canary_stats,
        "honey_ports": {
            "enabled": honey_enabled,
            "ports_count": len(honey_ports),
            "ports": honey_ports,
            "total_hits": honey_hits_count,
            "unique_attackers": honey_unique_ips
        },
        "fake_http": {
            "total_hits": fakehttp_count
        }
    }


# ============================================================
# API: ACTIVITY TIMELINE (per il grafico)
# ============================================================

@router.get("/api/deception/timeline")
async def get_timeline(period: str = "30", granularity: str = "day"):
    """
    Ritorna la timeline degli hits divisi per modulo.
    
    Parametri:
    - range: "24", "7", "30", "365", "all"
    - granularity: "hour" (per 24h), "day" (default), "month"
    """
    from datetime import datetime, timedelta
    
    now = datetime.utcnow()
    
    # Calcolo periodo e numero di bins
    if period == "all":
        # Cerco il timestamp più vecchio nei dati
        oldest = None
        try:
            conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
            cursor = conn.cursor()
            cursor.execute("SELECT MIN(timestamp) FROM canary_hits")
            row = cursor.fetchone()
            if row and row[0]:
                ts_str = row[0].replace(' ', 'T').replace('Z', '')
                if '.' in ts_str:
                    ts_str = ts_str.split('.')[0]
                oldest = datetime.fromisoformat(ts_str)
            conn.close()
        except: pass
        
        try:
            if os.path.exists('/opt/nanobot/logs/fake_http_hits.jsonl'):
                with open('/opt/nanobot/logs/fake_http_hits.jsonl', 'r') as f:
                    first_line = f.readline()
                    if first_line:
                        data = json.loads(first_line)
                        ts_str = data.get("timestamp", "").replace(' ', 'T').replace('Z', '')
                        if '.' in ts_str:
                            ts_str = ts_str.split('.')[0]
                        ts = datetime.fromisoformat(ts_str)
                        if oldest is None or ts < oldest:
                            oldest = ts
        except: pass
        
        try:
            if os.path.exists('/opt/nanobot/data/honey_hits.json'):
                with open('/opt/nanobot/data/honey_hits.json', 'r') as f:
                    hits_data = json.load(f)
                    for ip_hits in hits_data.values():
                        for hit in ip_hits:
                            ts_str = hit.get("timestamp", "").replace(' ', 'T').replace('Z', '')
                            try:
                                if '.' in ts_str:
                                    ts_str = ts_str.split('.')[0]
                                ts = datetime.fromisoformat(ts_str)
                                if oldest is None or ts < oldest:
                                    oldest = ts
                            except: pass
        except: pass
        
        if oldest:
            days_range = max(1, (now - oldest).days + 1)
        else:
            days_range = 30
        range_value = days_range
    else:
        range_value = int(period)
        if granularity == "hour":
            days_range = range_value / 24
        else:
            days_range = range_value
    
    # Creazione bins in base alla granularità
    bins = []
    if granularity == "hour":
        # Bin orari
        num_bins = min(int(range_value), 48)
        for i in range(num_bins, 0, -1):
            bin_time = now - timedelta(hours=i-1)
            bins.append({
                "timestamp": bin_time.replace(minute=0, second=0, microsecond=0).isoformat(),
                "label": bin_time.strftime("%H:%M"),
                "start": bin_time.replace(minute=0, second=0, microsecond=0),
                "end": bin_time.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1),
                "canary": 0, "honeyports": 0, "fakehttp": 0, "fakedns": 0
            })
    elif granularity == "month":
        # Bin mensili
        num_bins = min(12, int(days_range / 30) + 1)
        for i in range(num_bins, 0, -1):
            bin_time = now - timedelta(days=30*(i-1))
            bins.append({
                "timestamp": bin_time.isoformat(),
                "label": bin_time.strftime("%Y-%m"),
                "start": bin_time.replace(day=1, hour=0, minute=0, second=0, microsecond=0),
                "end": (bin_time.replace(day=1) + timedelta(days=32)).replace(day=1),
                "canary": 0, "honeyports": 0, "fakehttp": 0, "fakedns": 0
            })
    else:  # day
        # Bin giornalieri
        num_bins = min(int(days_range), 90)
        for i in range(num_bins, 0, -1):
            bin_time = now - timedelta(days=i-1)
            bins.append({
                "timestamp": bin_time.replace(hour=0, minute=0, second=0, microsecond=0).isoformat(),
                "label": bin_time.strftime("%m-%d"),
                "start": bin_time.replace(hour=0, minute=0, second=0, microsecond=0),
                "end": bin_time.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1),
                "canary": 0, "honeyports": 0, "fakehttp": 0, "fakedns": 0
            })
    
    def get_bin_index(ts_str):
        try:
            ts_str = ts_str.replace(' ', 'T').replace('Z', '')
            if 'T' not in ts_str:
                return -1
            if '.' in ts_str:
                ts_str = ts_str.split('.')[0]
            ts = datetime.fromisoformat(ts_str)
            for i, bin_info in enumerate(bins):
                if bin_info["start"] <= ts < bin_info["end"]:
                    return i
        except Exception as e:
            pass
        return -1
    
    # 1. Canary hits
    try:
        conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
        cursor = conn.cursor()
        cursor.execute("SELECT timestamp FROM canary_hits")
        for row in cursor.fetchall():
            idx = get_bin_index(row[0])
            if idx >= 0:
                bins[idx]["canary"] += 1
        conn.close()
    except Exception as e:
        print(f"Timeline canary error: {e}")
    
    # 2. Honey ports hits
    try:
        with open('/opt/nanobot/data/honey_hits.json', 'r') as f:
            hits_data = json.load(f)
            for ip, hits in hits_data.items():
                for hit in hits:
                    idx = get_bin_index(hit.get("timestamp", ""))
                    if idx >= 0:
                        bins[idx]["honeyports"] += 1
    except Exception as e:
        print(f"Timeline honeyports error: {e}")
    
    # 3. Fake HTTP hits
    try:
        fakehttp_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
        if os.path.exists(fakehttp_file):
            with open(fakehttp_file, 'r') as f:
                for line in f:
                    try:
                        hit = json.loads(line)
                        idx = get_bin_index(hit.get("timestamp", ""))
                        if idx >= 0:
                            bins[idx]["fakehttp"] += 1
                    except:
                        pass
    except Exception as e:
        print(f"Timeline fakehttp error: {e}")
    
    # 4. Fake DNS hits (da Elasticsearch)
    try:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        
        query = {
            "size": 1000,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{range_value}{'h' if granularity == 'hour' else 'd'}"}}},
                        {"bool": {
                            "should": [
                                {"wildcard": {"dns.rrname": "*admin.internal.local*"}},
                                {"wildcard": {"dns.rrname": "*update.malware-c2.fake*"}},
                                {"wildcard": {"dns.rrname": "*panel.botnet.test*"}},
                                {"wildcard": {"dns.rrname": "*login.microsoft-update.fake*"}}
                            ],
                            "minimum_should_match": 1
                        }}
                    ]
                }
            }
        }
        
        elastic_pass = os.environ.get("ELASTIC_PASS", "changeme")
        url = "https://127.0.0.1:9200/.ds-logs-suricata.eve-*/_search"
        response = requests.post(url, json=query, auth=("elastic", elastic_pass), verify=False, timeout=10)
        
        if response.status_code == 200:
            hits = response.json().get('hits', {}).get('hits', [])
            for hit in hits:
                ts = hit.get('_source', {}).get('@timestamp', '')
                idx = get_bin_index(ts)
                if idx >= 0:
                    bins[idx]["fakedns"] += 1
    except Exception as e:
        print(f"Timeline fakedns error: {e}")
    
    return {
        "period": period,
        "granularity": granularity,
        "timestamps": [b["timestamp"] for b in bins],
        "labels": [b["label"] for b in bins],
        "canary": [b["canary"] for b in bins],
        "honeyports": [b["honeyports"] for b in bins],
        "fakehttp": [b["fakehttp"] for b in bins],
        "fakedns": [b["fakedns"] for b in bins]
    }

@router.get("/api/deception/top_attackers")
async def get_top_attackers(limit: int = 10):
    """Ritorna i top attackers aggregati da tutti i moduli."""
    attackers = {}
    
    def add_attacker(ip, source):
        if not ip or ip == "N/A":
            return
        if ip not in attackers:
            attackers[ip] = {"ip": ip, "total": 0, "sources": []}
        attackers[ip]["total"] += 1
        if source not in attackers[ip]["sources"]:
            attackers[ip]["sources"].append(source)
    
    # Canary
    try:
        conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
        cursor = conn.cursor()
        cursor.execute("SELECT src_ip FROM canary_hits WHERE src_ip IS NOT NULL")
        for row in cursor.fetchall():
            add_attacker(row[0], "canary")
        conn.close()
    except: pass
    
    # Honey ports
    try:
        with open('/opt/nanobot/data/honey_hits.json', 'r') as f:
            for ip in json.load(f).keys():
                add_attacker(ip, "honeyport")
    except: pass
    
    # Fake HTTP
    try:
        fakehttp_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
        if os.path.exists(fakehttp_file):
            with open(fakehttp_file, 'r') as f:
                for line in f:
                    try:
                        add_attacker(json.loads(line).get("ip"), "fakehttp")
                    except: pass
    except: pass
    
    # Ordina e limita
    sorted_attackers = sorted(attackers.values(), key=lambda x: x["total"], reverse=True)
    return {"attackers": sorted_attackers[:limit], "total": len(sorted_attackers)}


# ============================================================
# ENDPOINT CIVETTA (CANARY TRAPS)
# ============================================================

@router.get("/canary/{token_type}/{token_id}")
@router.post("/canary/{token_type}/{token_id}")
async def canary_trap(token_type: str, token_id: str, request: Request):
    """
    Endpoint civetta per canary tokens.
    Quando qualcuno accede a questo URL -> trigger alert CRITICAL + auto-ban.
    """
    from datetime import datetime
    
    logger.info(f"Canary trap called: type={token_type}, id={token_id}, ip={request.client.host if request.client else 'unknown'}")
    
    engine = get_canary_engine()
    src_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "unknown")
    
    # Verifica se token esiste
    token = engine.get_token(token_id)
    if not token or token["type"] != token_type:
        return JSONResponse(status_code=404, content={"error": "Not Found"})
    
    if token["status"] == "disabled":
        return _get_fake_response(token_type, token)
    
    # TRIGGER ALERT CRITICAL!
    # Arricchimento GeoIP
    geo_info = None
    asn_info = None
    try:
        from modules.geoip import get_geoip_info
        geo_data = get_geoip_info(src_ip)
        geo_info = geo_data.get("geo", "Unknown")
        asn_info = geo_data.get("asn", "Unknown")
    except Exception as e:
        logger.debug(f"GeoIP enrichment failed: {e}")
    
    # Registra hit nel DB
    try:
        conn = sqlite3.connect(engine.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO canary_hits (token_id, timestamp, src_ip, user_agent, validation_endpoint, geo, asn)
            VALUES (?, datetime('now'), ?, ?, ?, ?, ?)
        """, (token_id, src_ip, user_agent, str(request.url), geo_info, asn_info))
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"Failed to save canary hit: {e}")
    
    # Aggiorna token come triggered
    try:
        engine._mark_triggered(token_id, src_ip)
    except Exception as e:
        logger.error(f"Failed to mark token as triggered: {e}")
    
    # NOISE CONTROL: verifica whitelist e rate-limit
    if engine._is_whitelisted(src_ip):
        logger.info(f"Canary hit from whitelisted IP {src_ip}, skipping alert")
        return _get_fake_response(token_type, token)
    
    if not engine.check_rate_limit(token_id, src_ip, window_seconds=300, max_alerts=1):
        logger.info(f"Canary hit rate-limited: {src_ip} -> {token_id}")
        return _get_fake_response(token_type, token)
    
    # ============================================================
    # RESPONSE POLICY (FASE 3) - Recupera policy configurata
    # ============================================================
    policy = engine.get_policy_for_token(token_type, token_id)
    severity = policy.get("severity", "MEDIUM")
    auto_ban = policy.get("auto_ban", False)
    ban_duration = policy.get("ban_duration", "24h")
    telegram_alert = policy.get("telegram_alert", True)
    playbook = policy.get("playbook", "medium.yml")
    mitre_technique = policy.get("mitre_technique", None)  # FIX: definizione variabile
    
    logger.info(f"Response policy: severity={severity}, auto_ban={auto_ban}, playbook={playbook}")

    # AUTO-BAN se previsto dalla policy
    if auto_ban and src_ip != "unknown":
        try:
            from modules.ban_manager import ban_ip
            ban_result = ban_ip(
                ip=src_ip,
                reason=f"Canary token {token_type} triggered (severity: {severity})",
                source="canary_trap",
                duration=ban_duration,
                actor_name="Deception Engine",
                mitre_techniques=[mitre_technique] if mitre_technique else None,
                geo=geo_info,
                asn=asn_info
            )
            logger.info(f"Auto-ban applied: {src_ip} -> {ban_result}")
        except Exception as e:
            logger.error(f"Failed to apply auto-ban: {e}")

    # Invia alert Telegram se previsto dalla policy
    if telegram_alert:
        try:
            from modules.telegram_alert import send_alert

            severity_emoji = {"CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚠️")
            
            alert_lines = [
                f"{severity_emoji} CANARY TOKEN TRIGGERED! [{severity}]",
                "",
                "━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
                f"🎯 Token: {token_id}",
                f"📋 Tipo: {token_type.upper()}",
                f"🌐 Source IP: {src_ip}",
                f"🗺️ Geo: {geo_info or 'Unknown'}",
                f"🏢 ASN: {asn_info or 'Unknown'}",
                f"🔗 Endpoint: {request.url.path}",
                f"🕐 Timestamp: {datetime.utcnow().isoformat()}",
                f"⚙️ Policy: {severity} | Ban: {'✅' if auto_ban else '❌'} | Playbook: {playbook}",
                "━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
                "",
                f"⚠️ SEVERITY: {severity}",
                "",
                "Un attaccante ha tentato di accedere a un canary token!",
                "Questo indica lateral movement o credential theft.",
                "",
                "🔍 Azioni immediate:",
                "• Isola l'host sorgente",
                "• Analizza timeline attività",
                "• Verifica altri sistemi compromessi",
                "• Controlla se credenziali sono state esfiltrate"
            ]
            alert_msg = "\n".join(alert_lines)

            send_alert(alert_msg)
            logger.info(f"Telegram alert sent [{severity}]")
        except Exception as e:
            logger.error(f"Failed to send canary alert: {e}")

    # Trigger SOAR playbook dalla policy
    try:
        from modules.playbook_engine import process_event_with_playbooks
        # Recupera MITRE technique (potrebbe non essere definita se DB insert è fallito)
        mitre_tech = locals().get('mitre_technique', None)
        event = {
            "type": "canary_triggered",
            "severity": severity.lower(),
            "playbook_hint": playbook,
            "src_ip": src_ip,
            "token_id": token_id,
            "token_type": token_type,
            "mitre_technique": mitre_tech,
            "geo": geo_info,
            "asn": asn_info,
            "timestamp": datetime.utcnow().isoformat()
        }
        process_event_with_playbooks(event)
        logger.info(f"SOAR playbook triggered: {playbook}")
    except ImportError:
        logger.debug("Playbook engine not available")
    except Exception as e:
        logger.debug(f"SOAR playbook not triggered: {e}")

    # Risposta realistica basata sul tipo di token
    try:
        response = _get_fake_response(token_type, token)
        logger.info(f"Canary response: {token_type} -> status={getattr(response, 'status_code', 'unknown')}")
        return response
    except Exception as e:
        logger.error(f"Error in _get_fake_response for {token_type}: {e}")
        import traceback
        traceback.print_exc()
        # Fallback: ritorna 403 generico
        return JSONResponse(
            status_code=403,
            content={"error": "Access denied", "code": "FORBIDDEN"}
        )



@router.get("/api/deception/triggered")
async def get_triggered_tokens(page: int = 1, limit: int = 20):
    """Ritorna tutti i token che sono stati triggered con i loro hits."""
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    # Token triggered
    offset = (page - 1) * limit
    cursor.execute("""
        SELECT id, type, created_at, triggered_by, triggered_at, metadata
        FROM canary_tokens
        WHERE status = 'triggered'
        ORDER BY triggered_at DESC
        LIMIT ? OFFSET ?
    """, (limit, offset))
    
    tokens = []
    for row in cursor.fetchall():
        token_id = row[0]
        
        # Prendi tutti gli hits per questo token
        cursor.execute("""
            SELECT timestamp, src_ip, user_agent, validation_endpoint, geo, asn
            FROM canary_hits
            WHERE token_id = ?
            ORDER BY timestamp DESC
        """, (token_id,))
        
        hits = []
        for hit in cursor.fetchall():
            hits.append({
                "timestamp": hit[0],
                "src_ip": hit[1],
                "user_agent": hit[2],
                "endpoint": hit[3],
                "geo": hit[4],
                "asn": hit[5]
            })
        
        tokens.append({
            "id": row[0],
            "type": row[1],
            "created_at": row[2],
            "triggered_by": row[3],
            "triggered_at": row[4],
            "metadata": json.loads(row[5]) if row[5] else {},
            "hits": hits,
            "hits_count": len(hits)
        })
    
    conn.close()
    return {
        "triggered_tokens": tokens,
        "total": len(tokens),
        "page": page,
        "limit": limit,
        "total_pages": (len(tokens) + limit - 1) // limit if limit > 0 else 0
    }


# ============================================================
# SSE (Server-Sent Events) PER REAL-TIME FEED
# ============================================================

@router.get("/api/deception/sse")
async def deception_sse(request: Request):
    """
    Server-Sent Events per feed real-time di canary hits.
    Simile al modulo RASP.
    """
    from starlette.responses import StreamingResponse
    import asyncio
    
    async def event_generator():
        # Invia ultimo hit ogni 5 secondi
        while True:
            if await request.is_disconnected():
                break
            
            try:
                # Prendi ultimi 5 hits
                conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT h.timestamp, h.src_ip, h.geo, h.asn, t.type, t.id
                    FROM canary_hits h
                    JOIN canary_tokens t ON h.token_id = t.id
                    ORDER BY h.timestamp DESC
                    LIMIT 5
                """)
                
                hits = []
                for row in cursor.fetchall():
                    hits.append({
                        "timestamp": row[0],
                        "src_ip": row[1],
                        "geo": row[2],
                        "asn": row[3],
                        "token_type": row[4],
                        "token_id": row[5]
                    })
                
                conn.close()
                
                # Invia come SSE
                yield f"data: {json.dumps({'hits': hits})}\n\n"
                
            except Exception as e:
                yield f"data: {json.dumps({'error': str(e)})}\n\n"
            
            await asyncio.sleep(5)
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


def _get_fake_response(token_type: str, token: dict):
    """Ritorna una risposta realistica per il tipo di token."""
    
    if token_type == "aws":
        # AWS S3 style 403
        return Response(
            content="""<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>AccessDenied</Code>
  <Message>Access Denied</Message>
  <RequestId>TX1234567890</RequestId>
</Error>""",
            status_code=403,
            media_type="application/xml"
        )
    
    elif token_type == "ssh":
        # SSH connection refused (simulato)
        return Response(
            content="ssh_exchange_identification: Connection closed by remote host\n",
            status_code=200,
            media_type="text/plain"
        )
    
    elif token_type == "docker":
        # Docker registry 401
        return JSONResponse(
            status_code=401,
            content={"errors": [{"code": "UNAUTHORIZED", "message": "authentication required"}]}
        )
    
    elif token_type == "kubeconfig":
        # Kubernetes 403
        return JSONResponse(
            status_code=403,
            content={"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": "forbidden", "reason": "Forbidden", "code": 403}
        )
    
    elif token_type == "vault":
        # Vault 403
        return JSONResponse(
            status_code=403,
            content={"errors": ["permission denied"]}
        )
    
    elif token_type == "jwt":
        # JWT 401
        return JSONResponse(
            status_code=401,
            content={"error": "invalid_token", "error_description": "Token validation failed"}
        )
    
    elif token_type == "env":
        # .env file content (fake)
        return Response(
            content=token.get("metadata", {}).get("env_content", "# Environment variables\n"),
            status_code=200,
            media_type="text/plain"
        )
    
    elif token_type == "known_hosts":
        # SSH known_hosts file
        return Response(
            content=token.get("metadata", {}).get("known_hosts_content", ""),
            status_code=200,
            media_type="text/plain"
        )
    
    elif token_type == "pgpass":
        # PostgreSQL password file
        return Response(
            content=token.get("metadata", {}).get("pgpass_content", ""),
            status_code=200,
            media_type="text/plain"
        )
    
    # Default: 403 generico
    return JSONResponse(status_code=403, content={"error": "Access denied"})



# ============================================================
# API CORRELATION (FASE 2)
# ============================================================

@router.get("/api/deception/correlate/{ip}")
async def api_correlate_ip(ip: str):
    """Correla un IP con tutti i moduli (canary hits, RASP, etc)."""
    engine = get_canary_engine()
    return engine.get_ip_correlation(ip)


# ============================================================
# API MITRE MINI-MATRIX (FASE 4)
# ============================================================

@router.get("/api/deception/mitre-matrix/{token_id}")
async def api_mitre_matrix(token_id: str):
    """Ritorna la mini-matrix MITRE per un token specifico."""
    engine = get_canary_engine()
    return engine.get_mitre_matrix(token_id)


# ============================================================
# AUTO-PIVOT API (FASE 1 - Honeypots)
# ============================================================

@router.get("/api/deception/honeyports/pivot/{ip}")
async def check_honeyport_pivot(ip: str):
    """Verifica auto-pivot per un IP (honeyport + canary = CRITICAL)"""
    from modules.deception import DeceptionEngine
    import json
    with open('/opt/nanobot/config.json') as f:
        config = json.load(f)
    engine = DeceptionEngine(config)
    return engine.check_auto_pivot(ip)


@router.get("/api/deception/honeyports/listeners")
async def get_honeyport_listeners():
    """Ritorna stato listener honeyport"""
    import nanobot
    from modules.deception import DeceptionEngine
    import json
    with open('/opt/nanobot/config.json') as f:
        config = json.load(f)
    
    # Usa istanza globale se disponibile (ha i thread reali)
    engine = getattr(nanobot, 'deception_mgr', None)
    if not engine:
        engine = DeceptionEngine(config)
    

    # Leggi stato reale da file (scritto dal bot ogni 2 secondi)
    state_file = '/opt/nanobot/data/listener_state.json'
    try:
        with open(state_file, 'r') as sf:
            state = json.load(sf)
        configured_ports = state.get('configured_ports', [])
        active_ports = state.get('active_ports', [])
    except Exception:
        configured_ports = []
        active_ports = []

    # Fallback: se file vuoto, usa porte da config
    if not configured_ports:
        configured_ports = list(engine.honey_ports)

    listeners = []
    active_count = 0
    for port in configured_ports:
        # Verifica stato dal file
        is_active = port in active_ports
        if is_active:
            active_count += 1
        
        listeners.append({
            "port": port,
            "protocol": engine._get_protocol_name(port),
            "mitre": engine._get_mitre_for_port(port),
            "active": is_active
        })
    
    return {
        "configured_ports": len(configured_ports),
        "active_count": active_count,
        "listeners": listeners,
        "enabled": engine.enabled
    }


@router.get("/api/deception/honeyports/mitre-matrix/{ip}")
async def get_honeyport_mitre(ip: str):
    """Ritorna matrice MITRE per honeyport hits di un IP"""
    import sqlite3
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    cursor.execute("""
        SELECT mitre_technique, COUNT(*) as hits, 
               GROUP_CONCAT(DISTINCT dest_port) as ports
        FROM honeyport_hits
        WHERE source_ip = ? AND mitre_technique IS NOT NULL
        GROUP BY mitre_technique
        ORDER BY hits DESC
    """, (ip,))
    
    techniques = []
    for row in cursor.fetchall():
        techniques.append({
            "technique": row[0],
            "hits": row[1],
            "ports": [int(p) for p in row[2].split(",")] if row[2] else []
        })
    
    conn.close()
    return {"ip": ip, "techniques": techniques}


# ============================================================
# HONEYPORTS FASE 2 - API Enhanced (SQLite)
# ============================================================

@router.get("/api/deception/honeyports/hits")
async def get_honeyport_hits(limit: int = 50, page: int = 1):
    """Hit honeyport da SQLite con paginazione"""
    import sqlite3
    db_path = '/opt/nanobot/data/canary_tokens.db'
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM honeyport_hits")
    total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT source_ip) FROM honeyport_hits")
    unique_ips = cursor.fetchone()[0]

    offset = (page - 1) * limit
    cursor.execute("""
        SELECT id, timestamp, source_ip, source_port, dest_port,
               protocol, banner_sent, bytes_received, mitre_technique,
               auto_pivot_detected
        FROM honeyport_hits
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
    """, (limit, offset))

    events = []
    for row in cursor.fetchall():
        events.append({
            "id": row[0],
            "timestamp": row[1],
            "source_ip": row[2],
            "source_port": row[3],
            "dest_port": row[4],
            "protocol": row[5],
            "banner_sent": row[6],
            "bytes_received": row[7],
            "mitre_technique": row[8],
            "auto_pivot": bool(row[9])
        })

    conn.close()

    return {
        "events": events,
        "total": total,
        "unique_ips": unique_ips,
        "page": page,
        "limit": limit
    }


@router.get("/api/deception/honeyports/mitre-stats")
async def get_honeyport_mitre_stats():
    """Distribuzione MITRE dagli hit honeyport"""
    import sqlite3
    db_path = '/opt/nanobot/data/canary_tokens.db'
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT mitre_technique, protocol, COUNT(*) as hits
        FROM honeyport_hits
        WHERE mitre_technique IS NOT NULL
        GROUP BY mitre_technique, protocol
        ORDER BY hits DESC
    """)

    techniques = []
    mitre_names = {
        "T1021": "Remote Services",
        "T1021.001": "RDP",
        "T1021.002": "SMB/Windows Admin",
        "T1021.004": "SSH",
        "T1021.005": "VNC",
        "T1190": "Exploit Public-Facing App",
        "T1505.003": "SQL Stored Procedures",
        "T1046": "Network Service Scanning"
    }

    for row in cursor.fetchall():
        techniques.append({
            "technique": row[0],
            "name": mitre_names.get(row[0], row[0]),
            "protocol": row[1],
            "hits": row[2]
        })

    conn.close()
    return {"techniques": techniques}



# ============================================================
# FASE 4: Real-Time SSE Feed per Honeyport Hits
# ============================================================
@router.get("/api/deception/honeyports/sse")
async def honeyports_sse(request: Request):
    """Server-Sent Events per real-time honeyport hits"""
    import asyncio
    import json
    import sqlite3
    from starlette.responses import StreamingResponse

    async def event_generator():
        last_id = 0
        db_path = '/opt/nanobot/data/canary_tokens.db'

        # Ottieni ultimo ID attuale
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT MAX(id) FROM honeyport_hits")
            result = cursor.fetchone()
            last_id = result[0] if result[0] else 0
            conn.close()
        except Exception as e:
            print(f"[SSE] Error getting last ID: {e}")

        while True:
            if await request.is_disconnected():
                break

            try:
                conn = sqlite3.connect(db_path)
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, timestamp, source_ip, source_port, dest_port,
                           protocol, mitre_technique
                    FROM honeyport_hits
                    WHERE id > ?
                    ORDER BY id ASC
                    LIMIT 10
                """, (last_id,))

                new_hits = cursor.fetchall()
                conn.close()

                if new_hits:
                    for hit in new_hits:
                        event_data = {
                            "id": hit[0],
                            "timestamp": hit[1],
                            "source_ip": hit[2],
                            "source_port": hit[3],
                            "dest_port": hit[4],
                            "protocol": hit[5],
                            "mitre_technique": hit[6]
                        }
                        yield f"data: {json.dumps(event_data)}\n\n"
                        last_id = hit[0]

            except Exception as e:
                print(f"[SSE] Error polling: {e}")

            await asyncio.sleep(2)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


# ============================================================
# FASE 5: Listener Control API (toggle singolo listener)
# ============================================================
@router.post("/api/deception/honeyports/toggle/{port}")
async def toggle_listener(port: int, request: Request):
    """Toggle ON/OFF listener per porta specifica (scrive comando su file)"""
    from datetime import datetime
    try:
        import json
        try:
            data = await request.json()
            action = data.get("action", "toggle")  # start, stop, toggle
        except:
            action = "toggle"  # Default se nessun body
        
        # Leggi stato corrente da file
        state_file = '/opt/nanobot/data/listener_state.json'
        cmd_file = '/opt/nanobot/data/listener_commands.json'
        
        try:
            with open(state_file, 'r') as f:
                state = json.load(f)
            configured_ports = state.get('configured_ports', [])
            active_ports = state.get('active_ports', [])
        except:
            return {"success": False, "message": "File stato non disponibile"}
        
        # Verifica se porta è configurata
        if port not in configured_ports:
            return {"success": False, "message": f"Porta {port} non configurata"}
        
        # Stato corrente
        is_active = port in active_ports
        
        # Logica toggle
        if action == "toggle":
            action = "stop" if is_active else "start"
        
        if action == "start" and is_active:
            return {"success": True, "port": port, "state": "active", "message": "Già attivo"}
        elif action == "stop" and not is_active:
            return {"success": True, "port": port, "state": "inactive", "message": "Già inattivo"}
        
        # Scrivi comando su file (il bot lo processerà entro 2 secondi)
        command = {
            "port": port,
            "action": action,
            "timestamp": datetime.now().isoformat()
        }
        
        try:
            # Leggi comandi esistenti
            with open(cmd_file, 'r') as f:
                commands = json.load(f)
        except:
            commands = []
        
        # Aggiungi nuovo comando
        commands.append(command)
        
        # Salva
        with open(cmd_file, 'w') as f:
            json.dump(commands, f, indent=2)
        
        return {
            "success": True,
            "port": port,
            "action": action,
            "state": "pending",
            "message": f"Comando {action} porta {port} inviato (verrà eseguito entro 2s)"
        }

    except Exception as e:
        return {"success": False, "message": str(e)}


# ============================================================
# FASE 6: Attacker Path API (timeline unificata honeyport + canary)
# ============================================================
@router.get("/api/deception/attacker-path/{ip}")
async def get_attacker_path(ip: str):
    """
    Ritorna la timeline completa di un IP specifico:
    - Tutti gli hit honeyport (porte, protocolli, MITRE)
    - Tutti gli hit canary (token, endpoint, MITRE)
    Ordinati cronologicamente per visualizzare il percorso dell'attaccante.
    """
    import sqlite3
    
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    events = []
    
    # 1. Prendi tutti gli honeyport hits per questo IP
    cursor.execute(
        "SELECT timestamp, source_ip, source_port, dest_port, protocol, mitre_technique "
        "FROM honeyport_hits WHERE source_ip = ? ORDER BY timestamp ASC",
        (ip,)
    )
    
    for row in cursor.fetchall():
        ts, src_ip, src_port, dest_port, protocol, mitre = row
        events.append({
            "timestamp": ts,
            "type": "honeyport",
            "icon": "🚪",
            "source_ip": src_ip,
            "source_port": src_port,
            "dest_port": dest_port,
            "protocol": protocol,
            "mitre_technique": mitre or "N/A",
            "description": f"Honeyport hit - porta :{dest_port} ({protocol})"
        })
    
    # 2. Prendi tutti i canary hits per questo IP
    cursor.execute(
        "SELECT timestamp, src_ip, token_id, user_agent, validation_endpoint, mitre_technique "
        "FROM canary_hits WHERE src_ip = ? ORDER BY timestamp ASC",
        (ip,)
    )
    
    for row in cursor.fetchall():
        ts, src_ip, token_id, ua, endpoint, mitre = row
        # Cerca il tipo di token
        cursor.execute('SELECT type FROM canary_tokens WHERE id = ?', (token_id,))
        token_row = cursor.fetchone()
        token_type = token_row[0] if token_row else "unknown"
        
        events.append({
            "timestamp": ts,
            "type": "canary",
            "icon": "🐤",
            "source_ip": src_ip,
            "token_id": token_id[:8] if token_id else "?",
            "token_type": token_type,
            "user_agent": ua,
            "validation_endpoint": endpoint,
            "mitre_technique": mitre or "N/A",
            "description": f"Canary hit - {token_type} (MITRE: {mitre or 'N/A'})"
        })
    
    conn.close()
    
    # 3. Ordina cronologicamente
    events.sort(key=lambda e: e["timestamp"])
    
    # 4. Calcola statistiche riassuntive
    honeyport_count = sum(1 for e in events if e["type"] == "honeyport")
    canary_count = sum(1 for e in events if e["type"] == "canary")
    
    # Durata totale
    duration_seconds = 0
    if len(events) >= 2:
        try:
            from datetime import datetime
            def parse_ts(s):
                s = s.replace(' ', 'T').replace('Z', '')
                if '.' in s:
                    s = s.split('.')[0]
                return datetime.fromisoformat(s)
            first_ts = parse_ts(events[0]["timestamp"])
            last_ts = parse_ts(events[-1]["timestamp"])
            duration_seconds = int((last_ts - first_ts).total_seconds())
        except Exception:
            duration_seconds = 0
    
    # Tecniche MITRE uniche
    mitre_techniques = sorted(set(
        e["mitre_technique"] for e in events if e["mitre_technique"] != "N/A"
    ))
    
    return {
        "ip": ip,
        "total_events": len(events),
        "honeyport_hits": honeyport_count,
        "canary_hits": canary_count,
        "duration_seconds": duration_seconds,
        "mitre_techniques": mitre_techniques,
        "events": events
    }


# ============================================================
# FASE 7: Geographic Heatmap API (geolocalizzazione IP)
# ============================================================
@router.get("/api/deception/geo-stats")
async def get_geo_stats():
    """
    Ritorna statistiche geografiche degli attaccanti:
    - Coordinate lat/lon per ogni IP unico
    - Paese, città, ISP
    - Count attacchi per paese
    Usa cache locale per evitare hammering API esterna.
    """
    import sqlite3
    import json
    import urllib.request
    from pathlib import Path
    
    # File cache per geolocalizzazione
    cache_file = Path('/opt/nanobot/data/geo_cache.json')
    
    # Carica cache esistente
    cache = {}
    if cache_file.exists():
        try:
            with open(cache_file, 'r') as f:
                cache = json.load(f)
        except:
            cache = {}
    
    # Raccogli tutti gli IP unici (escludi localhost)
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    # IP da honeyport_hits
    cursor.execute('SELECT DISTINCT source_ip FROM honeyport_hits WHERE source_ip != "127.0.0.1"')
    honeyport_ips = [row[0] for row in cursor.fetchall()]
    
    # IP da canary_hits
    cursor.execute('SELECT DISTINCT src_ip FROM canary_hits WHERE src_ip != "127.0.0.1"')
    canary_ips = [row[0] for row in cursor.fetchall()]
    
    # Unisci e rimuovi duplicati
    all_ips = list(set(honeyport_ips + canary_ips))
    conn.close()
    
    # Geolocalizza ogni IP (con cache)
    locations = []
    cache_updated = False
    
    for ip in all_ips:
        if ip in cache:
            # Usa cache (normalizza aggiungendo 'ip' se mancante)
            cached_loc = cache[ip].copy()
            cached_loc['ip'] = ip
            locations.append(cached_loc)
        else:
            # Chiama API esterna (ip-api.com, free, no key)
            try:
                url = f'http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,lat,lon,isp,org,query'
                with urllib.request.urlopen(url, timeout=5) as response:
                    data = json.loads(response.read().decode())
                
                if data.get('status') == 'success':
                    location = {
                        'ip': ip,
                        'country': data.get('country', 'Unknown'),
                        'countryCode': data.get('countryCode', 'XX'),
                        'region': data.get('regionName', 'Unknown'),
                        'city': data.get('city', 'Unknown'),
                        'lat': data.get('lat', 0),
                        'lon': data.get('lon', 0),
                        'isp': data.get('isp', 'Unknown'),
                        'org': data.get('org', 'Unknown')
                    }
                    cache[ip] = location
                    locations.append(location)
                    cache_updated = True
                else:
                    # IP non geolocalizzabile
                    location = {
                        'ip': ip,
                        'country': 'Unknown',
                        'countryCode': 'XX',
                        'region': 'Unknown',
                        'city': 'Unknown',
                        'lat': 0,
                        'lon': 0,
                        'isp': 'Unknown',
                        'org': 'Unknown'
                    }
                    cache[ip] = location
                    locations.append(location)
                    cache_updated = True
            except Exception as e:
                print(f"Errore geolocalizzazione {ip}: {e}")
    
    # Salva cache aggiornata
    if cache_updated:
        with open(cache_file, 'w') as f:
            json.dump(cache, f, indent=2)
    
    # Calcola statistiche per paese
    country_stats = {}
    for loc in locations:
        country = loc['country']
        if country not in country_stats:
            country_stats[country] = {
                'country': country,
                'countryCode': loc['countryCode'],
                'count': 0,
                'ips': []
            }
        country_stats[country]['count'] += 1
        country_stats[country]['ips'].append(loc['ip'])
    
    # Ordina per count decrescente
    country_stats = sorted(country_stats.values(), key=lambda x: x['count'], reverse=True)
    
    return {
        'total_ips': len(all_ips),
        'locations': locations,
        'country_stats': country_stats
    }


# ============================================================
# FASE 8: Real-Time Geo SSE (unified honeyport + canary hits)
# ============================================================
@router.get("/api/deception/geo/sse")
async def geo_sse(request: Request):
    """
    Stream SSE di nuovi hit con dati geografici già risolti.
    Unisce honeyport_hits + canary_hits e filtra 127.0.0.1.
    """
    import sqlite3
    import json
    import asyncio
    import urllib.request
    from pathlib import Path
    from starlette.responses import StreamingResponse
    
    cache_file = Path('/opt/nanobot/data/geo_cache.json')
    
    def load_cache():
        if cache_file.exists():
            try:
                with open(cache_file, 'r') as f:
                    return json.load(f)
            except:
                pass
        return {}
    
    def save_cache(cache):
        with open(cache_file, 'w') as f:
            json.dump(cache, f, indent=2)
    
    def geolocate_ip(ip, cache):
        """Geolocalizza IP usando cache + API esterna"""
        if ip in cache:
            return cache[ip]
        
        try:
            url = f'http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org'
            with urllib.request.urlopen(url, timeout=3) as response:
                data = json.loads(response.read().decode())
            
            if data.get('status') == 'success':
                loc = {
                    'country': data.get('country', 'Unknown'),
                    'countryCode': data.get('countryCode', 'XX'),
                    'region': data.get('regionName', 'Unknown'),
                    'city': data.get('city', 'Unknown'),
                    'lat': data.get('lat', 0),
                    'lon': data.get('lon', 0),
                    'isp': data.get('isp', 'Unknown'),
                    'org': data.get('org', 'Unknown')
                }
                cache[ip] = loc
                save_cache(cache)
                return loc
        except:
            pass
        
        return None
    
    async def event_generator():
        last_honeyport_id = 0
        last_canary_id = 0
        
        # Trova ultimi ID già noti per evitare duplicati
        try:
            conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
            cur = conn.cursor()
            cur.execute('SELECT MAX(id) FROM honeyport_hits WHERE source_ip != "127.0.0.1"')
            row = cur.fetchone()
            if row and row[0]:
                last_honeyport_id = row[0]
            cur.execute('SELECT MAX(id) FROM canary_hits WHERE src_ip != "127.0.0.1" AND src_ip IS NOT NULL')
            row = cur.fetchone()
            if row and row[0]:
                last_canary_id = row[0]
            conn.close()
        except Exception as e:
            print(f"[Geo-SSE] Errore init: {e}")
        
        yield f"data: {json.dumps({'type': 'connected', 'message': 'Geo SSE stream attivo'})}\n\n"
        
        while True:
            if await request.is_disconnected():
                break
            
            try:
                cache = load_cache()
                conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
                cur = conn.cursor()
                
                # Nuovi honeyport hits
                cur.execute('''
                    SELECT id, timestamp, source_ip, source_port, dest_port, protocol, mitre_technique
                    FROM honeyport_hits
                    WHERE id > ? AND source_ip != "127.0.0.1"
                    ORDER BY id ASC
                ''', (last_honeyport_id,))
                
                for row in cur.fetchall():
                    hp_id, ts, src_ip, src_port, dest_port, protocol, mitre = row
                    geo = geolocate_ip(src_ip, cache)
                    
                    if geo and geo.get('lat', 0) != 0:
                        event = {
                            'type': 'new_hit',
                            'source': 'honeyport',
                            'icon': '🚪',
                            'id': hp_id,
                            'timestamp': ts,
                            'ip': src_ip,
                            'country': geo['country'],
                            'countryCode': geo['countryCode'],
                            'city': geo['city'],
                            'region': geo['region'],
                            'lat': geo['lat'],
                            'lon': geo['lon'],
                            'isp': geo['isp'],
                            'details': {
                                'port': dest_port,
                                'protocol': protocol,
                                'mitre': mitre or 'N/A'
                            }
                        }
                        yield f"data: {json.dumps(event)}\n\n"
                        last_honeyport_id = hp_id
                
                # Nuovi canary hits
                cur.execute('''
                    SELECT ch.id, ch.timestamp, ch.src_ip, ch.token_id, ct.type, ch.mitre_technique
                    FROM canary_hits ch
                    LEFT JOIN canary_tokens ct ON ch.token_id = ct.id
                    WHERE ch.id > ? AND ch.src_ip != "127.0.0.1" AND ch.src_ip IS NOT NULL
                    ORDER BY ch.id ASC
                ''', (last_canary_id,))
                
                for row in cur.fetchall():
                    cn_id, ts, src_ip, token_id, token_type, mitre = row
                    geo = geolocate_ip(src_ip, cache)
                    
                    if geo and geo.get('lat', 0) != 0:
                        event = {
                            'type': 'new_hit',
                            'source': 'canary',
                            'icon': '🐤',
                            'id': cn_id,
                            'timestamp': ts,
                            'ip': src_ip,
                            'country': geo['country'],
                            'countryCode': geo['countryCode'],
                            'city': geo['city'],
                            'region': geo['region'],
                            'lat': geo['lat'],
                            'lon': geo['lon'],
                            'isp': geo['isp'],
                            'details': {
                                'token_type': token_type or 'unknown',
                                'mitre': mitre or 'N/A'
                            }
                        }
                        yield f"data: {json.dumps(event)}\n\n"
                        last_canary_id = cn_id
                
                conn.close()
                
            except Exception as e:
                print(f"[Geo-SSE] Errore polling: {e}")
            
            await asyncio.sleep(2)
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


# ============================================================
# FASE 9: MITRE Timeline Drill-Down API
# ============================================================
@router.get("/api/deception/mitre-techniques")
async def get_mitre_techniques():
    """
    Ritorna lista di tutte le tecniche MITRE rilevate con conteggi.
    """
    import sqlite3
    
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    techniques = {}
    
    # Honeyport hits
    cursor.execute('''
        SELECT mitre_technique, COUNT(*) as count, COUNT(DISTINCT source_ip) as unique_ips
        FROM honeyport_hits
        WHERE mitre_technique IS NOT NULL AND mitre_technique != 'N/A'
        GROUP BY mitre_technique
    ''')
    
    for row in cursor.fetchall():
        tech, count, ips = row
        if tech not in techniques:
            techniques[tech] = {'technique': tech, 'count': 0, 'unique_ips': 0, 'sources': []}
        techniques[tech]['count'] += count
        techniques[tech]['unique_ips'] += ips
        techniques[tech]['sources'].append('honeyport')
    
    # Canary hits
    cursor.execute('''
        SELECT mitre_technique, COUNT(*) as count, COUNT(DISTINCT src_ip) as unique_ips
        FROM canary_hits
        WHERE mitre_technique IS NOT NULL AND mitre_technique != 'N/A'
        GROUP BY mitre_technique
    ''')
    
    for row in cursor.fetchall():
        tech, count, ips = row
        if tech not in techniques:
            techniques[tech] = {'technique': tech, 'count': 0, 'unique_ips': 0, 'sources': []}
        techniques[tech]['count'] += count
        techniques[tech]['unique_ips'] += ips
        if 'canary' not in techniques[tech]['sources']:
            techniques[tech]['sources'].append('canary')
    
    conn.close()
    
    # Ordina per count decrescente
    result = sorted(techniques.values(), key=lambda x: x['count'], reverse=True)
    
    return {
        'total_techniques': len(result),
        'techniques': result
    }


@router.get("/api/deception/mitre-timeline/{technique}")
async def get_mitre_timeline(technique: str):
    """
    Ritorna timeline dettagliata per una tecnica MITRE specifica.
    Include: eventi, stats giornaliere, IP unici, porte toccate.
    """
    import sqlite3
    from datetime import datetime, timedelta
    
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    events = []
    
    # Honeyport hits per questa tecnica
    cursor.execute('''
        SELECT timestamp, source_ip, dest_port, protocol, mitre_technique
        FROM honeyport_hits
        WHERE mitre_technique = ?
        ORDER BY timestamp ASC
    ''', (technique,))
    
    for row in cursor.fetchall():
        ts, src_ip, dest_port, protocol, mitre = row
        events.append({
            'timestamp': ts,
            'type': 'honeyport',
            'icon': '🚪',
            'source_ip': src_ip,
            'dest_port': dest_port,
            'protocol': protocol,
            'mitre_technique': mitre,
            'description': f'Honeyport :{dest_port} ({protocol})'
        })
    
    # Canary hits per questa tecnica
    cursor.execute('''
        SELECT ch.timestamp, ch.src_ip, ct.type, ch.mitre_technique
        FROM canary_hits ch
        LEFT JOIN canary_tokens ct ON ch.token_id = ct.id
        WHERE ch.mitre_technique = ?
        ORDER BY ch.timestamp ASC
    ''', (technique,))
    
    for row in cursor.fetchall():
        ts, src_ip, token_type, mitre = row
        events.append({
            'timestamp': ts,
            'type': 'canary',
            'icon': '🐤',
            'source_ip': src_ip,
            'token_type': token_type or 'unknown',
            'mitre_technique': mitre,
            'description': f'Canary token ({token_type or "unknown"})'
        })
    
    conn.close()
    
    # Calcola stats giornaliere (ultimi 30 giorni)
    daily_stats = {}
    unique_ips = set()
    ports_touched = set()
    
    for event in events:
        try:
            # Parse timestamp
            ts_str = event['timestamp']
            if 'T' in ts_str:
                ts_str = ts_str.split('T')[0]
            else:
                ts_str = ts_str.split(' ')[0]
            
            if ts_str not in daily_stats:
                daily_stats[ts_str] = 0
            daily_stats[ts_str] += 1
            
            unique_ips.add(event['source_ip'])
            if event.get('dest_port'):
                ports_touched.add(event['dest_port'])
        except:
            pass
    
    return {
        'technique': technique,
        'total_events': len(events),
        'unique_ips': len(unique_ips),
        'unique_ips_list': sorted(list(unique_ips)),
        'ports_touched': sorted(list(ports_touched)),
        'daily_stats': daily_stats,
        'events': events
    }


# ============================================================
# FASE 10: Rules Editor API
# ============================================================

@router.get("/api/deception/honeyports/rules")
async def get_honeyport_rules():
    """
    Ritorna tutte le regole honeyport configurate con dettagli completi.
    """
    import json
    import sqlite3
    from pathlib import Path
    
    config_path = '/opt/nanobot/config.json'
    state_file = '/opt/nanobot/data/listener_state.json'
    
    # Leggi config
    try:
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        honey_ports = config.get('deception', {}).get('honey_ports', [])
    except:
        honey_ports = []
    
    # Leggi stato listener
    try:
        with open(state_file, 'r') as f:
            state = json.load(f)
        active_ports = state.get('active_ports', [])
    except:
        active_ports = []
    
    # Definizioni default protocolli
    default_protocols = {
        22: {'protocol': 'SSH', 'banner': 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5', 'mitre': 'T1021'},
        23: {'protocol': 'Telnet', 'banner': 'Ubuntu 20.04.6 LTS\nlogin:', 'mitre': 'T1021'},
        80: {'protocol': 'HTTP', 'banner': 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n', 'mitre': 'T1190'},
        443: {'protocol': 'HTTPS', 'banner': 'HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n', 'mitre': 'T1190'},
        3306: {'protocol': 'MySQL', 'banner': '5.7.40-0ubuntu0.18.04.1', 'mitre': 'T1505.003'},
        5432: {'protocol': 'PostgreSQL', 'banner': 'PostgreSQL 12.13', 'mitre': 'T1505.003'},
        6379: {'protocol': 'Redis', 'banner': '+OK', 'mitre': 'T1505.003'},
        8080: {'protocol': 'HTTP', 'banner': 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n', 'mitre': 'T1190'},
        1433: {'protocol': 'MSSQL', 'banner': 'Microsoft SQL Server 2019', 'mitre': 'T1505.003'},
        3389: {'protocol': 'RDP', 'banner': 'RDP', 'mitre': 'T1021.001'},
        5900: {'protocol': 'VNC', 'banner': 'RFB 003.008', 'mitre': 'T1021.005'},
    }
    
    # Costruisci lista regole
    rules = []
    for port in honey_ports:
        default = default_protocols.get(port, {'protocol': 'Custom', 'banner': '', 'mitre': 'N/A'})
        
        is_active = port in active_ports
        
        rules.append({
            'port': port,
            'protocol': default['protocol'],
            'banner': default['banner'],
            'mitre': default['mitre'],
            'active': is_active,
            'hits_count': 0,  # TODO: contare da DB
            'last_hit': None  # TODO: ultimo hit
        })
    
    # Ordina per porta
    rules.sort(key=lambda x: x['port'])
    
    return {
        'total_rules': len(rules),
        'active_count': sum(1 for r in rules if r['active']),
        'rules': rules
    }


@router.post("/api/deception/honeyports/validate-port")
async def validate_port(request: Request):
    """
    Valida se una porta è disponibile e valida.
    """
    import socket
    import json
    
    try:
        data = await request.json()
        port = int(data.get('port', 0))
        
        # Validazione range
        if port < 1 or port > 65535:
            return {'valid': False, 'error': 'Porta fuori range (1-65535)'}
        
        # Porte privilegiate richiedono root
        if port < 1024:
            return {'valid': True, 'warning': 'Porta privilegiata (<1024), richiede root'}
        
        # Test binding
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            sock.bind(('0.0.0.0', port))
            sock.close()
            return {'valid': True, 'message': f'Porta {port} disponibile'}
        except OSError as e:
            if e.errno == 98:  # Address already in use
                return {'valid': False, 'error': f'Porta {port} già in uso'}
            else:
                return {'valid': False, 'error': str(e)}
        
    except Exception as e:
        return {'valid': False, 'error': str(e)}


@router.post("/api/deception/honeyports/rules")
async def add_honeyport_rule(request: Request):
    """
    Aggiunge una nuova regola honeyport con dettagli completi.
    Triggera restart listener.
    """
    import json
    import socket
    from pathlib import Path
    
    try:
        data = await request.json()
        port = int(data.get('port', 0))
        protocol = data.get('protocol', 'Custom')
        banner = data.get('banner', '')
        mitre = data.get('mitre', 'N/A')
        
        # Validazione
        if port < 1 or port > 65535:
            return {'success': False, 'error': 'Porta fuori range (1-65535)'}
        
        # Test binding
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            sock.bind(('0.0.0.0', port))
            sock.close()
        except OSError as e:
            if e.errno == 98:
                return {'success': False, 'error': f'Porta {port} già in uso'}
            else:
                return {'success': False, 'error': str(e)}
        
        # Leggi config
        config_path = '/opt/nanobot/config.json'
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        if 'deception' not in config:
            config['deception'] = {}
        
        ports = config['deception'].get('honey_ports', [])
        
        if port in ports:
            return {'success': False, 'error': f'Porta {port} già configurata'}
        
        # Aggiungi porta
        ports.append(port)
        config['deception']['honey_ports'] = sorted(ports)
        
        # Salva config
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)
        
        # Trigger restart listener
        cmd_file = '/opt/nanobot/data/listener_commands.json'
        with open(cmd_file, 'w') as f:
            json.dump({'action': 'restart', 'timestamp': str(datetime.now())}, f)
        
        return {
            'success': True,
            'message': f'Porta {port} ({protocol}) aggiunta',
            'restart_triggered': True
        }
        
    except Exception as e:
        return {'success': False, 'error': str(e)}


@router.delete("/api/deception/honeyports/rules/{port}")
async def delete_honeyport_rule(port: int):
    """
    Rimuove una regola honeyport.
    Triggera restart listener.
    """
    import json
    from pathlib import Path
    
    try:
        # Leggi config
        config_path = '/opt/nanobot/config.json'
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        ports = config.get('deception', {}).get('honey_ports', [])
        
        if port not in ports:
            return {'success': False, 'error': f'Porta {port} non trovata'}
        
        # Rimuovi porta
        ports.remove(port)
        config['deception']['honey_ports'] = sorted(ports)
        
        # Salva config
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)
        
        # Trigger restart listener
        cmd_file = '/opt/nanobot/data/listener_commands.json'
        with open(cmd_file, 'w') as f:
            json.dump({'action': 'restart', 'timestamp': str(datetime.now())}, f)
        
        return {
            'success': True,
            'message': f'Porta {port} rimossa',
            'restart_triggered': True
        }
        
    except Exception as e:
        return {'success': False, 'error': str(e)}


@router.put("/api/deception/honeyports/rules/{port}")
async def update_honeyport_rule(port: int, request: Request):
    """
    Aggiorna una regola honeyport esistente (protocollo/banner/mitre).
    """
    import json
    from pathlib import Path
    
    try:
        data = await request.json()
        protocol = data.get('protocol', 'Custom')
        banner = data.get('banner', '')
        mitre = data.get('mitre', 'N/A')
        
        # Leggi config
        config_path = '/opt/nanobot/config.json'
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        ports = config.get('deception', {}).get('honey_ports', [])
        
        if port not in ports:
            return {'success': False, 'error': f'Porta {port} non trovata'}
        
        # TODO: salvare protocol/banner/mitre personalizzati in config
        # Per ora, i default sono hardcoded in get_honeyport_rules
        
        # Trigger restart listener
        cmd_file = '/opt/nanobot/data/listener_commands.json'
        with open(cmd_file, 'w') as f:
            json.dump({'action': 'restart', 'timestamp': str(datetime.now())}, f)
        
        return {
            'success': True,
            'message': f'Porta {port} aggiornata',
            'restart_triggered': True
        }
        
    except Exception as e:
        return {'success': False, 'error': str(e)}


# ============================================================
# FASE 11: IP Reputation API
# ============================================================

@router.get("/api/deception/ip-reputation/stats")
async def get_ip_reputation_stats():
    """Stats globali su reputazioni calcolate"""
    try:
        import sys
        sys.path.insert(0, '/opt/nanobot')
        from modules.ip_reputation import load_cache
        
        cache = load_cache()
        
        if not cache:
            return {
                'total_cached': 0,
                'by_level': {},
                'top_threats': [],
                'avg_score': 0
            }
        
        # Raggruppa per level
        by_level = {}
        for ip, data in cache.items():
            level = data.get('level', 'unknown')
            by_level[level] = by_level.get(level, 0) + 1
        
        # Top threats (score più alto)
        sorted_ips = sorted(cache.items(), key=lambda x: x[1].get('score', 0), reverse=True)
        top_threats = [{'ip': ip, **data} for ip, data in sorted_ips[:10]]
        
        # Score medio
        scores = [d.get('score', 0) for d in cache.values()]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0
        
        # Tor + Cloud count
        tor_count = sum(1 for d in cache.values() if d.get('is_tor'))
        cloud_count = sum(1 for d in cache.values() if d.get('is_cloud'))
        
        return {
            'total_cached': len(cache),
            'by_level': by_level,
            'top_threats': top_threats,
            'avg_score': avg_score,
            'tor_exit_nodes': tor_count,
            'cloud_providers': cloud_count
        }
    except Exception as e:
        return {'error': str(e)}


@router.get("/api/deception/ip-reputation/{ip}")
async def get_ip_reputation(ip: str):
    """Ritorna reputation per IP specifico"""
    try:
        import sys
        sys.path.insert(0, '/opt/nanobot')
        from modules.ip_reputation import get_reputation
        
        result = get_reputation(ip)
        return result
    except Exception as e:
        return {'error': str(e), 'ip': ip}


@router.post("/api/deception/ip-reputation/batch")
async def get_ip_reputation_batch(request: Request):
    """Ritorna reputation per lista IP (batch)"""
    try:
        import sys
        sys.path.insert(0, '/opt/nanobot')
        from modules.ip_reputation import batch_reputation
        
        data = await request.json()
        ip_list = data.get('ips', [])
        
        if not ip_list:
            return {'error': 'Lista IP vuota'}
        
        # Limita a 50 IP per richiesta
        if len(ip_list) > 50:
            ip_list = ip_list[:50]
        
        results = batch_reputation(ip_list)
        
        # Aggiungi stats aggregate
        scores = [r['score'] for r in results.values()]
        critical_count = sum(1 for r in results.values() if r['level'] == 'critical')
        high_count = sum(1 for r in results.values() if r['level'] == 'high')
        
        return {
            'results': results,
            'total': len(results),
            'avg_score': round(sum(scores) / len(scores), 1) if scores else 0,
            'max_score': max(scores) if scores else 0,
            'critical_count': critical_count,
            'high_count': high_count
        }
    except Exception as e:
        return {'error': str(e)}




# ============================================================
# FASE 12: Attack Correlation Graph API
# ============================================================
@router.get("/api/deception/correlation-graph")
async def get_correlation_graph():
    """
    Ritorna dati per force-directed graph:
    - Nodi: IP (attaccanti), MITRE (tecniche), Country (paesi)
    - Edges: relazioni tra entità
    """
    import sqlite3
    import json
    from pathlib import Path
    
    nodes = []
    edges = []
    ip_nodes = {}
    mitre_nodes = {}
    country_nodes = {}
    
    # Carica reputation cache per colori
    rep_cache = {}
    try:
        with open('/opt/nanobot/data/ip_reputation_cache.json', 'r') as f:
            rep_cache = json.load(f)
    except:
        pass
    
    # Carica geo cache per paesi
    geo_cache = {}
    try:
        with open('/opt/nanobot/data/geo_cache.json', 'r') as f:
            geo_cache = json.load(f)
    except:
        pass
    
    conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
    cursor = conn.cursor()
    
    # ===== 1. NODI IP (attaccanti) =====
    cursor.execute('''
        SELECT source_ip, COUNT(*) as count, 
               GROUP_CONCAT(DISTINCT mitre_technique) as techniques,
               GROUP_CONCAT(DISTINCT dest_port) as ports
        FROM honeyport_hits 
        WHERE source_ip != '127.0.0.1'
        GROUP BY source_ip
    ''')
    
    for row in cursor.fetchall():
        ip, count, techniques, ports = row
        techniques_list = techniques.split(',') if techniques else []
        ports_list = ports.split(',') if ports else []
        
        # Threat level da reputation cache
        rep = rep_cache.get(ip, {})
        threat_level = rep.get('level', 'unknown')
        threat_score = rep.get('score', 0)
        color = rep.get('color', '#6b7280')
        icon = rep.get('icon', '⚪')
        
        # Paese da geo cache
        geo = geo_cache.get(ip, {})
        country = geo.get('country', 'Unknown')
        country_code = geo.get('countryCode', 'XX')
        
        node_id = f'ip_{ip}'
        nodes.append({
            'id': node_id,
            'type': 'ip',
            'label': ip,
            'count': count,
            'techniques': techniques_list,
            'ports': ports_list,
            'threat_level': threat_level,
            'threat_score': threat_score,
            'color': color,
            'icon': icon,
            'country': country,
            'country_code': country_code,
            'radius': max(8, min(20, 8 + count * 2))
        })
        ip_nodes[ip] = node_id
        
        # Edge IP → Country
        if country != 'Unknown':
            if country not in country_nodes:
                country_nodes[country] = f'country_{country_code}'
                nodes.append({
                    'id': country_nodes[country],
                    'type': 'country',
                    'label': country,
                    'country_code': country_code,
                    'count': 0,
                    'radius': 12
                })
            
            edges.append({
                'source': node_id,
                'target': country_nodes[country],
                'type': 'located_in',
                'weight': count
            })
            
            country_nodes_count = country_nodes.get(country + '_count', 0)
            country_nodes[country + '_count'] = country_nodes_count + count
    
    # Aggiorna count paesi
    for country, node_id in country_nodes.items():
        if country.endswith('_count'):
            continue
        count_key = country + '_count'
        if count_key in country_nodes:
            for node in nodes:
                if node['id'] == node_id:
                    node['count'] = country_nodes[count_key]
                    break
    
    # ===== 2. NODI MITRE (tecniche) =====
    cursor.execute('''
        SELECT mitre_technique, COUNT(*) as count,
               COUNT(DISTINCT source_ip) as unique_ips
        FROM honeyport_hits 
        WHERE mitre_technique IS NOT NULL AND source_ip != '127.0.0.1'
        GROUP BY mitre_technique
    ''')
    
    for row in cursor.fetchall():
        technique, count, unique_ips = row
        
        node_id = f'mitre_{technique}'
        nodes.append({
            'id': node_id,
            'type': 'mitre',
            'label': technique,
            'count': count,
            'unique_ips': unique_ips,
            'radius': max(10, min(25, 10 + unique_ips * 3))
        })
        mitre_nodes[technique] = node_id
    
    # ===== 3. EDGES IP → MITRE =====
    cursor.execute('''
        SELECT source_ip, mitre_technique, COUNT(*) as count
        FROM honeyport_hits 
        WHERE source_ip != '127.0.0.1' AND mitre_technique IS NOT NULL
        GROUP BY source_ip, mitre_technique
    ''')
    
    for row in cursor.fetchall():
        ip, technique, count = row
        if ip in ip_nodes and technique in mitre_nodes:
            edges.append({
                'source': ip_nodes[ip],
                'target': mitre_nodes[technique],
                'type': 'uses_technique',
                'weight': count
            })
    
    # ===== 4. Canary hits (aggiungi IP anche se senza MITRE) =====
    cursor.execute('''
        SELECT ch.src_ip, COUNT(*) as count, ct.type as token_type
        FROM canary_hits ch
        LEFT JOIN canary_tokens ct ON ch.token_id = ct.id
        WHERE ch.src_ip != '127.0.0.1'
        GROUP BY ch.src_ip
    ''')
    
    for row in cursor.fetchall():
        ip, count, token_type = row
        if ip not in ip_nodes:
            rep = rep_cache.get(ip, {})
            geo = geo_cache.get(ip, {})
            
            node_id = f'ip_{ip}'
            nodes.append({
                'id': node_id,
                'type': 'ip',
                'label': ip,
                'count': count,
                'techniques': [],
                'ports': [],
                'threat_level': rep.get('level', 'unknown'),
                'threat_score': rep.get('score', 0),
                'color': rep.get('color', '#6b7280'),
                'icon': rep.get('icon', '⚪'),
                'country': geo.get('country', 'Unknown'),
                'country_code': geo.get('countryCode', 'XX'),
                'radius': max(8, min(20, 8 + count * 2))
            })
            ip_nodes[ip] = node_id
    
    conn.close()
    
    # Stats
    ip_count = sum(1 for n in nodes if n['type'] == 'ip')
    mitre_count = sum(1 for n in nodes if n['type'] == 'mitre')
    country_count = sum(1 for n in nodes if n['type'] == 'country')
    
    return {
        'nodes': nodes,
        'edges': edges,
        'stats': {
            'total_nodes': len(nodes),
            'ip_nodes': ip_count,
            'mitre_nodes': mitre_count,
            'country_nodes': country_count,
            'total_edges': len(edges)
        }
    }


# ============================================================
# ============================================================

# ============================================================
# FASE 13: Simulate Hit (per test real-time graph)
# ============================================================
@router.post("/api/deception/honeyports/simulate-hit")
async def simulate_hit(request: Request):
    """Simula un hit honeypot da IP specifico per test real-time."""
    import sqlite3
    from datetime import datetime
    import traceback

    try:
        data = await request.json()
        ip = data.get('ip', '1.2.3.4')
        port = int(data.get('port', 22))
        protocol = data.get('protocol', 'SSH')
        mitre = data.get('mitre', 'T1021')

        if not ip or ip == '127.0.0.1':
            return {'success': False, 'error': 'IP deve essere diverso da 127.0.0.1'}

        conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
        cur = conn.cursor()

        timestamp = datetime.now().isoformat()

        cur.execute(
            "INSERT INTO honeyport_hits "
            "(timestamp, source_ip, source_port, dest_port, protocol, mitre_technique, auto_pivot_detected) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (timestamp, ip, 12345, port, protocol, mitre, 0)
        )

        hit_id = cur.lastrowid
        conn.commit()
        conn.close()

        return {
            'success': True,
            'message': 'Hit simulato: ' + ip + ':' + str(port) + ' (' + protocol + ')',
            'hit_id': hit_id,
            'timestamp': timestamp
        }

    except Exception as e:
        traceback.print_exc()
        return {'success': False, 'error': str(e)}


@router.post("/api/deception/honeyports/simulate-random")
async def simulate_random_hit():
    """Simula hit casuale da IP realistici per demo real-time graph."""
    import sqlite3
    import random
    from datetime import datetime
    import traceback

    try:
        test_ips = [
            ('185.220.101.99', 'T1021', 22, 'SSH'),
            ('192.168.1.100', 'T1505.003', 3306, 'MySQL'),
            ('10.0.0.50', 'T1190', 8080, 'HTTP'),
            ('172.16.0.25', 'T1021.001', 3389, 'RDP'),
            ('203.0.113.42', 'T1021', 23, 'Telnet'),
        ]

        ip, mitre, port, protocol = random.choice(test_ips)

        conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
        cur = conn.cursor()

        timestamp = datetime.now().isoformat()
        source_port = random.randint(10000, 60000)

        cur.execute(
            "INSERT INTO honeyport_hits "
            "(timestamp, source_ip, source_port, dest_port, protocol, mitre_technique, auto_pivot_detected) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (timestamp, ip, source_port, port, protocol, mitre, 0)
        )

        hit_id = cur.lastrowid
        conn.commit()
        conn.close()

        return {
            'success': True,
            'message': 'Hit casuale: ' + ip + ':' + str(port) + ' (' + protocol + ')',
            'hit_id': hit_id,
            'ip': ip,
            'port': port,
            'protocol': protocol,
            'mitre': mitre,
            'timestamp': timestamp
        }

    except Exception as e:
        traceback.print_exc()
        return {'success': False, 'error': str(e)}


# ============================================================
# FASE 16: Cluster Detection API
# ============================================================
@router.get("/api/deception/correlation-clusters")
async def get_correlation_clusters():
    """
    Calcola cluster di IP con pattern simili usando DBSCAN.
    """
    import sqlite3
    import json
    import math
    import numpy as np
    from pathlib import Path
    from sklearn.cluster import DBSCAN
    from sklearn.preprocessing import StandardScaler
    
    try:
        conn = sqlite3.connect('/opt/nanobot/data/canary_tokens.db')
        cur = conn.cursor()
        
        sql = "SELECT source_ip, COUNT(*) as hit_count, GROUP_CONCAT(DISTINCT mitre_technique) as techniques, GROUP_CONCAT(DISTINCT dest_port) as ports, GROUP_CONCAT(DISTINCT protocol) as protocols FROM honeyport_hits WHERE source_ip != '127.0.0.1' GROUP BY source_ip"
        cur.execute(sql)
        
        ip_data = {}
        for row in cur.fetchall():
            ip, count, techniques, ports, protocols = row
            tech_set = set(techniques.split(',')) if techniques else set()
            port_set = set(ports.split(',')) if ports else set()
            proto_set = set(protocols.split(',')) if protocols else set()
            ip_data[ip] = {
                'ip': ip,
                'hit_count': count,
                'techniques': tech_set,
                'ports': port_set,
                'protocols': proto_set
            }
        
        conn.close()
        
        if len(ip_data) < 2:
            return {
                'success': True,
                'clusters': [],
                'noise': list(ip_data.keys()),
                'total_ips': len(ip_data),
                'total_clusters': 0,
                'noise_count': len(ip_data),
                'message': 'Troppi pochi IP per clustering (min 2)'
            }
        
        rep_cache = {}
        try:
            with open('/opt/nanobot/data/ip_reputation_cache.json', 'r') as f:
                rep_cache = json.load(f)
        except:
            pass
        
        geo_cache = {}
        try:
            with open('/opt/nanobot/data/geo_cache.json', 'r') as f:
                geo_cache = json.load(f)
        except:
            pass
        
        ips = list(ip_data.keys())
        
        all_techniques = set()
        for data in ip_data.values():
            all_techniques.update(data['techniques'])
        all_techniques = sorted(list(all_techniques))
        
        all_countries = set()
        for ip in ips:
            geo = geo_cache.get(ip, {})
            all_countries.add(geo.get('country', 'Unknown'))
        all_countries = sorted(list(all_countries))
        
        features = []
        for ip in ips:
            data = ip_data[ip]
            rep = rep_cache.get(ip, {})
            geo = geo_cache.get(ip, {})
            
            fv = []
            fv.append(rep.get('score', 0) / 100.0)
            fv.append(math.log1p(data['hit_count']) / 5.0)
            fv.append(len(data['techniques']) / max(1, len(all_techniques)))
            fv.append(min(len(data['ports']) / 10.0, 1.0))
            
            for tech in all_techniques[:5]:
                fv.append(1.0 if tech in data['techniques'] else 0.0)
            
            country = geo.get('country', 'Unknown')
            for c in all_countries[:5]:
                fv.append(1.0 if c == country else 0.0)
            
            features.append(fv)
        
        X = np.array(features)
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        
        dbscan = DBSCAN(eps=1.8, min_samples=2, metric='euclidean')
        cluster_labels = dbscan.fit_predict(X_scaled)
        
        clusters = {}
        noise = []
        
        for i, ip in enumerate(ips):
            label = int(cluster_labels[i])
            
            if label == -1:
                noise.append(ip)
            else:
                if label not in clusters:
                    clusters[label] = {
                        'id': label,
                        'name': 'Cluster ' + str(label + 1),
                        'ips': [],
                        'threat_scores': [],
                        'techniques': set(),
                        'countries': set(),
                        'country_codes': {},
                        'total_hits': 0
                    }
                
                rep = rep_cache.get(ip, {})
                geo = geo_cache.get(ip, {})
                
                clusters[label]['ips'].append(ip)
                clusters[label]['threat_scores'].append(rep.get('score', 0))
                clusters[label]['techniques'].update(ip_data[ip]['techniques'])
                clusters[label]['countries'].add(geo.get('country', 'Unknown'))
                clusters[label]['country_codes'][geo.get('country', 'Unknown')] = geo.get('countryCode', 'XX')
                clusters[label]['total_hits'] += ip_data[ip]['hit_count']
        
        for cluster in clusters.values():
            cluster['techniques'] = sorted(list(cluster['techniques']))
            cluster['countries'] = sorted(list(cluster['countries']))
            cluster['country_codes'] = dict(cluster['country_codes'])
            scores = cluster['threat_scores']
            cluster['avg_threat'] = round(sum(scores) / len(scores), 1) if scores else 0
            cluster['size'] = len(cluster['ips'])
            del cluster['threat_scores']
        
        sorted_clusters = sorted(clusters.values(), key=lambda x: x['size'], reverse=True)
        
        cluster_colors = ['#ef4444', '#f97316', '#f59e0b', '#10b981', '#3b82f6', '#8b5cf6', '#ec4899']
        for i, cluster in enumerate(sorted_clusters):
            cluster['color'] = cluster_colors[i % len(cluster_colors)]
        
        return {
            'success': True,
            'clusters': sorted_clusters,
            'noise': noise,
            'total_ips': len(ips),
            'total_clusters': len(sorted_clusters),
            'noise_count': len(noise),
            'algorithm': 'DBSCAN',
            'parameters': {'eps': 1.5, 'min_samples': 2}
        }
        
    except Exception as e:
        import traceback
        return {
            'success': False,
            'error': str(e),
            'traceback': traceback.format_exc()
        }


# ============================================================
# FASE 17: SOAR API (Security Orchestration, Automation, Response)
# ============================================================

@router.get("/api/soar/status")
async def get_soar_status():
    """Ritorna stato SOAR"""
    from modules.soar_engine import get_status
    return get_status()


@router.post("/api/soar/ban-ip")
async def ban_ip_api(request: Request):
    """Banna un IP manualmente"""
    from modules.soar_engine import ban_ip
    
    data = await request.json()
    ip = data.get('ip')
    reason = data.get('reason', 'Ban manuale')
    duration = data.get('duration_hours')
    
    if not ip:
        return {'success': False, 'error': 'IP richiesto'}
    
    result = ban_ip(ip, reason, duration)
    return result


@router.post("/api/soar/unban-ip")
async def unban_ip_api(request: Request):
    """Rimuove ban da un IP"""
    from modules.soar_engine import unban_ip
    
    data = await request.json()
    ip = data.get('ip')
    
    if not ip:
        return {'success': False, 'error': 'IP richiesto'}
    
    return unban_ip(ip)


@router.post("/api/soar/whitelist-add")
async def whitelist_add_api(request: Request):
    """Aggiunge IP a whitelist"""
    from modules.soar_engine import add_to_whitelist
    
    data = await request.json()
    ip = data.get('ip')
    reason = data.get('reason', '')
    
    if not ip:
        return {'success': False, 'error': 'IP richiesto'}
    
    return add_to_whitelist(ip, reason)


@router.post("/api/soar/whitelist-remove")
async def whitelist_remove_api(request: Request):
    """Rimuove IP da whitelist"""
    from modules.soar_engine import remove_from_whitelist
    
    data = await request.json()
    ip = data.get('ip')
    
    if not ip:
        return {'success': False, 'error': 'IP richiesto'}
    
    return remove_from_whitelist(ip)


@router.post("/api/soar/config")
async def update_soar_config(request: Request):
    """Aggiorna configurazione SOAR"""
    from modules.soar_engine import load_config, save_config
    
    data = await request.json()
    config = load_config()
    
    # Aggiorna solo campi presenti
    for key in ['enabled', 'auto_ban_threshold', 'ban_duration_hours']:
        if key in data:
            config[key] = data[key]
    
    if 'notifications' in data:
        config['notifications'].update(data['notifications'])
    
    save_config(config)
    
    return {'success': True, 'message': 'Configurazione aggiornata', 'config': config}


@router.post("/api/soar/test-notification")
async def test_notification(request: Request):
    """Test notifica"""
    from modules.soar_engine import send_notification
    
    data = await request.json()
    channel = data.get('channel', 'telegram')
    
    send_notification(
        '🧪 Test SOAR',
        'Notifica di test da Nanobot SOAR',
        {'test': True, 'channel': channel}
    )
    
    return {'success': True, 'message': f'Notifica {channel} inviata'}


@router.post("/api/soar/process-hit")
async def process_hit_api(request: Request):
    """
    Processa un nuovo hit tramite SOAR Event Engine
    Riceve hit dal flusso SSE e applica decisione automatica
    """
    try:
        data = await request.json()
        hit = data.get('hit', data)
        
        # Importa SOAR Event Engine
        import sys
        sys.path.insert(0, '/opt/nanobot')
        from modules.soar_event_engine import process_new_hit
        
        # Processa hit
        result = process_new_hit(hit)
        
        return JSONResponse({
            'success': True,
            'decision': result.get('decision'),
            'action_taken': result.get('action_taken'),
            'ip': result.get('ip'),
            'details': result
        })
    except Exception as e:
        logger.error(f"Errore process-hit: {e}")
        return JSONResponse(
            status_code=500,
            content={'success': False, 'error': str(e)}
        )

@router.get("/api/soar/sse")
async def soar_sse():
    """
    Server-Sent Events per aggiornamenti real-time pannello SOAR
    """
    from fastapi.responses import StreamingResponse
    import asyncio
    import json

    async def event_generator():
        msg = json.dumps({"type": "connected", "message": "SOAR SSE connesso"})
        yield "data: " + msg + chr(10) + chr(10)

        last_bans = {}
        last_whitelist = []
        last_config = {}

        while True:
            try:
                from modules.soar_engine import load_bans, load_whitelist, load_config

                current_bans = load_bans()
                current_whitelist = load_whitelist()
                current_config = load_config()

                if current_bans != last_bans:
                    msg = json.dumps({"type": "bans_updated", "bans": current_bans})
                    yield "data: " + msg + chr(10) + chr(10)
                    last_bans = current_bans

                if current_whitelist != last_whitelist:
                    msg = json.dumps({"type": "whitelist_updated", "whitelist": current_whitelist})
                    yield "data: " + msg + chr(10) + chr(10)
                    last_whitelist = current_whitelist

                if current_config != last_config:
                    msg = json.dumps({"type": "config_updated", "config": current_config})
                    yield "data: " + msg + chr(10) + chr(10)
                    last_config = current_config

                await asyncio.sleep(2)
            except Exception as e:
                logger.error(f"Errore SOAR SSE: {e}")
                await asyncio.sleep(5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive"
        }
    )


@router.post("/api/canary/rotate")
async def rotate_canary_tokens():
    """Ruota token scaduti manualmente (FASE 24 Step 3)"""
    try:
        from modules.canary_tokens import get_canary_engine
        engine = get_canary_engine()
        result = engine.rotate_expired_tokens()
        return {"status": "ok", "result": result}
    except Exception as e:
        return {"status": "error", "error": str(e)}



# ═══════════════════════════════════════════════════════════════
# FASE 24 Step 4: Attacker Behavior Profiler API
# ═══════════════════════════════════════════════════════════════

@router.get("/api/deception/attackers/profiles")
async def get_attacker_profiles(limit: int = 50):
    """Ritorna profili di tutti gli attaccanti"""
    from modules.attacker_profiler import get_attacker_profiler
    profiler = get_attacker_profiler()
    profiles = profiler.get_all_profiles(limit=limit)
    return {"profiles": profiles, "total": len(profiles)}


@router.get("/api/deception/attackers/profile/{ip}")
async def get_attacker_profile(ip: str):
    """Ritorna profilo dettagliato di un IP"""
    from modules.attacker_profiler import get_attacker_profiler
    profiler = get_attacker_profiler()
    profile = profiler.profile_attacker(ip)
    return profile


@router.get("/api/deception/attackers/categories")
async def get_attacker_categories():
    """Ritorna statistiche aggregate per categoria"""
    from modules.attacker_profiler import get_attacker_profiler
    profiler = get_attacker_profiler()
    stats = profiler.get_category_stats()
    return {"categories": stats}


@router.get("/api/deception/attackers/top-risk")
async def get_top_risk_attackers(limit: int = 10):
    """Ritorna top attackers per risk level + behavior score"""
    from modules.attacker_profiler import get_attacker_profiler
    profiler = get_attacker_profiler()
    profiles = profiler.get_all_profiles(limit=100)
    # Filtra solo HIGH e CRITICAL
    high_risk = [p for p in profiles if p["risk_level"] in ["HIGH", "CRITICAL"]]
    return {"attackers": high_risk[:limit], "total": len(high_risk)}


# ═══════════════════════════════════════════════════════════════
# FASE 24 Step 5: Adaptive Lure System API
# ═══════════════════════════════════════════════════════════════

@router.get("/api/deception/lures/recommend/{ip}")
async def recommend_adaptive_lure(ip: str):
    """Raccomanda esca adattiva per un IP"""
    from modules.adaptive_lures import get_adaptive_lures
    system = get_adaptive_lures()
    return system.recommend_lure(ip)


@router.post("/api/deception/lures/deploy")
async def deploy_adaptive_lure(request: Request):
    """Deploya esca adattiva per un IP"""
    from modules.adaptive_lures import get_adaptive_lures
    body = await request.json()
    ip = body.get('ip')
    auto_deploy = body.get('auto_deploy', False)

    if not ip:
        return {"status": "error", "error": "IP mancante"}

    system = get_adaptive_lures()
    return system.deploy_adaptive_lure(ip, auto_deploy=auto_deploy)


@router.get("/api/deception/lures/suggestions")
async def suggest_lures(limit: int = 10):
    """Suggerisce esche per top attackers"""
    from modules.adaptive_lures import get_adaptive_lures
    system = get_adaptive_lures()
    return system.suggest_lures_for_top_attackers(limit=limit)


@router.get("/api/deception/lures/stats")
async def get_lure_stats():
    """Statistiche lure deployate adattivamente"""
    from modules.adaptive_lures import get_adaptive_lures
    system = get_adaptive_lures()
    return system.get_lure_stats()


@router.get("/api/whitelist/unified")
async def get_unified_whitelist():
    """
    Aggrega soc_whitelist.json e detection_whitelist.json in un formato unico.
    Ritorna: {"status": "ok", "items": [{"ip": "...", "source": "...", "reason": "..."}]}
    """
    import json
    import os
    
    base_dir = "/opt/nanobot/config"
    items = []
    
    # 1. Leggi SOC Whitelist (Lista di Stringhe)
    soc_file = os.path.join(base_dir, "soc_whitelist.json")
    if os.path.exists(soc_file):
        try:
            with open(soc_file, 'r') as f:
                data = json.load(f)
            for ip in data.get("whitelisted_ips", []):
                items.append({
                    "ip": ip,
                    "source": "SOC_INFRA",
                    "reason": "Trusted Infrastructure Node",
                    "category": "infrastructure"
                })
        except Exception as e:
            logger.error(f"Errore lettura {soc_file}: {e}")

    # 2. Leggi Detection Whitelist (Lista di Oggetti)
    det_file = os.path.join(base_dir, "detection_whitelist.json")
    if os.path.exists(det_file):
        try:
            with open(det_file, 'r') as f:
                data = json.load(f)
            for entry in data.get("whitelisted_ips", []):
                # Gestisce sia stringhe che dict per sicurezza futura
                if isinstance(entry, str):
                    ip_val = entry
                    reason_val = "Manual Entry"
                    service_val = "Unknown"
                else:
                    ip_val = entry.get("ip")
                    reason_val = entry.get("reason", "Detection False Positive Reduction")
                    service_val = entry.get("service", "General")
                
                if ip_val:
                    items.append({
                        "ip": ip_val,
                        "source": "DETECTION_ENGINE",
                        "reason": reason_val,
                        "service": service_val,
                        "category": "detection"
                    })
        except Exception as e:
            logger.error(f"Errore lettura {det_file}: {e}")

    return {
        "status": "ok",
        "count": len(items),
        "whitelist": items
    }


# ============================================================
# API: GLOBAL THREAT TIMELINE (Aggregato Deception)
# ============================================================

@router.get("/api/timeline/stats")
async def get_global_timeline_stats(days: int = 90):
    """Calcola statistiche aggregate per gli ultimi N giorni."""
    from datetime import datetime, timedelta
    import json
    import sqlite3
    
    now = datetime.utcnow()
    start_date = now - timedelta(days=days)
    
    total_hits = 0
    daily_counts = {} # key: YYYY-MM-DD, value: count
    
    # 1. Canary Hits (SQLite)
    try:
        db_path = '/opt/nanobot/data/canary_tokens.db'
        if os.path.exists(db_path):
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT timestamp FROM canary_hits WHERE timestamp >= ?", 
                           (start_date.strftime('%Y-%m-%dT%H:%M:%S'),))
            for row in cursor.fetchall():
                ts_str = row[0]
                try:
                    # Parse ISO o standard string
                    if 'T' in ts_str:
                        dt_obj = datetime.fromisoformat(ts_str.replace('Z', ''))
                    else:
                        dt_obj = datetime.strptime(ts_str.split('.')[0], '%Y-%m-%d %H:%M:%S')
                    
                    date_key = dt_obj.strftime('%Y-%m-%d')
                    daily_counts[date_key] = daily_counts.get(date_key, 0) + 1
                    total_hits += 1
                except: pass
            conn.close()
    except Exception as e:
        logger.error(f"Timeline stats canary error: {e}")

    # 2. Honey Ports Hits (JSON)
    try:
        honey_file = '/opt/nanobot/data/honey_hits.json'
        if os.path.exists(honey_file):
            with open(honey_file, 'r') as f:
                data = json.load(f)
            for ip, hits in data.items():
                for hit in hits:
                    ts_str = hit.get('timestamp', '')
                    try:
                        if 'T' in ts_str:
                            dt_obj = datetime.fromisoformat(ts_str.replace('Z', '').split('.')[0])
                        else:
                            dt_obj = datetime.strptime(ts_str.split('.')[0], '%Y-%m-%d %H:%M:%S')
                        
                        if dt_obj >= start_date:
                            date_key = dt_obj.strftime('%Y-%m-%d')
                            daily_counts[date_key] = daily_counts.get(date_key, 0) + 1
                            total_hits += 1
                    except: pass
    except Exception as e:
        logger.error(f"Timeline stats honey error: {e}")

    # 3. Fake HTTP Hits (JSONL)
    try:
        fake_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
        if os.path.exists(fake_file):
            with open(fake_file, 'r') as f:
                for line in f:
                    try:
                        obj = json.loads(line.strip())
                        ts_str = obj.get('timestamp', '')
                        if not ts_str: continue
                        
                        # Supporta formati misti
                        clean_ts = ts_str.replace(' ', 'T').split('.')[0]
                        dt_obj = datetime.fromisoformat(clean_ts)
                        
                        if dt_obj >= start_date:
                            date_key = dt_obj.strftime('%Y-%m-%d')
                            daily_counts[date_key] = daily_counts.get(date_key, 0) + 1
                            total_hits += 1
                    except: pass
    except Exception as e:
        logger.error(f"Timeline stats fakehttp error: {e}")

    # Calcolo Max Day e Media
    max_day_info = {"date": None, "count": 0}
    if daily_counts:
        max_date = max(daily_counts, key=daily_counts.get)
        max_day_info = {"date": max_date, "count": daily_counts[max_date]}
        
    avg_per_day = round(total_hits / days, 2) if days > 0 else 0

    # Calcolo Pattern Orari e Giornalieri
    hourly_counts = [0] * 24
    weekly_counts = [0] * 7 # 0=Domenica ... 6=Sabato
    
    # Iteriamo sui daily_counts per ricostruire gli orari? 
    # NO, abbiamo perso gli orari nel loop precedente perché usavamo solo date_key.
    # Dobbiamo rifare il parsing o salvare gli orari durante il primo passaggio.
    
    # RIFACCIAMO IL LOOP DI AGGREGAZIONE PER INCLUDERE HOUR/WEEKDAY
    # Per efficienza, facciamo un secondo scan leggero se necessario, 
    # oppure modifichiamo la logica sopra. 
    
    # APPROCCIO RAPIDO: Rifacciamo il conteggio orario/settimanale dai file/DB originali
    # È meno efficiente ma garantisce correttezza senza riscrivere tutta la logica complessa sopra.
    
    import json
    import sqlite3
    
    # Reset counters
    hourly_counts = [0] * 24
    weekly_counts = [0] * 7
    
    def add_to_patterns(dt_obj):
        h = dt_obj.hour
        w = dt_obj.weekday() # Monday=0, Sunday=6. JS spesso usa Lun-Dom. Adattiamo dopo.
        hourly_counts[h] += 1
        weekly_counts[w] += 1

    # 1. Canary
    try:
        db_path = '/opt/nanobot/data/canary_tokens.db'
        if os.path.exists(db_path):
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT timestamp FROM canary_hits WHERE timestamp >= ?", 
                           (start_date.strftime('%Y-%m-%dT%H:%M:%S'),))
            for row in cursor.fetchall():
                ts_str = row[0]
                try:
                    if 'T' in ts_str:
                        dt_obj = datetime.fromisoformat(ts_str.replace('Z', ''))
                    else:
                        dt_obj = datetime.strptime(ts_str.split('.')[0], '%Y-%m-%d %H:%M:%S')
                    add_to_patterns(dt_obj)
                except: pass
            conn.close()
    except: pass

    # 2. HoneyPorts
    try:
        honey_file = '/opt/nanobot/data/honey_hits.json'
        if os.path.exists(honey_file):
            with open(honey_file, 'r') as f:
                data = json.load(f)
            for ip, hits in data.items():
                for hit in hits:
                    ts_str = hit.get('timestamp', '')
                    try:
                        if 'T' in ts_str:
                            dt_obj = datetime.fromisoformat(ts_str.replace('Z', '').split('.')[0])
                        else:
                            dt_obj = datetime.strptime(ts_str.split('.')[0], '%Y-%m-%d %H:%M:%S')
                        if dt_obj >= start_date:
                            add_to_patterns(dt_obj)
                    except: pass
    except: pass

    # 3. FakeHTTP
    try:
        fake_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
        if os.path.exists(fake_file):
            with open(fake_file, 'r') as f:
                for line in f:
                    try:
                        obj = json.loads(line.strip())
                        ts_str = obj.get('timestamp', '')
                        if not ts_str: continue
                        clean_ts = ts_str.replace(' ', 'T').split('.')[0]
                        dt_obj = datetime.fromisoformat(clean_ts)
                        if dt_obj >= start_date:
                            add_to_patterns(dt_obj)
                    except: pass
    except: pass

    # Formatta per il Frontend
    # Hourly: [{hour: 0, count: X}, ...]
    hourly_pattern = [{"hour": i, "count": c} for i, c in enumerate(hourly_counts)]
    
    # Weekly: Python weekday() is Mon(0)..Sun(6). 
    # Let's map to Italian labels: Lun, Mar, Mer, Gio, Ven, Sab, Dom
    day_names_it = ["Lun", "Mar", "Mer", "Gio", "Ven", "Sab", "Dom"]
    # Reorder if needed based on standard ISO or specific UI requirement. 
    # Assuming UI expects index 0=Lun. Python 0=Mon. Perfect match.
    weekly_pattern = [{"day": day_names_it[i], "count": c} for i, c in enumerate(weekly_counts)]

    return {
        "total_hits": total_hits,
        "avg_per_day": avg_per_day,
        "max_day": max_day_info,
        "days_analyzed": days,
        "start_date": start_date.isoformat(),
        "end_date": now.isoformat(),
        "hourly_pattern": hourly_pattern,
        "weekly_pattern": weekly_pattern
    }


@router.get("/api/timeline/heatmap")
async def get_global_timeline_heatmap(days: int = 90, source: str = "all"):
    """Ritorna array giornaliero per grafico a linee/heatmap."""
    from datetime import datetime, timedelta
    import json
    import sqlite3
    
    now = datetime.utcnow()
    start_date = now - timedelta(days=days)
    
    # Inizializza tutti i giorni a 0
    result_data = []
    current_day = start_date
    while current_day <= now:
        result_data.append({
            "date": current_day.strftime('%Y-%m-%d'),
            "count": 0
        })
        current_day += timedelta(days=1)
        
    # Mappa indice data -> posizione nell'array per aggiornamento rapido
    date_index_map = {item["date"]: idx for idx, item in enumerate(result_data)}
    
    def increment_count(ts_str):
        try:
            clean_ts = ts_str.replace(' ', 'T').replace('Z', '').split('.')[0]
            dt_obj = datetime.fromisoformat(clean_ts)
            if dt_obj < start_date or dt_obj > now:
                return
            date_key = dt_obj.strftime('%Y-%m-%d')
            if date_key in date_index_map:
                result_data[date_index_map[date_key]]["count"] += 1
        except: pass

    # 1. Canary
    if source in ["all", "canary"]:
        try:
            db_path = '/opt/nanobot/data/canary_tokens.db'
            if os.path.exists(db_path):
                conn = sqlite3.connect(db_path)
                cursor = conn.cursor()
                cursor.execute("SELECT timestamp FROM canary_hits WHERE timestamp >= ?", 
                               (start_date.strftime('%Y-%m-%dT%H:%M:%S'),))
                for row in cursor.fetchall():
                    increment_count(row[0])
                conn.close()
        except: pass

    # 2. HoneyPorts
    if source in ["all", "honeyports"]:
        try:
            honey_file = '/opt/nanobot/data/honey_hits.json'
            if os.path.exists(honey_file):
                with open(honey_file, 'r') as f:
                    data = json.load(f)
                for ip, hits in data.items():
                    for hit in hits:
                        increment_count(hit.get('timestamp', ''))
        except: pass

    # 3. FakeHTTP
    if source in ["all", "fakehttp"]:
        try:
            fake_file = '/opt/nanobot/logs/fake_http_hits.jsonl'
            if os.path.exists(fake_file):
                with open(fake_file, 'r') as f:
                    for line in f:
                        try:
                            obj = json.loads(line.strip())
                            increment_count(obj.get('timestamp', ''))
                        except: pass
        except: pass

    return {"data": result_data}

