"""
RASP Dashboard Routes - API endpoints per la pagina RASP Engine.
Segue lo stesso pattern di auto_investigate_routes.py e phishing_routes.py.
"""
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from fastapi import APIRouter, Query
from functools import lru_cache

# GeoIP enrichment
try:
    from geoip2.database import Reader
    import atexit
    
    CITY_DB_PATH = "/opt/nanobot/data/GeoLite2-City.mmdb"
    ASN_DB_PATH = "/opt/nanobot/data/GeoLite2-ASN.mmdb"
    
    CITY_DB = None
    ASN_DB = None
    
    try:
        CITY_DB = Reader(CITY_DB_PATH)
        atexit.register(CITY_DB.close)
    except Exception as e:
        print(f"⚠️  GeoLite2-City non disponibile: {e}")
    
    try:
        ASN_DB = Reader(ASN_DB_PATH)
        atexit.register(ASN_DB.close)
    except Exception as e:
        print(f"⚠️  GeoLite2-ASN non disponibile: {e}")
        
except ImportError:
    CITY_DB = None
    ASN_DB = None

@lru_cache(maxsize=8192)
def get_geo_info(ip: str) -> dict:
    """Ottiene paese e ASN da MaxMind GeoLite2."""
    result = {"geo": None, "asn": None}
    
    # City/Country
    if CITY_DB:
        try:
            resp = CITY_DB.city(ip)
            country = resp.country.name or resp.country.iso_code
            city = resp.city.name
            if city and country:
                result["geo"] = f"{city}, {country}"
            elif country:
                result["geo"] = country
        except Exception:
            pass
    
    # ASN
    if ASN_DB:
        try:
            resp = ASN_DB.asn(ip)
            asn_num = resp.autonomous_system_number
            org = resp.autonomous_system_organization
            if asn_num and org:
                result["asn"] = f"AS{asn_num} - {org}"
            elif asn_num:
                result["asn"] = f"AS{asn_num}"
        except Exception:
            pass
    
    return result
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

router = APIRouter()
templates = Jinja2Templates(directory="web/templates")

# Path DB
DB_PATH = "data/nanobot_soc.db"

# Cache semplice per evitare query eccessive
_cache = {}
_CACHE_TTL = 10  # 10 secondi


def _cached(key, ttl=_CACHE_TTL):
    """Ritorna dati dalla cache se ancora validi."""
    if key in _cache:
        ts, data = _cache[key]
        if time.time() - ts < ttl:
            return data
    return None


def _store(key, data):
    """Salva dati nella cache."""
    _cache[key] = (time.time(), data)
    return data


def _query_db(query, params=(), fetchone=False):
    """Esegue una query SQLite in modo sicuro."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(query, params)
        result = cursor.fetchone() if fetchone else cursor.fetchall()
        conn.close()
        return result
    except Exception as e:
        return None


# ============================================================
# PAGINA HTML
# ============================================================
@router.get("/rasp_dashboard", response_class=HTMLResponse)
async def rasp_dashboard(request: Request):
    """Pagina RASP Dashboard."""
    return templates.TemplateResponse("rasp_dashboard.html", {"request": request})


# ============================================================
# API JSON ENDPOINTS
# ============================================================
@router.get("/api/rasp/stats")
async def api_rasp_stats():
    """Statistiche aggregate RASP Engine."""
    cached = _cached("rasp_stats")
    if cached:
        return cached

    now = datetime.utcnow()
    yesterday = (now - timedelta(hours=24)).isoformat() + "Z"
    week_ago = (now - timedelta(days=7)).isoformat() + "Z"

    # Totali per status
    rows = _query_db("SELECT status, COUNT(*) as cnt FROM bans GROUP BY status")
    status_counts = {r["status"]: r["cnt"] for r in rows} if rows else {}

    # Ultime 24h
    row = _query_db("SELECT COUNT(*) as cnt FROM bans WHERE timestamp > ?", (yesterday,), fetchone=True)
    last_24h = row["cnt"] if row else 0

    # Ultimi 7 giorni
    row = _query_db("SELECT COUNT(*) as cnt FROM bans WHERE timestamp > ?", (week_ago,), fetchone=True)
    last_7d = row["cnt"] if row else 0

    # Totale
    row = _query_db("SELECT COUNT(*) as cnt FROM bans", fetchone=True)
    total = row["cnt"] if row else 0

    # Manuali vs automatici
    row = _query_db("SELECT COUNT(*) as cnt FROM bans WHERE reason LIKE '%RASP%' OR reason LIKE '%manual%'", fetchone=True)
    manual = row["cnt"] if row else 0

    # Top IP
    top_ips = _query_db("""
        SELECT ip, COUNT(*) as cnt, MAX(timestamp) as last_seen
        FROM bans GROUP BY ip ORDER BY cnt DESC LIMIT 10
    """)

    # Severity distribution (basata sulla reason)
    severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    all_bans = _query_db("SELECT reason FROM bans")
    if all_bans:
        for b in all_bans:
            r = (b["reason"] or "").lower()
            if "critical" in r or "massive" in r:
                severity["critical"] += 1
            elif "recidivo" in r or "high" in r:
                severity["high"] += 1
            elif "manual" in r or "rasp" in r:
                severity["medium"] += 1
            else:
                severity["low"] += 1

    data = {
        "active": status_counts.get("ACTIVE", 0),
        "inactive": status_counts.get("INACTIVE", 0) + status_counts.get("UNBANNED", 0) + status_counts.get("EXPIRED", 0),
        "total": total,
        "last_24h": last_24h,
        "last_7d": last_7d,
        "manual": manual,
        "auto": total - manual,
        "top_ips": [{"ip": r["ip"], "count": r["cnt"], "last_seen": r["last_seen"]} for r in top_ips] if top_ips else [],
        "severity": severity
    }

    return _store("rasp_stats", data)


@router.get("/api/rasp/history")
async def api_rasp_history(limit: int = 50):
    """Ultimi N ban/unban."""
    cached = _cached(f"rasp_history_{limit}")
    if cached:
        return cached

    rows = _query_db("""
        SELECT timestamp, ip, reason, status, actor_name, score,
               geo, asn, mitre_techniques
        FROM bans ORDER BY timestamp DESC LIMIT ?
    """, (limit,))

    if not rows:
        return _store(f"rasp_history_{limit}", {"events": [], "total": 0})

    events = []
    for r in rows:
        events.append({
            "timestamp": r["timestamp"],
            "ip": r["ip"],
            "reason": r["reason"],
            "status": r["status"],
            "actor": r["actor_name"],
            "score": r["score"],
            "geo": r["geo"],
            "asn": r["asn"],
            "mitre": r["mitre_techniques"]
        })

    return _store(f"rasp_history_{limit}", {"events": events, "total": len(events)})


@router.get("/api/rasp/mitre")
async def api_rasp_mitre():
    """MITRE ATT&CK coverage map."""
    cached = _cached("rasp_mitre")
    if cached:
        return cached

    # Importa MITRE_MAPPINGS dal rasp_engine
    try:
        from modules.rasp_engine import MITRE_MAPPINGS
    except ImportError:
        MITRE_MAPPINGS = {}

    # Conta ban per tecnica MITRE
    rows = _query_db("SELECT mitre_techniques, COUNT(*) as cnt FROM bans WHERE mitre_techniques IS NOT NULL GROUP BY mitre_techniques")
    technique_counts = {}
    if rows:
        for r in rows:
            techs = r["mitre_techniques"]
            if techs:
                for t in techs.split(","):
                    t = t.strip()
                    technique_counts[t] = technique_counts.get(t, 0) + r["cnt"]

    # Costruisci matrice
    tactics = {
        "Initial Access": [],
        "Execution": [],
        "Persistence": [],
        "Privilege Escalation": [],
        "Defense Evasion": [],
        "Credential Access": [],
        "Discovery": [],
        "Lateral Movement": [],
        "Collection": [],
        "Exfiltration": [],
        "Command and Control": [],
        "Impact": []
    }

    for name, info in MITRE_MAPPINGS.items():
        tactic = info.get("tactic", "Discovery")
        technique = info.get("technique", "")
        count = technique_counts.get(technique, 0)
        if tactic in tactics:
            tactics[tactic].append({
                "id": technique,
                "name": info.get("name", name),
                "rule": name,
                "count": count,
                "url": info.get("url", "")
            })

    data = {
        "tactics": tactics,
        "total_techniques": len(MITRE_MAPPINGS),
        "triggered_techniques": len([t for t in technique_counts if technique_counts[t] > 0])
    }

    return _store("rasp_mitre", data)


@router.get("/api/rasp/timeline")
async def api_rasp_timeline():
    """Timeline ban per grafico temporale (ultimi 30 giorni)."""
    cached = _cached("rasp_timeline")
    if cached:
        return cached

    thirty_days_ago = (datetime.utcnow() - timedelta(days=30)).isoformat() + "Z"

    rows = _query_db("""
        SELECT DATE(timestamp) as day, COUNT(*) as cnt
        FROM bans
        WHERE timestamp > ?
        GROUP BY DATE(timestamp)
        ORDER BY day ASC
    """, (thirty_days_ago,))

    data = {
        "labels": [r["day"] for r in rows] if rows else [],
        "values": [r["cnt"] for r in rows] if rows else []
    }

    return _store("rasp_timeline", data)


# ============================================================
# CONTROLLI INTERATTIVI (block/unblock/config)
# ============================================================
@router.get("/api/rasp/config")
async def api_rasp_config():
    """Ritorna configurazione RASP attuale."""
    try:
        from modules.rasp_engine import RASP_CONFIG
        return RASP_CONFIG
    except Exception as e:
        return {"error": str(e)}


@router.post("/api/rasp/autoblock")
async def api_rasp_toggle_autoblock(request: Request):
    """Toggle auto-block ON/OFF."""
    try:
        data = await request.json()
        enabled = data.get("enabled", True)
        
        from modules.rasp_engine import RASP_CONFIG
        RASP_CONFIG["auto_block"] = enabled
        
        return {
            "success": True,
            "auto_block": RASP_CONFIG["auto_block"],
            "message": f"Auto-block {'abilitato' if enabled else 'disabilitato'}"
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/api/rasp/block")
async def api_rasp_block_ip(request: Request):
    """Blocca IP manualmente."""
    try:
        data = await request.json()
        ip = data.get("ip")
        duration = data.get("duration", 3600)
        reason = data.get("reason", "Manual block from dashboard")
        
        if not ip:
            return {"success": False, "error": "IP mancante"}
        
        from modules.ban_manager import ban_ip
        result = ban_ip(
            ip=ip,
            reason=reason,
            source="dashboard",
            duration=f"{duration}s",
            actor_name="Dashboard User"
        )
        
        if result.get('active') or result.get('iptables'):
            return {
                "success": True,
                "message": f"IP {ip} bloccato per {duration}s",
                "result": result
            }
        else:
            return {"success": False, "error": "Ban non confermato da CrowdSec"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/api/rasp/unblock")
async def api_rasp_unblock_ip(request: Request):
    """Sblocca IP."""
    try:
        data = await request.json()
        ip = data.get("ip")
        
        if not ip:
            return {"success": False, "error": "IP mancante"}
        
        from modules.ban_manager import unban_ip
        success = unban_ip(ip)
        
        if success:
            return {"success": True, "message": f"IP {ip} sbloccato"}
        else:
            return {"success": False, "error": f"IP {ip} non trovato nei ban attivi"}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# DETECTION SOURCES (Suricata, Falco, Wazuh)
# ============================================================

# ============================================================
# DETECTION SOURCES (Suricata, Falco, Wazuh)
# ============================================================
@router.get("/api/rasp/detection-sources")
async def api_detection_sources():
    """Statistiche da tutte le sorgenti detection."""
    cached = _cached("detection_sources", ttl=30)
    if cached:
        return cached

    # Struttura base di default
    data = {
        "suricata": {"status": "unknown", "alerts_24h": 0, "top_signatures": []},
        "falco": {"status": "unknown", "events_24h": 0},
        "wazuh": {"status": "unknown", "alerts_24h": 0}
    }

    # ── 1. Prova a leggere file status (generato da script host ogni 30s) ──
    # Il file contiene dati CORRETTI per Suricata e Wazuh,
    # ma Falco è spesso sbagliato (lo script non sa del container Docker)
    status_file = Path("data/detection_status.json")
    if status_file.exists():
        try:
            import json as _json
            with open(status_file, 'r') as f:
                static = _json.load(f)
            static.pop('timestamp', None)
            # Usa i dati statici per Suricata e Wazuh (sono affidabili)
            if 'suricata' in static:
                data['suricata'] = static['suricata']
            if 'wazuh' in static:
                data['wazuh'] = static['wazuh']
        except Exception:
            pass

    # ── 2. Suricata: parsing diretto SOLO se il file statico non ha dati ──
    if data['suricata'].get('status') == 'unknown':
        try:
            import json
            from datetime import datetime, timedelta
            eve_path = Path("/var/log/suricata/eve.json")
            if eve_path.exists():
                data["suricata"]["status"] = "active"
                yesterday = datetime.utcnow() - timedelta(hours=24)
                alert_count = 0
                signatures = {}
                with open(eve_path, 'r') as f:
                    for line in f:
                        try:
                            event = json.loads(line)
                            if event.get("event_type") == "alert":
                                ts = event.get("timestamp", "")
                                if ts:
                                    event_time = datetime.fromisoformat(ts.replace('Z', '+00:00').replace('+00:00', ''))
                                    if event_time > yesterday:
                                        alert_count += 1
                                        sig = event.get("alert", {}).get("signature", "Unknown")
                                        signatures[sig] = signatures.get(sig, 0) + 1
                        except:
                            continue
                data["suricata"]["alerts_24h"] = alert_count
                top_sigs = sorted(signatures.items(), key=lambda x: x[1], reverse=True)[:5]
                data["suricata"]["top_signatures"] = [{"name": s, "count": c} for s, c in top_sigs]
        except Exception as e:
            data["suricata"]["status"] = f"error: {str(e)}"

    # ── 3. Falco: SEMPRE parsing diretto (il file statico non sa del container) ──
    try:
        import json
        falco_log = Path("/var/log/falco/alerts.json")
        if falco_log.exists() and falco_log.stat().st_size > 0:
            data["falco"]["status"] = "active"
            from datetime import datetime, timedelta
            yesterday = datetime.utcnow() - timedelta(hours=24)
            event_count = 0
            try:
                with open(falco_log, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            evt = json.loads(line)
                            ts = evt.get("time", "")
                            if ts:
                                ts_clean = ts.replace('Z', '+00:00').replace('+00:00', '')
                                event_time = datetime.fromisoformat(ts_clean)
                                if event_time > yesterday:
                                    event_count += 1
                        except:
                            continue
            except:
                pass
            data["falco"]["events_24h"] = event_count
        else:
            # Fallback: verifica processo (modalità systemd)
            import subprocess
            try:
                result = subprocess.run(['pgrep', '-f', 'falco'], capture_output=True, timeout=2)
                data["falco"]["status"] = "active" if result.returncode == 0 else "inactive"
            except:
                data["falco"]["status"] = "inactive"
    except Exception:
        data["falco"]["status"] = "unknown"

    # ── 4. Wazuh: parsing diretto SOLO se il file statico non ha dati ──
    if data['wazuh'].get('status') == 'unknown':
        try:
            import subprocess
            result = subprocess.run(['systemctl', 'is-active', 'wazuh-agent'], capture_output=True, timeout=2)
            data["wazuh"]["status"] = "active" if result.returncode == 0 else "inactive"
        except:
            data["wazuh"]["status"] = "unknown"

    return _store("detection_sources", data)
# ============================================================
# SERVER-SENT EVENTS (SSE) PER REAL-TIME
# ============================================================
import asyncio
from fastapi.responses import StreamingResponse
from typing import AsyncGenerator

# Queue per notifiche SSE
_sse_clients: list[asyncio.Queue] = []


async def notify_sse_clients(event_type: str, data: dict):
    """Notifica tutti i client SSE connessi."""
    message = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
    for queue in _sse_clients[:]:  # Copia per evitare modifiche durante iterazione
        try:
            await queue.put(message)
        except:
            _sse_clients.remove(queue)


@router.get("/api/rasp/sse")
async def rasp_sse_endpoint(request: Request):
    """Server-Sent Events endpoint per aggiornamenti real-time."""
    queue = asyncio.Queue()
    _sse_clients.append(queue)
    
    async def event_stream() -> AsyncGenerator[str, None]:
        try:
            # Invia evento iniziale di connessione
            yield f"event: connected\ndata: {json.dumps({'status': 'connected', 'clients': len(_sse_clients)})}\n\n"
            
            while True:
                try:
                    # Attendi messaggio con timeout per keepalive
                    message = await asyncio.wait_for(queue.get(), timeout=30)
                    yield message
                except asyncio.TimeoutError:
                    # Keepalive ogni 30s
                    yield ": keepalive\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            _sse_clients.remove(queue)
    
    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


# Funzione helper per notificare nuovi ban (chiamata da ban_ip)
def notify_new_ban(ip: str, reason: str, duration: str, mitre_techniques: list = None):
    """Notifica SSE quando un nuovo ban viene creato."""
    asyncio.create_task(notify_sse_clients("new_ban", {
        "ip": ip,
        "reason": reason,
        "duration": duration,
        "mitre": mitre_techniques or [],
        "timestamp": datetime.utcnow().isoformat()
    }))


def notify_unban(ip: str):
    """Notifica SSE quando un ban viene rimosso."""
    asyncio.create_task(notify_sse_clients("unban", {
        "ip": ip,
        "timestamp": datetime.utcnow().isoformat()
    }))

@router.get("/api/rasp/geo")
async def api_rasp_geo():
    """Dati geografici per mappa Leaflet con enrichment GeoIP."""
    cached = _cached("rasp_geo", ttl=60)
    if cached:
        return cached

    # Query IP con coordinate
    rows = _query_db("""
        SELECT ip, lat, lon, geo, asn, status, timestamp, reason, score
        FROM bans
        WHERE lat IS NOT NULL AND lon IS NOT NULL
        ORDER BY timestamp DESC
        LIMIT 500
    """)

    if not rows:
        return _store("rasp_geo", {"markers": [], "total": 0})

    markers = []
    for r in rows:
        ip = r["ip"]
        
        # Se geo/asn sono null nel DB, faccio enrichment real-time
        geo = r["geo"]
        asn = r["asn"]
        
        if not geo or not asn:
            geo_info = get_geo_info(ip)
            if not geo:
                geo = geo_info["geo"]
            if not asn:
                asn = geo_info["asn"]
        
        markers.append({
            "ip": ip,
            "lat": float(r["lat"]),
            "lon": float(r["lon"]),
            "geo": geo or "Unknown",
            "asn": asn or "N/A",
            "status": r["status"],
            "timestamp": r["timestamp"],
            "reason": r["reason"],
            "score": r["score"]
        })

    return _store("rasp_geo", {"markers": markers, "total": len(markers)})

# ============================================================
# EXPORT CSV/JSON PER AUDIT
# ============================================================
from fastapi.responses import Response
import csv
import io
import json


@router.get("/api/rasp/export")
async def api_rasp_export(format: str = "csv"):
    """Esporta tutti i ban in CSV o JSON per audit.
    
    Args:
        format: 'csv' o 'json' (default: csv)
    
    Returns:
        File scaricabile con tutti i ban
    """
    cached = _cached("rasp_export", ttl=30)
    if cached:
        rows = cached
    else:
        # Query completa con tutti i campi
        rows = _query_db("""
            SELECT
                timestamp,
                ip,
                reason,
                status,
                actor_name as actor,
                score,
                geo,
                asn,
                mitre_techniques,
                campaign_id,
                duration_minutes,
                expires_at
            FROM bans
            ORDER BY timestamp DESC
        """)
        rows = [dict(r) for r in rows]
        _store("rasp_export", rows)
    
    if format == "json":
        # Export JSON
        json_data = json.dumps(rows, indent=2, ensure_ascii=False)
        return Response(
            content=json_data,
            media_type="application/json",
            headers={
                "Content-Disposition": "attachment; filename=nanobot_rasp_export.json"
            }
        )
    elif format == "csv":
        # Export CSV
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Header
        writer.writerow([
            "timestamp", "ip", "reason", "status", "actor", "score",
            "geo", "asn", "mitre_techniques", "severity", "duration"
        ])
        
        # Dati
        for row in rows:
            writer.writerow([
                row.get("timestamp", ""),
                row.get("ip", ""),
                row.get("reason", ""),
                row.get("status", ""),
                row.get("actor", ""),
                row.get("score", ""),
                row.get("geo", ""),
                row.get("asn", ""),
                row.get("mitre_techniques", ""),
                row.get("severity", ""),
                row.get("duration", "")
            ])
        
        csv_data = output.getvalue()
        return Response(
            content=csv_data,
            media_type="text/csv",
            headers={
                "Content-Disposition": "attachment; filename=nanobot_rasp_export.csv"
            }
        )
    else:
        return {"error": f"Formato non supportato: {format}. Usa 'csv' o 'json'."}
