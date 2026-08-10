"""
Auto-Investigate Dashboard Routes
FastAPI router per la dashboard di auto-investigation
"""
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
import os
import json
import sqlite3
from datetime import datetime
from typing import List, Dict

router = APIRouter()
templates = Jinja2Templates(directory="/opt/nanobot/web/templates")

# Path configurazione
REPORTS_DIR = "/opt/nanobot/data/investigations"
SCHEDULES_FILE = "/opt/nanobot/modules/auto_investigate/data/schedules.json"
DB_PATH = "/opt/nanobot/data/nanobot_soc.db"


# ============================================================
# PAGINA PRINCIPALE
# ============================================================
@router.get("/auto-investigate", response_class=HTMLResponse)
async def auto_investigate_dashboard(request: Request):
    """Pagina principale della dashboard Auto-Investigate"""
    return templates.TemplateResponse(
        "auto_investigate_dashboard.html",
        {"request": request}
    )


# ============================================================
# API: STATISTICHE (KPI)
# ============================================================
@router.get("/auto-investigate/api/stats")
async def get_stats():
    """Ritorna statistiche generali per KPI cards"""
    try:
        # Conta report per tipo
        report_counts = {
            "total": 0,
            "full": 0,
            "run": 0,
            "host": 0,
            "user": 0,
            "campaign": 0,
            "baseline": 0,
        }
        
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                report_counts["total"] += 1
                
                # Determina tipo dal prefisso
                for prefix in ["full_", "run_", "host_", "user_", "campaign_", "baseline_"]:
                    if filename.startswith(prefix):
                        tipo = prefix.rstrip("_")
                        report_counts[tipo] += 1
                        break
                else:
                    # investigation_ generico
                    if filename.startswith("investigation_"):
                        report_counts["run"] += 1
        
        # Conta schedulazioni
        schedule_count = 0
        if os.path.exists(SCHEDULES_FILE):
            with open(SCHEDULES_FILE, 'r') as f:
                data = json.load(f)
                schedule_count = len([s for s in data.get("schedules", []) if s.get("enabled", True)])
        
        # Conta cooldown attivi
        cooldown_count = 0
        if os.path.exists(DB_PATH):
            try:
                conn = sqlite3.connect(DB_PATH)
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) FROM auto_investigate_cooldowns WHERE expires_at > datetime('now')")
                cooldown_count = cur.fetchone()[0]
                conn.close()
            except Exception:
                pass
        
        return {
            "success": True,
            "data": {
                "total": report_counts["total"],
                "full": report_counts["full"],
                "run": report_counts["run"],
                "host": report_counts["host"],
                "user": report_counts["user"],
                "campaign": report_counts["campaign"],
                "baseline": report_counts["baseline"],
                "schedules": schedule_count,
                "cooldowns": cooldown_count,
            }
        }
    
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# API: SCHEDULAZIONI
# ============================================================
@router.get("/auto-investigate/api/schedules")
async def get_schedules():
    """Ritorna tutte le schedulazioni attive"""
    try:
        if not os.path.exists(SCHEDULES_FILE):
            return {"success": True, "data": []}
        
        with open(SCHEDULES_FILE, 'r') as f:
            data = json.load(f)
        
        schedules = []
        for s in data.get("schedules", []):
            if not s.get("enabled", True):
                continue
            
            schedules.append({
                "id": s.get("id"),
                "target": s.get("target"),
                "frequency": s.get("frequency"),
                "time": s.get("time"),
                "pipeline": s.get("pipeline"),
                "next_run": s.get("next_run"),
                "last_run": s.get("last_run"),
                "last_error": s.get("last_error"),
                "created": s.get("created"),
            })
        
        return {"success": True, "data": schedules}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# API: REPORT RECENTI
# ============================================================
@router.get("/auto-investigate/api/reports")
async def get_reports(limit: int = 20, tipo: str = None):
    """Ritorna lista degli ultimi report"""
    try:
        if not os.path.exists(REPORTS_DIR):
            return {"success": True, "data": []}
        
        reports = []
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            stat = os.stat(filepath)
            
            # Determina tipo
            report_type = "unknown"
            for prefix in ["full_", "run_", "host_", "user_", "campaign_", "baseline_"]:
                if filename.startswith(prefix):
                    report_type = prefix.rstrip("_")
                    break
            if filename.startswith("investigation_"):
                report_type = "run"
            
            # Filtro per tipo
            if tipo and report_type != tipo:
                continue
            
            # Estrai target dal filename
            target = "unknown"
            try:
                parts = filename.replace(".txt", "").split("_")
                if len(parts) >= 2:
                    target = parts[1]
            except Exception:
                pass
            
            reports.append({
                "filename": filename,
                "type": report_type,
                "target": target,
                "created": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "size": stat.st_size,
            })
        
        # Ordina per data decrescente
        reports.sort(key=lambda x: x["created"], reverse=True)
        
        return {"success": True, "data": reports[:limit]}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/report/{filename}")
async def get_report_content(filename: str):
    """Ritorna contenuto di un report"""
    try:
        filepath = os.path.join(REPORTS_DIR, filename)
        
        if not os.path.exists(filepath):
            return {"success": False, "error": "File non trovato"}
        
        # Sicurezza: previeni path traversal
        if ".." in filename or "/" in filename:
            return {"success": False, "error": "Nome file non valido"}
        
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        return {"success": True, "data": content}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# API: COOLDOWN ATTIVI
# ============================================================
@router.get("/auto-investigate/api/cooldowns")
async def get_cooldowns():
    """Ritorna tutti i cooldown attivi"""
    try:
        if not os.path.exists(DB_PATH):
            return {"success": True, "data": []}
        
        # Importa COOLDOWN_MINUTES dalla config
        try:
            from modules.auto_investigate.config import COOLDOWN_MINUTES
        except Exception:
            COOLDOWN_MINUTES = 30
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Tabella reale: target_ip (TEXT) + investigated_at (REAL - timestamp Unix)
        cur.execute("SELECT target_ip, investigated_at FROM auto_investigate_cooldowns")
        
        cooldowns = []
        now = datetime.now().timestamp()
        cooldown_seconds = COOLDOWN_MINUTES * 60
        
        for row in cur.fetchall():
            investigated_at = float(row["investigated_at"])
            expires_at_ts = investigated_at + cooldown_seconds
            
            # Solo cooldown ancora attivi
            if expires_at_ts > now:
                cooldowns.append({
                    "target": row["target_ip"],
                    "investigated_at": datetime.fromtimestamp(investigated_at).isoformat(),
                    "expires_at": datetime.fromtimestamp(expires_at_ts).isoformat(),
                    "remaining_seconds": int(expires_at_ts - now),
                })
        
        # Ordina per scadenza crescente
        cooldowns.sort(key=lambda x: x["expires_at"])
        
        conn.close()
        
        return {"success": True, "data": cooldowns}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# API: CONFIGURAZIONE
# ============================================================
@router.get("/auto-investigate/api/config")
async def get_config():
    """Ritorna configurazione attuale (read-only)"""
    try:
        from modules.auto_investigate import alert_config
        from modules.auto_investigate.store import is_enabled
        
        return {
            "success": True,
            "data": {
                "enabled": is_enabled(),
                "MIN_ALERT_SEVERITY": alert_config.MIN_ALERT_SEVERITY,
                "MAX_AUTO_INVESTIGATIONS_PER_HOUR": alert_config.MAX_AUTO_INVESTIGATIONS_PER_HOUR,
                "ALERT_COOLDOWN_MINUTES": alert_config.ALERT_COOLDOWN_MINUTES,
                "IGNORE_DOMAINS": alert_config.IGNORE_DOMAINS,
                "IGNORE_DOMAINS_COUNT": len(alert_config.IGNORE_DOMAINS),
            }
        }
    
    except Exception as e:
        return {"success": False, "error": str(e)}


# ============================================================
# API: AZIONI (POST)
# ============================================================
@router.post("/auto-investigate/api/schedule/cancel")
async def cancel_schedule(request: Request):
    """Cancella una schedulazione"""
    try:
        body = await request.json()
        schedule_id = body.get("id")
        
        if not schedule_id:
            return {"success": False, "error": "ID mancante"}
        
        from modules.auto_investigate.schedule import remove_schedule
        
        if remove_schedule(schedule_id):
            return {"success": True, "message": f"Schedulazione {schedule_id} cancellata"}
        else:
            return {"success": False, "error": "Schedulazione non trovata"}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/auto-investigate/api/cooldown/clear")
async def clear_cooldown(request: Request):
    """Rimuove un cooldown manualmente"""
    try:
        body = await request.json()
        target = body.get("target")
        
        if not target:
            return {"success": False, "error": "Target mancante"}
        
        from modules.auto_investigate.cooldown import clear_cooldown
        
        clear_cooldown(target)
        
        return {"success": True, "message": f"Cooldown rimosso per {target}"}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/auto-investigate/api/toggle")
async def toggle_auto_investigate(request: Request):
    """Attiva/disattiva auto-investigate"""
    try:
        body = await request.json()
        action = body.get("action")  # "on" o "off"
        
        from modules.auto_investigate.store import enable, disable
        
        if action == "on":
            enable()
            return {"success": True, "message": "Auto-investigate attivato"}
        elif action == "off":
            disable()
            return {"success": True, "message": "Auto-investigate disattivato"}
        else:
            return {"success": False, "error": "Azione non valida"}
    
    except Exception as e:
        return {"success": False, "error": str(e)}
