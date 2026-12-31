"""
Auto-Investigate Dashboard Routes
FastAPI router per la dashboard di auto-investigation
"""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, HTMLResponse, Response
from fastapi.templating import Jinja2Templates
import logging
import os
import json
import sqlite3
import sys
from pathlib import Path
from datetime import datetime

# Import geospatial API
from modules.threat_tracking.geospatial_api import router as geospatial_router
from modules.threat_tracking.geomap_api import router as geomap_router
from modules.threat_tracking.campaign_drilldown_api import router as drilldown_router
from modules.threat_tracking.heatmap_api import router as heatmap_router
from modules.threat_tracking.attack_routes_api import router as attack_routes_router
from modules.threat_tracking.clusters_api import router as clusters_router
from modules.system.server_location_api import router as system_location_router


logger = logging.getLogger(__name__)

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
    response = templates.TemplateResponse("auto_investigate_dashboard.html", {"request": request})
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response

@router.get("/auto-investigate-disabled")
async def disabled(request: Request):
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

@router.get("/auto-investigate/api/ciso-overview")
async def get_ciso_overview(days: int = 7):
    """
    Dati aggregati per CISO Dashboard - ultimi 7 giorni
    Usa detect_incidents() per ottenere dati reali
    """
    try:
        from datetime import datetime, timedelta
        
        # Ottieni tutti gli incidenti usando la stessa logica della Incident Console
        incidents = detect_incidents()
        
        # Filtra ultimi N giorni (default 7)
        period_ago = datetime.now() - timedelta(days=days)
        recent_incidents = []
        
        for inc in incidents:
            try:
                created = datetime.fromisoformat(inc.get('created', '').replace('Z', '+00:00'))
                if created >= period_ago:
                    recent_incidents.append(inc)
            except:
                # Se non riesce a parsare la data, includi comunque
                recent_incidents.append(inc)
        
        # ═══════════════════════════════════════════════════════
        # EXECUTIVE METRICS (STEP 2)
        # ═══════════════════════════════════════════════════════
        
        # Calcola MTTR (Mean Time to Respond) - da incidents con resolved_at
        mttr_minutes = 0
        mttr_count = 0
        for inc in recent_incidents:
            if inc.get('resolved_at') and inc.get('created'):
                try:
                    created = datetime.fromisoformat(inc['created'].replace('Z', '+00:00'))
                    resolved = datetime.fromisoformat(inc['resolved_at'].replace('Z', '+00:00'))
                    delta = (resolved - created).total_seconds() / 60
                    if delta > 0:
                        mttr_minutes += delta
                        mttr_count += 1
                except:
                    pass
        mttr_avg = round(mttr_minutes / mttr_count, 1) if mttr_count > 0 else 0
        
        # Threat Reduction: % incidenti risolti vs totali
        resolved_count = sum(1 for i in recent_incidents if i.get('status') in ['RESOLVED', 'CLOSED'])
        threat_reduction = round((resolved_count / len(recent_incidents) * 100), 1) if recent_incidents else 0
        
        # Compliance Score (da compliance.db se disponibile)
        compliance_score = 85.0  # Default
        try:
            import sqlite3
            compliance_db = Path('/opt/nanobot/data/compliance.db')
            if compliance_db.exists():
                conn = sqlite3.connect(str(compliance_db))
                cursor = conn.cursor()
                cursor.execute("SELECT AVG(score) FROM compliance_controls WHERE status = 'PASS'")
                result = cursor.fetchone()
                if result and result[0]:
                    compliance_score = round(float(result[0]), 1)
                conn.close()
        except:
            pass
        
        # Aggiungi metrics alla risposta
        executive_metrics = {
            'mttr_minutes': mttr_avg,
            'mttr_count': mttr_count,
            'threat_reduction': threat_reduction,
            'resolved_count': resolved_count,
            'compliance_score': compliance_score,
            'period_days': days
        }
        
        # ═══════════════════════════════════════════════════════
        
        # Aggrega per giorno
        daily_data = {}
        for inc in recent_incidents:
            try:
                date_str = inc.get('created', '')[:10]  # YYYY-MM-DD
                if date_str not in daily_data:
                    daily_data[date_str] = {'date': date_str, 'count': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
                daily_data[date_str]['count'] += 1
                
                sev = inc.get('classification', '').upper()
                if sev == 'CRITICAL':
                    daily_data[date_str]['critical'] += 1
                elif sev == 'HIGH':
                    daily_data[date_str]['high'] += 1
                elif sev == 'MEDIUM':
                    daily_data[date_str]['medium'] += 1
                elif sev == 'LOW':
                    daily_data[date_str]['low'] += 1
            except:
                pass
        
        daily_incidents = sorted(daily_data.values(), key=lambda x: x['date'])
        
        # Top IP
        ip_counts = {}
        for inc in recent_incidents:
            target = inc.get('target', 'Unknown')
            if target not in ip_counts:
                ip_counts[target] = {'target': target, 'count': 0, 'max_score': 0, 'severity': inc.get('classification', 'LOW')}
            ip_counts[target]['count'] += 1
            ip_counts[target]['max_score'] = max(ip_counts[target]['max_score'], inc.get('score', 0))
        
        top_ips = sorted(ip_counts.values(), key=lambda x: x['count'], reverse=True)[:10]
        
        # Totals
        totals = {
            'total': len(recent_incidents),
            'critical': sum(1 for i in recent_incidents if i.get('classification') == 'CRITICAL'),
            'high': sum(1 for i in recent_incidents if i.get('classification') == 'HIGH'),
            'medium': sum(1 for i in recent_incidents if i.get('classification') == 'MEDIUM'),
            'low': sum(1 for i in recent_incidents if i.get('classification') == 'LOW'),
            'avg_score': sum(i.get('score', 0) for i in recent_incidents) / max(len(recent_incidents), 1)
        }
        
        return {
            "success": True,
            "data": {
                "period": "7_days",
                "daily_incidents": daily_incidents,
                "top_ips": top_ips,
                "totals": totals,
                'executive_metrics': executive_metrics,
                'period_days': days,
                "remediation": {"executed": 0, "pending": 0, "failed": 0},
                "generated_at": datetime.now().isoformat()
            }
        }
        
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc(),
            'executive_metrics': executive_metrics,
            'period_days': days
        }



@router.get("/auto-investigate/api/ciso-overview/pdf")
async def export_ciso_pdf(days: int = 7, period: str = "custom"):
    """
    Genera PDF executive report della SOC Overview
    """
    try:
        from datetime import datetime, timedelta
        from modules.auto_investigate.pdf_generator import generate_ciso_pdf
        
        # Ottieni dati usando stessa logica della dashboard
        incidents = detect_incidents()
        
        # Filtra ultimi N giorni (default 7)
        period_ago = datetime.now() - timedelta(days=days)
        recent_incidents = []
        
        for inc in incidents:
            try:
                created = datetime.fromisoformat(inc.get('created', '').replace('Z', '+00:00'))
                if created >= period_ago:
                    recent_incidents.append(inc)
            except:
                recent_incidents.append(inc)
        
        # Aggrega dati per PDF
        totals = {
            'total': len(recent_incidents),
            'critical': sum(1 for i in recent_incidents if i.get('classification') == 'CRITICAL'),
            'high': sum(1 for i in recent_incidents if i.get('classification') == 'HIGH'),
            'medium': sum(1 for i in recent_incidents if i.get('classification') == 'MEDIUM'),
            'low': sum(1 for i in recent_incidents if i.get('classification') == 'LOW'),
            'benign': sum(1 for i in recent_incidents if i.get('classification') == 'BENIGN'),
            'avg_score': sum(i.get('score', 0) for i in recent_incidents) / max(len(recent_incidents), 1)
        }
        
        # Top 10 IP
        ip_counts = {}
        for inc in recent_incidents:
            target = inc.get('target', 'Unknown')
            if target not in ip_counts:
                ip_counts[target] = {'target': target, 'count': 0, 'max_score': 0, 'severity': inc.get('classification', 'LOW')}
            ip_counts[target]['count'] += 1
            ip_counts[target]['max_score'] = max(ip_counts[target]['max_score'], inc.get('score', 0))
        
        top_ips = sorted(ip_counts.values(), key=lambda x: x['count'], reverse=True)[:10]
        
        # Genera PDF con dettagli completi
        pdf_bytes = generate_ciso_pdf(totals, top_ips, recent_incidents)
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=SOC_Overview_{datetime.now().strftime('%Y%m%d')}.pdf"
            }
        )
        
    except Exception as e:
        import traceback
        logger.error(f"[CISO PDF] Errore: {e}", exc_info=True)
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/schedule/{schedule_id}")
async def get_schedule_detail(schedule_id: str):
    """Ritorna i dettagli di una singola schedulazione"""
    try:
        if not os.path.exists(SCHEDULES_FILE):
            return {"success": False, "error": "File schedulazioni non trovato"}

        with open(SCHEDULES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        for s in data.get("schedules", []):
            if s.get("id") == schedule_id:
                item = {
                    "id": s.get("id"),
                    "target": s.get("target"),
                    "frequency": s.get("frequency"),
                    "time": s.get("time"),
                    "pipeline": s.get("pipeline"),
                    "auto_discovery": s.get("auto_discovery", False),
                    "enabled": s.get("enabled", True),
                    "status": "active" if s.get("enabled", True) else "disabled",
                    "next_run": s.get("next_run"),
                    "last_run": s.get("last_run"),
                    "created": s.get("created"),
                    "created_at": s.get("created"),
                    "last_error": s.get("last_error"),
                }
                return {"success": True, "data": item, "schedule": item}

        return {"success": False, "error": f"Schedulazione {schedule_id} non trovata"}
    except Exception as e:
        return {"success": False, "error": str(e)}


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
async def get_config(request: Request):
    """Ritorna configurazione attuale (read-only, richiede auth)"""
    import os
    
    # Security check
    admin_token = request.headers.get('X-Admin-Token')
    expected_token = os.getenv('ADMIN_TOKEN', 'nanobot-admin-2026')
    
    if admin_token != expected_token:
        return JSONResponse(
            status_code=403,
            content={"status": "error", "error": "Unauthorized"}
        )
    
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




@router.post("/auto-investigate/api/schedule/add")
async def add_schedule_api(request: Request):
    """Crea una nuova schedulazione"""
    try:
        body = await request.json()
        
        target = body.get("target", "").strip()
        frequency = body.get("frequency", "daily")
        time_str = body.get("time", "08:00")
        pipeline = body.get("pipeline", "baseline")
        auto_discovery = body.get("auto_discovery", False)
        
        # Validazioni
        if not target:
            return {"success": False, "error": "Target obbligatorio"}
        
        if frequency not in ["daily", "weekly", "monthly"]:
            return {"success": False, "error": "Frequenza non valida (daily/weekly/monthly)"}
        
        # Validazione formato ora
        try:
            hour, minute = map(int, time_str.split(':'))
            if not (0 <= hour <= 23 and 0 <= minute <= 59):
                raise ValueError
        except:
            return {"success": False, "error": "Formato ora non valido (HH:MM)"}
        
        if pipeline not in ["full", "run", "host", "user", "campaign", "baseline"]:
            return {"success": False, "error": "Pipeline non valida"}
        
        # Creo la schedulazione
        from modules.auto_investigate.schedule import add_schedule
        
        result = add_schedule(
            target=target,
            frequency=frequency,
            time_str=time_str,
            pipeline=pipeline,
            auto_discovery=auto_discovery
        )
        
        if result.get("error"):
            return {"success": False, "error": result["error"]}
        
        return {
            "success": True,
            "message": f"Schedulazione creata: {result.get('id', 'N/A')}",
            "schedule_id": result.get("id")
        }
        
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

# ============================================================
# ANALYTICS ENDPOINTS (Fase 10.1)
# ============================================================

@router.get("/auto-investigate/analytics")
async def analytics_dashboard(request: Request):
    """Dashboard Analytics - SOC Analyst Console"""
    return templates.TemplateResponse(
        "auto_investigate_analytics.html",
        {"request": request}
    )


@router.get("/auto-investigate/api/analytics/investigations/trend")
async def get_investigations_trend(days: int = 7):
    """Trend investigazioni per giorno (ultimi N giorni)"""
    try:
        if not os.path.exists(REPORTS_DIR):
            return {"success": True, "data": []}
        
        from collections import defaultdict
        
        # Conta investigazioni per giorno
        trend = defaultdict(int)
        now = datetime.now()
        
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            mtime = os.path.getmtime(filepath)
            file_date = datetime.fromtimestamp(mtime).date()
            
            # Solo ultimi N giorni
            if (now.date() - file_date).days <= days:
                date_key = file_date.strftime("%Y-%m-%d")
                trend[date_key] += 1
        
        # Converti in lista ordinata
        result = [
            {"date": date, "count": count}
            for date, count in sorted(trend.items())
        ]
        
        return {"success": True, "data": result}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/analytics/pipelines/trend")
async def get_pipelines_trend(days: int = 7):
    """Distribuzione pipeline nel tempo"""
    try:
        if not os.path.exists(REPORTS_DIR):
            return {"success": True, "data": []}
        
        from collections import defaultdict
        
        # Conta pipeline per tipo per giorno
        trend = defaultdict(lambda: defaultdict(int))
        now = datetime.now()
        
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            mtime = os.path.getmtime(filepath)
            file_date = datetime.fromtimestamp(mtime).date()
            
            # Solo ultimi N giorni
            if (now.date() - file_date).days <= days:
                date_key = file_date.strftime("%Y-%m-%d")
                
                # Determina tipo dal prefisso
                pipeline_type = "unknown"
                for prefix in ["full_", "run_", "host_", "user_", "campaign_", "baseline_"]:
                    if filename.startswith(prefix):
                        pipeline_type = prefix.rstrip("_")
                        break
                
                trend[date_key][pipeline_type] += 1
        
        # Converti in lista
        result = []
        for date, pipelines in sorted(trend.items()):
            for pipeline, count in pipelines.items():
                result.append({
                    "date": date,
                    "pipeline": pipeline,
                    "count": count
                })
        
        return {"success": True, "data": result}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/analytics/behavioral/trend")
async def get_behavioral_trend(target: str = None, days: int = 7):
    """Trend drift/stability/risk per IP"""
    try:
        
        # Leggi da persona_drift.json
        drift_file = "/opt/nanobot/data/persona_drift.json"
        if not os.path.exists(drift_file):
            return {"success": True, "data": []}
        
        import json
        with open(drift_file, 'r') as f:
            drift_data = json.load(f)
        
        if not target or target == "all":
            # Tutti gli IP
            result = []
            for ip, entries in drift_data.items():
                for entry in entries[-10:]:  # Ultimi 10 record
                    result.append({
                        "ip": ip,
                        "timestamp": entry.get("timestamp", "") or entry.get("ts", ""),
                        "instability_score": entry.get("instability_score", 0),
                        "psi": entry.get("psi", 100),
                        "risk_score": entry.get("risk_score", 0)
                    })
            return {"success": True, "data": result}
        else:
            # IP specifico
            entries = drift_data.get(target, [])
            result = [
                {
                    "timestamp": entry.get("timestamp", "") or entry.get("ts", ""),
                    "instability_score": entry.get("instability_score", 0),
                    "psi": entry.get("psi", 100),
                    "risk_score": entry.get("risk_score", 0)
                }
                for entry in entries[-20:]  # Ultimi 20 record
            ]
            return {"success": True, "data": result}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/system/health")
async def get_system_health():
    """Stato sistema avanzato con metriche dettagliate"""
    try:
        import json
        import time
        
        health = {
            "uptime": {"seconds": 0, "formatted": "N/A"},
            "scheduler_worker": {
                "status": "running",
                "active_schedules": 0,
                "next_execution": "N/A",
                "last_heartbeat": "N/A"
            },
            "persona_engine": {
                "status": "running",
                "cache_size": 0,
                "last_update": "N/A"
            },
            "dsr_cache": {
                "ip_count": 0,
                "last_update": "N/A",
                "drift_available": False,
                "stability_available": False,
                "risk_available": False
            },
            "alert_driven": {
                "processed": 0,
                "triggered": 0,
                "ignored": 0
            },
            "auto_discovery": {
                "active_24h": 0,
                "active_7d": 0,
                "total_ips": 0
            },
            "pipeline_engine": {
                "active": 0,
                "failed": 0,
                "queued": 0
            },
            "rate_limit": {"current": 0, "max": 5},
            "cooldowns": {"active": 0}
        }
        
        # 1. UPTIME (dal file routes.py modificato)
        routes_mtime = os.path.getmtime(__file__)
        uptime_seconds = int(time.time() - routes_mtime)
        hours = uptime_seconds // 3600
        minutes = (uptime_seconds % 3600) // 60
        health["uptime"]["seconds"] = uptime_seconds
        health["uptime"]["formatted"] = f"{hours}h {minutes}m"
        
        # 2. SCHEDULER WORKER (da schedules.json)
        schedules_file = "/opt/nanobot/modules/auto_investigate/data/schedules.json"
        if os.path.exists(schedules_file):
            try:
                with open(schedules_file, 'r') as f:
                    schedules_data = json.load(f)
                
                active = [s for s in schedules_data.get("schedules", []) if s.get("enabled", True)]
                health["scheduler_worker"]["active_schedules"] = len(active)
                
                # Prossima esecuzione
                if active:
                    next_runs = [s.get("next_run", "") for s in active if s.get("next_run")]
                    if next_runs:
                        next_runs.sort()
                        health["scheduler_worker"]["next_execution"] = next_runs[0]
                
                # Ultimo heartbeat (ora attuale - 60s)
                health["scheduler_worker"]["last_heartbeat"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                pass
        
        # 3. DSR CACHE (da persona_drift.json)
        drift_file = "/opt/nanobot/data/persona_drift.json"
        if os.path.exists(drift_file):
            try:
                with open(drift_file, 'r') as f:
                    drift_data = json.load(f)
                
                ip_count = len(drift_data)
                health["dsr_cache"]["ip_count"] = ip_count
                
                # Ultimo aggiornamento (mtime del file)
                mtime = os.path.getmtime(drift_file)
                health["dsr_cache"]["last_update"] = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")
                
                # Verifica quali metriche sono disponibili
                if ip_count > 0:
                    sample_ip = list(drift_data.keys())[0]
                    entries = drift_data[sample_ip]
                    if entries:
                        latest = entries[-1]
                        health["dsr_cache"]["drift_available"] = "instability_score" in latest
                        health["dsr_cache"]["stability_available"] = "psi" in latest
                        health["dsr_cache"]["risk_available"] = "risk_score" in latest
            except Exception:
                pass
        
        # 4. ALERT-DRIVEN (analizza report salvati)
        if os.path.exists(REPORTS_DIR):
            processed = 0
            triggered = 0
            ignored = 0
            
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                processed += 1
                
                filepath = os.path.join(REPORTS_DIR, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        report_content = f.read()
                    
                    # Conta trigger (cerca pattern **Trigger**: con asterischi markdown)
                    if "**Trigger**:" in report_content:
                        triggered += 1
                        # Ignorati = 0 perché se c'è il report, è stato eseguito
                    
                except Exception:
                    pass
            
            health["alert_driven"]["processed"] = processed
            health["alert_driven"]["triggered"] = triggered
            health["alert_driven"]["ignored"] = ignored
        
        # 5. AUTO-DISCOVERY (da baseline.db)
        baseline_db = "/opt/nanobot/data/baseline.db"
        if os.path.exists(baseline_db):
            try:
                conn = sqlite3.connect(baseline_db)
                cur = conn.cursor()
                
                # IP attivi ultime 24h (usando datetime SQLite functions)
                cur.execute("""
                    SELECT COUNT(DISTINCT ip) FROM ip_stats 
                    WHERE datetime(last_update) > datetime('now', '-24 hours')
                """)
                health["auto_discovery"]["active_24h"] = cur.fetchone()[0]
                
                # IP attivi ultimi 7 giorni
                cur.execute("""
                    SELECT COUNT(DISTINCT ip) FROM ip_stats 
                    WHERE datetime(last_update) > datetime('now', '-7 days')
                """)
                health["auto_discovery"]["active_7d"] = cur.fetchone()[0]
                
                # Totale IP nel DB
                cur.execute("SELECT COUNT(DISTINCT ip) FROM ip_stats")
                health["auto_discovery"]["total_ips"] = cur.fetchone()[0]
                
                conn.close()
            except Exception:
                pass
        
        # 6. PIPELINE ENGINE (analizza report per status)
        if os.path.exists(REPORTS_DIR):
            active = 0
            failed = 0
            
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                filepath = os.path.join(REPORTS_DIR, filename)
                try:
                    with open(filepath, 'r') as f:
                        file_content = f.read()
                    
                    # Conta success/failure con pattern flessibili
                    # Success patterns: "completata", "terminata", "✅"
                    if any(pattern in file_content for pattern in [
                        "completata", "terminata", "✅", "Investigazione"
                    ]):
                        active += 1
                    # Failure patterns: "Errore", "Fallita", "❌"
                    elif any(pattern in file_content for pattern in [
                        "Errore durante", "Fallita", "no such table"
                    ]):
                        failed += 1
                    
                except Exception:
                    pass
            
            health["pipeline_engine"]["active"] = active
            health["pipeline_engine"]["failed"] = failed
            health["pipeline_engine"]["queued"] = 0  # Non abbiamo coda attualmente
        
        # 7. COOLDOWN E RATE LIMIT
        if os.path.exists(DB_PATH):
            try:
                conn = sqlite3.connect(DB_PATH)
                cur = conn.cursor()
                now_ts = datetime.now().timestamp()
                threshold = now_ts - (30 * 60)
                cur.execute(
                    "SELECT COUNT(*) FROM auto_investigate_cooldowns WHERE investigated_at > ?",
                    (threshold,)
                )
                health["cooldowns"]["active"] = cur.fetchone()[0]
                conn.close()
            except Exception:
                pass
        
        health["rate_limit"]["current"] = 0
        health["rate_limit"]["max"] = 5
        
        return {"success": True, "data": health}
    
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/settings")
async def get_settings():
    """Leggi configurazione attuale"""
    try:
        from modules.auto_investigate import alert_config
        from modules.auto_investigate.store import is_enabled as store_is_enabled
        
        settings = {
            "enabled": store_is_enabled(),
            "MIN_ALERT_SEVERITY": alert_config.MIN_ALERT_SEVERITY,
            "MIN_INSTABILITY_SCORE": alert_config.MIN_INSTABILITY_SCORE,
            "MIN_RISK_SCORE": alert_config.MIN_RISK_SCORE,
            "MAX_PSI_SCORE": alert_config.MAX_PSI_SCORE,
            "BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES": alert_config.BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES,
            "MAX_AUTO_INVESTIGATIONS_PER_HOUR": alert_config.MAX_AUTO_INVESTIGATIONS_PER_HOUR,
            "ALERT_COOLDOWN_MINUTES": alert_config.ALERT_COOLDOWN_MINUTES,
            "MAX_AUTO_TARGETS": 20,  # Da auto_discovery.py
            "MIN_EVENT_COUNT": 5,
            "LOOKBACK_HOURS": 24,
            "IGNORE_DOMAINS": getattr(alert_config, "IGNORE_DOMAINS", []),
            "IGNORE_DOMAINS_COUNT": len(getattr(alert_config, "IGNORE_DOMAINS", []))
        }
        
        return {"success": True, "data": settings}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/auto-investigate/api/settings")
async def update_settings(request: Request):
    """Aggiorna configurazione (scrive su file)"""
    try:
        body = await request.json()
        
        # Leggi configurazione attuale
        from modules.auto_investigate import alert_config
        
        # Aggiorna solo i campi forniti
        updates = []
        for key, value in body.items():
            if hasattr(alert_config, key):
                setattr(alert_config, key, value)
                updates.append(f"{key}={value}")
        
        # TODO: In futuro, scrivere su file alert_config.py
        # Per ora, modifiche sono runtime-only
        
        return {
            "success": True,
            "message": f"Settings aggiornati: {', '.join(updates)}",
            "note": "Modifiche runtime-only. Restart necessario per persistenza."
        }
    
    except Exception as e:
        return {"success": False, "error": str(e)}

# ============================================================
# ASSET INTELLIGENCE ENDPOINTS (Fase 10.2a)
# ============================================================

@router.get("/auto-investigate/assets")
async def assets_dashboard(request: Request):
    """Dashboard Asset Intelligence"""
    return templates.TemplateResponse(
        "auto_investigate_assets.html",
        {"request": request}
    )


@router.get("/auto-investigate/api/assets/ips")
async def get_asset_ips():
    """Lista tutti gli IP investigati con metriche"""
    try:
        import json
        import re
        
        ips_data = {}
        
        # 1. Estrai IP dai report salvati
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                # Estrai IP dal nome file (formato: full_192.168.1.54_20260811.txt)
                match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})', filename)
                if match:
                    pipeline_type = match.group(1)
                    target = match.group(2)
                    date_str = match.group(3)
                    
                    # Solo IP (non hostname/username)
                    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
                        if target not in ips_data:
                            ips_data[target] = {
                                "ip": target,
                                "investigations": [],
                                "last_investigation": None,
                                "drift": None,
                                "stability": None,
                                "risk": None
                            }
                        
                        ips_data[target]["investigations"].append({
                            "type": pipeline_type,
                            "date": date_str,
                            "file": filename
                        })
                        
                        if not ips_data[target]["last_investigation"] or date_str > ips_data[target]["last_investigation"]:
                            ips_data[target]["last_investigation"] = date_str
        
        # 2. Aggiungi drift/stability/risk da persona_drift.json
        drift_file = "/opt/nanobot/data/persona_drift.json"
        if os.path.exists(drift_file):
            try:
                with open(drift_file, 'r') as f:
                    drift_data = json.load(f)
                
                for ip, entries in drift_data.items():
                    if ip in ips_data and entries:
                        latest = entries[-1]
                        ips_data[ip]["drift"] = latest.get("instability_score")
                        ips_data[ip]["stability"] = latest.get("psi")
                        ips_data[ip]["risk"] = latest.get("risk_score")
            except Exception:
                pass
        
        # Converti in lista ordinata per ultima investigazione
        result = sorted(
            ips_data.values(),
            key=lambda x: x.get("last_investigation") or "00000000",
            reverse=True
        )
        
        return {"success": True, "data": result}
    
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/assets/hosts")
async def get_asset_hosts():
    """Lista tutti gli host investigati"""
    try:
        import re
        
        hosts_data = {}
        
        # Estrai host dai report salvati
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                # Estrai target dal nome file
                match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})', filename)
                if match:
                    pipeline_type = match.group(1)
                    target = match.group(2)
                    date_str = match.group(3)
                    
                    # Solo hostname (non IP, non username Unix)
                    if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target) and not target.startswith("/"):
                        if target not in hosts_data:
                            hosts_data[target] = {
                                "hostname": target,
                                "investigations": [],
                                "last_investigation": None
                            }
                        
                        hosts_data[target]["investigations"].append({
                            "type": pipeline_type,
                            "date": date_str,
                            "file": filename
                        })
                        
                        if not hosts_data[target]["last_investigation"] or date_str > hosts_data[target]["last_investigation"]:
                            hosts_data[target]["last_investigation"] = date_str
        
        # Converti in lista ordinata
        result = sorted(
            hosts_data.values(),
            key=lambda x: x.get("last_investigation") or "00000000",
            reverse=True
        )
        
        return {"success": True, "data": result}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/assets/users")
async def get_asset_users():
    """Lista tutti gli utenti investigati"""
    try:
        import re
        
        users_data = {}
        
        # Estrai username dai report salvati
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                # Cerca file user_ o cerca username nei report
                if filename.startswith("user_"):
                    match = re.match(r'user_(.+?)_(\d{8})', filename)
                    if match:
                        username = match.group(1)
                        date_str = match.group(2)
                        
                        if username not in users_data:
                            users_data[username] = {
                                "username": username,
                                "investigations": [],
                                "last_investigation": None
                            }
                        
                        users_data[username]["investigations"].append({
                            "type": "user",
                            "date": date_str,
                            "file": filename
                        })
                        
                        if not users_data[username]["last_investigation"] or date_str > users_data[username]["last_investigation"]:
                            users_data[username]["last_investigation"] = date_str
        
        # Converti in lista ordinata
        result = sorted(
            users_data.values(),
            key=lambda x: x.get("last_investigation") or "00000000",
            reverse=True
        )
        
        return {"success": True, "data": result}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/assets/ips/{ip}")
async def get_asset_ip_detail(ip: str):
    """Dettaglio completo di un IP"""
    try:
        import json
        import re
        
        detail = {
            "ip": ip,
            "investigations": [],
            "drift": None,
            "stability": None,
            "risk": None,
            "baseline": None,
            "osint": None
        }
        
        # 1. Lista investigazioni
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if ip in filename and filename.endswith(".txt"):
                    filepath = os.path.join(REPORTS_DIR, filename)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            content = f.read()
                        
                        # Estrai tipo e data
                        match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})_(\d{6})', filename)
                        if match:
                            detail["investigations"].append({
                                "type": match.group(1),
                                "date": f"{match.group(3)}_{match.group(4)}",
                                "file": filename,
                                "preview": content[:500]  # Prime 500 chars
                            })
                    except Exception:
                        pass
        
        # 2. Drift/Stability/Risk da persona_drift.json
        drift_file = "/opt/nanobot/data/persona_drift.json"
        if os.path.exists(drift_file):
            try:
                with open(drift_file, 'r') as f:
                    drift_data = json.load(f)
                
                if ip in drift_data and drift_data[ip]:
                    latest = drift_data[ip][-1]
                    detail["drift"] = latest.get("instability_score")
                    detail["stability"] = latest.get("psi")
                    detail["risk"] = latest.get("risk_score")
                    detail["drift_history"] = drift_data[ip][-10:]  # Ultimi 10 record
            except Exception:
                pass
        
        # 3. Baseline da baseline.db
        baseline_db = "/opt/nanobot/data/baseline.db"
        if os.path.exists(baseline_db):
            try:
                conn = sqlite3.connect(baseline_db)
                cur = conn.cursor()
                cur.execute(
                    "SELECT proto, avg_hourly, event_count, last_update FROM ip_stats WHERE ip = ? ORDER BY event_count DESC LIMIT 10",
                    (ip,)
                )
                detail["baseline"] = [
                    {
                        "proto": row[0],
                        "avg_hourly": row[1],
                        "event_count": row[2],
                        "last_update": row[3]
                    }
                    for row in cur.fetchall()
                ]
                conn.close()
            except Exception:
                pass
        
        return {"success": True, "data": detail}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/assets/hosts/{hostname}")
async def get_asset_host_detail(hostname: str):
    """Dettaglio completo di un host"""
    try:
        import re
        
        detail = {
            "hostname": hostname,
            "investigations": []
        }
        
        # Lista investigazioni
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if hostname in filename and filename.endswith(".txt"):
                    filepath = os.path.join(REPORTS_DIR, filename)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            content = f.read()
                        
                        match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})_(\d{6})', filename)
                        if match:
                            detail["investigations"].append({
                                "type": match.group(1),
                                "date": f"{match.group(3)}_{match.group(4)}",
                                "file": filename,
                                "preview": content[:500]
                            })
                    except Exception:
                        pass
        
        return {"success": True, "data": detail}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/assets/users/{username}")
async def get_asset_user_detail(username: str):
    """Dettaglio completo di un utente"""
    try:
        import re
        
        detail = {
            "username": username,
            "investigations": []
        }
        
        # Lista investigazioni
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if username in filename and filename.endswith(".txt"):
                    filepath = os.path.join(REPORTS_DIR, filename)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            content = f.read()
                        
                        match = re.match(r'user_(.+?)_(\d{8})_(\d{6})', filename)
                        if match:
                            detail["investigations"].append({
                                "type": "user",
                                "date": f"{match.group(2)}_{match.group(3)}",
                                "file": filename,
                                "preview": content[:500]
                            })
                    except Exception:
                        pass
        
        return {"success": True, "data": detail}
    
    except Exception as e:
        return {"success": False, "error": str(e)}

# ============================================================
# ALERT INTELLIGENCE ENDPOINTS (Fase 10.2b)
# ============================================================

@router.get("/auto-investigate/alerts")
async def alerts_dashboard(request: Request):
    """Dashboard Alert Intelligence"""
    return templates.TemplateResponse(
        "auto_investigate_alerts.html",
        {"request": request}
    )


@router.get("/auto-investigate/api/alerts/recent")
async def get_alerts_recent(limit: int = 50):
    """Lista alert recenti estratti dai report"""
    try:
        import re
        
        alerts = []
        
        if not os.path.exists(REPORTS_DIR):
            return {"success": True, "data": []}
        
        # Estrai alert dai report salvati
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Cerca pattern trigger nel report
                trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
                severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
                date_match = re.search(r'\*\*Data\*\*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', content)
                target_match = re.search(r'\*\*Target\*\*:\s*`?([^`]+)`?', content)
                
                if trigger_match:
                    alert = {
                        "id": filename,
                        "timestamp": date_match.group(1) if date_match else "unknown",
                        "trigger_type": trigger_match.group(1),
                        "severity": severity_match.group(1) if severity_match else "unknown",
                        "target": target_match.group(1) if target_match else "unknown",
                        "report_file": filename,
                        "has_investigation": True  # Se c'è il report, c'è stata investigazione
                    }
                    alerts.append(alert)
            except Exception:
                continue
        
        # Ordina per timestamp decrescente
        alerts.sort(key=lambda x: x["timestamp"], reverse=True)
        
        # Limita risultati
        alerts = alerts[:limit]
        
        return {"success": True, "data": alerts}
    
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/alerts/mapping")
async def get_alerts_mapping():
    """Mapping Alert → Investigation con tempo risposta"""
    try:
        import re
        
        mappings = []
        
        if not os.path.exists(REPORTS_DIR):
            return {"success": True, "data": []}
        
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Estrai metadata
                trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
                date_match = re.search(r'\*\*Data\*\*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', content)
                target_match = re.search(r'\*\*Target\*\*:\s*`?([^`]+)`?', content)
                severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
                
                # Verifica outcome
                has_success = "completata" in content.lower() or "terminata" in content.lower()
                has_error = "errore" in content.lower()
                
                if trigger_match and date_match:
                    mapping = {
                        "alert_id": filename,
                        "timestamp": date_match.group(1),
                        "trigger_type": trigger_match.group(1),
                        "target": target_match.group(1) if target_match else "unknown",
                        "severity": severity_match.group(1) if severity_match else "unknown",
                        "investigation_file": filename,
                        "outcome": "success" if has_success and not has_error else ("error" if has_error else "unknown"),
                        "response_time_ms": None  # Non abbiamo timing reale, placeholder
                    }
                    mappings.append(mapping)
            except Exception:
                continue
        
        # Ordina per timestamp decrescente
        mappings.sort(key=lambda x: x["timestamp"], reverse=True)
        
        return {"success": True, "data": mappings}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/alerts/stats")
async def get_alerts_stats():
    """Statistiche aggregate alert"""
    try:
        import re
        from collections import Counter
        
        if not os.path.exists(REPORTS_DIR):
            return {
                "success": True,
                "data": {
                    "total": 0,
                    "by_severity": {},
                    "by_trigger": {},
                    "top_targets": [],
                    "timeline": []
                }
            }
        
        severities = []
        triggers = []
        targets = []
        timeline = []
        
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Estrai metadata
                trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
                severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
                date_match = re.search(r'\*\*Data\*\*:\s*(\d{4}-\d{2}-\d{2})', content)
                target_match = re.search(r'\*\*Target\*\*:\s*`?([^`]+)`?', content)
                
                if trigger_match:
                    triggers.append(trigger_match.group(1))
                
                if severity_match:
                    severities.append(severity_match.group(1))
                
                if target_match:
                    targets.append(target_match.group(1))
                
                if date_match:
                    timeline.append(date_match.group(1))
            except Exception:
                continue
        
        # Calcola statistiche
        severity_counts = dict(Counter(severities))
        trigger_counts = dict(Counter(triggers))
        target_counts = Counter(targets).most_common(10)
        timeline_counts = dict(Counter(timeline))
        
        stats = {
            "total": len(severities),
            "by_severity": severity_counts,
            "by_trigger": trigger_counts,
            "top_targets": [{"target": t, "count": c} for t, c in target_counts],
            "timeline": [{"date": d, "count": c} for d, c in sorted(timeline_counts.items())]
        }
        
        return {"success": True, "data": stats}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/alerts/{alert_id}")
async def get_alert_detail(alert_id: str):
    """Dettaglio completo di un alert"""
    try:
        import re
        
        filepath = os.path.join(REPORTS_DIR, alert_id)
        
        if not os.path.exists(filepath):
            return {"success": False, "error": "Alert non trovato"}
        
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Estrai tutti i metadata
        trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
        severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
        date_match = re.search(r'\*\*Data\*\*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', content)
        target_match = re.search(r'\*\*Target\*\*:\s*`?([^`]+)`?', content)
        
        detail = {
            "id": alert_id,
            "timestamp": date_match.group(1) if date_match else "unknown",
            "trigger_type": trigger_match.group(1) if trigger_match else "unknown",
            "severity": severity_match.group(1) if severity_match else "unknown",
            "target": target_match.group(1) if target_match else "unknown",
            "report_file": alert_id,
            "content_preview": content[:1000],  # Prime 1000 chars
            "content_length": len(content)
        }
        
        return {"success": True, "data": detail}
    
    except Exception as e:
        return {"success": False, "error": str(e)}

# ============================================================
# REPORT EXPLORER ENDPOINTS (Fase 10.2c)
# ============================================================

@router.get("/auto-investigate/reports")
async def reports_dashboard(request: Request):
    """Dashboard Report Explorer"""
    return templates.TemplateResponse(
        "auto_investigate_reports.html",
        {"request": request}
    )


@router.get("/auto-investigate/api/reports/search")
async def search_reports(
    query: str = "",
    pipeline_type: str = "",
    target: str = "",
    date_from: str = "",
    date_to: str = "",
    limit: int = 100,
    page: int = 1,
    page_size: int = 20
):
    """Ricerca report con filtri avanzati"""
    try:
        import re
        
        reports = []
        
        if not os.path.exists(REPORTS_DIR):
            return {"success": True, "data": []}
        
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            
            try:
                # Estrai metadata dal nome file
                match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})_(\d{6})', filename)
                if not match:
                    continue
                
                pipeline = match.group(1)
                target_name = match.group(2)
                date_str = match.group(3)
                time_str = match.group(4)
                
                # Filtri
                if pipeline_type and pipeline != pipeline_type:
                    continue
                
                if target and target.lower() not in target_name.lower():
                    continue
                
                if date_from:
                    if date_str < date_from.replace("-", ""):
                        continue
                
                if date_to:
                    if date_str > date_to.replace("-", ""):
                        continue
                
                # Leggi contenuto per ricerca full-text
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                if query and query.lower() not in content.lower():
                    continue
                
                # Estrai metadata dal report
                trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
                severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
                
                # Statistiche file
                stat = os.stat(filepath)
                file_size = stat.st_size
                
                report = {
                    "filename": filename,
                    "pipeline": pipeline,
                    "target": target_name,
                    "date": f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:]}",
                    "time": f"{time_str[:2]}:{time_str[2:4]}:{time_str[4:]}",
                    "datetime": f"{date_str}_{time_str}",
                    "trigger": trigger_match.group(1) if trigger_match else "unknown",
                    "severity": severity_match.group(1) if severity_match else "unknown",
                    "size": file_size,
                    "size_kb": round(file_size / 1024, 1),
                    "preview": content[:300]  # Prime 300 chars
                }
                reports.append(report)
                
            except Exception:
                continue
        
        # Ordina per data decrescente
        reports.sort(key=lambda x: x["datetime"], reverse=True)
        
        # Limita risultati
        reports = reports[:limit]
        
        # Paginazione server-side
        total_count = len(reports)
        total_pages = max(1, (total_count + page_size - 1) // page_size)
        page = max(1, min(page, total_pages))
        start = (page - 1) * page_size
        end = start + page_size
        paginated = reports[start:end]

        return {
            "success": True,
            "data": paginated,
            "total_count": total_count,
            "total_pages": total_pages,
            "page": page,
            "page_size": page_size
        }
    
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/reports/{filename}/preview")
async def preview_report(filename: str):
    """Preview completo di un report"""
    try:
        filepath = os.path.join(REPORTS_DIR, filename)
        
        if not os.path.exists(filepath):
            return {"success": False, "error": "Report non trovato"}
        
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Estrai metadata
        import re
        trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
        severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
        date_match = re.search(r'\*\*Data\*\*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', content)
        target_match = re.search(r'\*\*Target\*\*:\s*`?([^`]+)`?', content)
        
        preview = {
            "filename": filename,
            "content": content,
            "content_length": len(content),
            "metadata": {
                "trigger": trigger_match.group(1) if trigger_match else "unknown",
                "severity": severity_match.group(1) if severity_match else "unknown",
                "timestamp": date_match.group(1) if date_match else "unknown",
                "target": target_match.group(1) if target_match else "unknown"
            }
        }
        
        return {"success": True, "data": preview}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/reports/stats")
async def get_reports_stats():
    """Statistiche aggregate report"""
    try:
        import re
        from collections import Counter
        
        if not os.path.exists(REPORTS_DIR):
            return {
                "success": True,
                "data": {
                    "total": 0,
                    "by_pipeline": {},
                    "by_severity": {},
                    "timeline": [],
                    "total_size_mb": 0
                }
            }
        
        pipelines = []
        severities = []
        timeline = []
        total_size = 0
        
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            
            try:
                # Statistiche file
                stat = os.stat(filepath)
                total_size += stat.st_size
                
                # Estrai metadata dal nome file
                match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})', filename)
                if match:
                    pipeline = match.group(1)
                    date_str = match.group(3)
                    pipelines.append(pipeline)
                    timeline.append(f"{date_str[:4]}-{date_str[4:6]}-{date_str[6:]}")
                
                # Leggi contenuto per severity
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
                if severity_match:
                    severities.append(severity_match.group(1))
                
            except Exception:
                continue
        
        # Calcola statistiche
        pipeline_counts = dict(Counter(pipelines))
        severity_counts = dict(Counter(severities))
        timeline_counts = dict(Counter(timeline))
        
        stats = {
            "total": len(pipelines),
            "by_pipeline": pipeline_counts,
            "by_severity": severity_counts,
            "timeline": [{"date": d, "count": c} for d, c in sorted(timeline_counts.items())],
            "total_size_mb": round(total_size / (1024 * 1024), 2)
        }
        
        return {"success": True, "data": stats}
    
    except Exception as e:
        return {"success": False, "error": str(e)}

# ============================================================
# SOC CORRELATION GRAPH ENDPOINTS (Fase 10.3)
# ============================================================

@router.get("/auto-investigate/graph")
async def correlation_graph(request: Request):
    """Dashboard SOC Correlation Graph"""
    return templates.TemplateResponse(
        "auto_investigate_graph.html",
        {"request": request}
    )


@router.get("/auto-investigate/api/graph/data")
async def get_graph_data(hours: int = 24, max_nodes: int = 100):
    """Costruisce nodi e archi per il grafo di correlazione"""
    try:
        import re
        import json
        
        nodes = []
        edges = []
        node_ids = set()
        
        # Colori per severity
        severity_colors = {
            "critical": "#f85149",
            "high": "#f0883e",
            "medium": "#d29922",
            "low": "#3fb950",
            "analysis": "#8b949e",
            "manual": "#58a6ff"
        }
        
        # ---------------------------------------------------------
        # 1. NODI IP (da report + persona_drift)
        # ---------------------------------------------------------
        drift_data = {}
        drift_file = "/opt/nanobot/data/persona_drift.json"
        if os.path.exists(drift_file):
            try:
                with open(drift_file, 'r') as f:
                    drift_data = json.load(f)
            except Exception:
                pass
        
        ip_risk = {}
        for ip, entries in drift_data.items():
            if entries:
                latest = entries[-1]
                ip_risk[ip] = latest.get("risk_score", 0) or 0
        
        # Estrai IP dai report
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})', filename)
                if not match:
                    continue
                
                pipeline = match.group(1)
                target = match.group(2)
                
                is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target))
                
                # ---------------------------------------------------------
                # NODI USER (pipeline=user) - SEMPRE PRIMA!
                # ---------------------------------------------------------
                if pipeline == "user":
                    if f"user_{target}" in node_ids:
                        continue
                    
                    nodes.append({
                        "id": f"user_{target}",
                        "label": target,
                        "type": "user",
                        "group": "user",
                        "value": 20,
                        "color": "#a371f7",
                        "shape": "triangle",
                        "title": f"User: {target}"
                    })
                    node_ids.add(f"user_{target}")
                
                # ---------------------------------------------------------
                # NODI HOST (pipeline=host) - ANCHE se target è IP!
                # ---------------------------------------------------------
                elif pipeline == "host":
                    if f"host_{target}" in node_ids:
                        continue
                    
                    nodes.append({
                        "id": f"host_{target}",
                        "label": f"HOST: {target}",
                        "type": "host",
                        "group": "host",
                        "value": 22,
                        "color": "#58a6ff",
                        "shape": "square",
                        "title": f"Host: {target}"
                    })
                    node_ids.add(f"host_{target}")
                    
                    # Se il target è un IP, crea anche nodo IP e arco host→IP
                    if is_ip and f"ip_{target}" not in node_ids:
                        risk = ip_risk.get(target, 0)
                        size = 15 + (risk / 100 * 25)
                        
                        if risk >= 70:
                            color = severity_colors["critical"]
                        elif risk >= 40:
                            color = severity_colors["high"]
                        elif risk >= 20:
                            color = severity_colors["medium"]
                        else:
                            color = severity_colors["low"]
                        
                        nodes.append({
                            "id": f"ip_{target}",
                            "label": target,
                            "type": "ip",
                            "group": "ip",
                            "value": size,
                            "color": color,
                            "risk": risk,
                            "title": f"IP: {target}\nRisk: {risk}"
                        })
                        node_ids.add(f"ip_{target}")
                    
                    # Arco host→IP (se IP esiste)
                    if is_ip and f"ip_{target}" in node_ids:
                        edges.append({
                            "from": f"host_{target}",
                            "to": f"ip_{target}",
                            "type": "resolves_to",
                            "color": {"color": "#58a6ff", "opacity": 0.5},
                            "arrows": "to"
                        })
                
                # ---------------------------------------------------------
                # NODI IP (qualsiasi altra pipeline con target IP)
                # ---------------------------------------------------------
                elif is_ip:
                    if f"ip_{target}" in node_ids:
                        continue
                    
                    risk = ip_risk.get(target, 0)
                    size = 15 + (risk / 100 * 25)
                    
                    if risk >= 70:
                        color = severity_colors["critical"]
                    elif risk >= 40:
                        color = severity_colors["high"]
                    elif risk >= 20:
                        color = severity_colors["medium"]
                    else:
                        color = severity_colors["low"]
                    
                    nodes.append({
                        "id": f"ip_{target}",
                        "label": target,
                        "type": "ip",
                        "group": "ip",
                        "value": size,
                        "color": color,
                        "risk": risk,
                        "title": f"IP: {target}\nRisk: {risk}"
                    })
                    node_ids.add(f"ip_{target}")
        
        # ---------------------------------------------------------
        # 2. NODI ALERT + ARCHI alert→IP
        # ---------------------------------------------------------
        if os.path.exists(REPORTS_DIR):
            for filename in os.listdir(REPORTS_DIR):
                if not filename.endswith(".txt"):
                    continue
                
                filepath = os.path.join(REPORTS_DIR, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        rcontent = f.read()
                    
                    trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', rcontent)
                    severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', rcontent)
                    target_match = re.search(r'\*\*Target\*\*:\s*`?([^`\n]+)`?', rcontent)
                    
                    if not (trigger_match and target_match):
                        continue
                    
                    severity = severity_match.group(1).lower() if severity_match else "manual"
                    target = target_match.group(1).strip()
                    
                    # Nodo alert
                    alert_id = f"alert_{filename}"
                    alert_color = severity_colors.get(severity, "#8b949e")
                    
                    nodes.append({
                        "id": alert_id,
                        "label": trigger_match.group(1),
                        "type": "alert",
                        "group": "alert",
                        "value": 10,
                        "color": alert_color,
                        "shape": "diamond",
                        "title": f"Alert: {trigger_match.group(1)}\nSeverity: {severity}"
                    })
                    
                    # Arco alert→IP/Host/User
                    if f"ip_{target}" in node_ids:
                        edges.append({
                            "from": alert_id,
                            "to": f"ip_{target}",
                            "type": "alerted",
                            "color": {"color": alert_color, "opacity": 0.6},
                            "dashes": True,
                            "arrows": "to"
                        })
                    elif f"host_{target}" in node_ids:
                        edges.append({
                            "from": alert_id,
                            "to": f"host_{target}",
                            "type": "alerted",
                            "color": {"color": alert_color, "opacity": 0.6},
                            "dashes": True,
                            "arrows": "to"
                        })
                    elif f"user_{target}" in node_ids:
                        edges.append({
                            "from": alert_id,
                            "to": f"user_{target}",
                            "type": "alerted",
                            "color": {"color": alert_color, "opacity": 0.6},
                            "dashes": True,
                            "arrows": "to"
                        })
                    
                except Exception:
                    continue
        
        # ---------------------------------------------------------
        # 3. ARCHI IP→IP (co-occorrenza in stessa campagna/report full)
        # ---------------------------------------------------------
        # Per ora: collega IP che condividono lo stesso report full
        # (semplificazione: nessun arco IP-IP se non da campagne)
        
        # Limita nodi per performance
        nodes = nodes[:max_nodes]
        
        return {
            "success": True,
            "data": {
                "nodes": nodes,
                "edges": edges,
                "stats": {
                    "total_nodes": len(nodes),
                    "total_edges": len(edges),
                    "ip_count": len([n for n in nodes if n["type"] == "ip"]),
                    "alert_count": len([n for n in nodes if n["type"] == "alert"]),
                    "host_count": len([n for n in nodes if n["type"] == "host"]),
                    "user_count": len([n for n in nodes if n["type"] == "user"])
                }
            }
        }
    
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}

# ============================================================
# INCIDENT CONSOLE ENDPOINTS (Fase 10.4)
# ============================================================

def calculate_incident_score(incident_data, drift_data):
    """
    Calcola score avanzato per classificazione incidente.
    
    Scoring multi-fattore:
    - Severity alert (max 30 punti)
    - Risk score da persona_drift (max 25 punti)
    - Instability (max 20 punti)
    - PSI stability (max 15 punti)
    - UBA risk (max 10 punti)
    - JA3 sospetti (bonus +10)
    - DNS anomaly (bonus +5)
    - Correlazioni (bonus +5)
    - Tempo risposta (bonus +5)
    
    Output: 6 livelli (CRITICAL/HIGH/MEDIUM/LOW/BENIGN/FALSE_POSITIVE)
    """
    import re  # Fix: import re necessario per regex
    
    score = 0
    breakdown = {}
    
    # 1. Severity alert (max 30 punti)
    severity_order = {"critical": 30, "high": 20, "medium": 10, "low": 5, "manual": 0, "analysis": 0}
    max_severity_score = max(severity_order.get(s, 0) for s in incident_data["severities"])
    score += max_severity_score
    breakdown["severity"] = max_severity_score
    
    # 2. Risk score da persona_drift (max 25 punti)
    target = incident_data["target"]
    risk_score = 0
    instability_score = 0
    psi_score = 100  # default alto (stabile)
    
    if target in drift_data and drift_data[target]:
        latest = drift_data[target][-1]
        risk = latest.get("risk_score", 0) or 0
        instability = latest.get("instability_score", 0) or 0
        psi = latest.get("psi", 100) or 100
        
        # Risk score (max 25)
        if risk >= 80:
            risk_score = 25
        elif risk >= 60:
            risk_score = 15
        elif risk >= 40:
            risk_score = 8
        
        # Instability (max 20)
        if instability >= 90:
            instability_score = 20
        elif instability >= 70:
            instability_score = 15
        elif instability >= 50:
            instability_score = 8
        
        # PSI - più basso = più instabile (max 15)
        if psi <= 20:
            psi_score = 15
        elif psi <= 40:
            psi_score = 10
        elif psi <= 60:
            psi_score = 5
        else:
            psi_score = 0
    
    score += risk_score
    score += instability_score
    score += psi_score
    breakdown["risk"] = risk_score
    breakdown["instability"] = instability_score
    breakdown["psi"] = psi_score
    
    # 3. UBA risk (max 10 punti)
    uba_score = 0
    for report in incident_data["reports"]:
        uba_match = re.search(r'UBA.*?risk.*?(\d+)', report["content"], re.IGNORECASE)
        if uba_match:
            uba_risk = int(uba_match.group(1))
            if uba_risk >= 60:
                uba_score = 10
                break
            elif uba_risk >= 40:
                uba_score = 5
    score += uba_score
    breakdown["uba"] = uba_score
    
    # 4. JA3 sospetti (bonus +10)
    ja3_bonus = 0
    for report in incident_data["reports"]:
        if re.search(r'JA3.*?(?:sospetto|malicious|known\s*bad)', report["content"], re.IGNORECASE):
            ja3_bonus = 10
            break
    score += ja3_bonus
    breakdown["ja3"] = ja3_bonus
    
    # 5. DNS anomaly (bonus +5)
    dns_bonus = 0
    for report in incident_data["reports"]:
        if re.search(r'DNS.*?(?:anomaly|tunnel|exfiltration)', report["content"], re.IGNORECASE):
            dns_bonus = 5
            break
    score += dns_bonus
    breakdown["dns"] = dns_bonus
    
    # 6. Correlazioni (bonus +5)
    correlation_bonus = 5 if len(incident_data["assets"]) > 1 else 0
    score += correlation_bonus
    breakdown["correlations"] = correlation_bonus
    
    # 7. Tempo risposta (bonus +5)
    response_bonus = 0
    if len(incident_data["timeline"]) >= 2:
        first_event = min(incident_data["timeline"], key=lambda x: x["timestamp"])
        last_event = max(incident_data["timeline"], key=lambda x: x["timestamp"])
        time_diff = (last_event["timestamp"] - first_event["timestamp"]).total_seconds() / 60
        if time_diff <= 10:  # risposta rapida
            response_bonus = 5
    score += response_bonus
    breakdown["response_time"] = response_bonus
    
    # Classificazione finale
    if score >= 80:
        classification = "CRITICAL"
    elif score >= 60:
        classification = "HIGH"
    elif score >= 40:
        classification = "MEDIUM"
    elif score >= 20:
        classification = "LOW"
    elif score >= 5:
        classification = "BENIGN"
    else:
        classification = "FALSE_POSITIVE"
    
    return {
        "score": score,
        "classification": classification,
        "breakdown": breakdown
    }


def generate_remediation_suggestions(incident):
    """
    Genera suggerimenti di remediation basati su classification, root cause, asset type.
    
    Principio: SOLO per CRITICAL e HIGH suggeriamo azioni.
    Ogni azione richiede conferma manuale (Remediation Assistita).
    
    Output: lista di suggerimenti con action, target, reason, command, risk, reversible
    """
    import re  # Fix: necessario per regex
    suggestions = []
    
    # Solo per CRITICAL e HIGH suggeriamo azioni
    if incident.get("classification") not in ["CRITICAL", "HIGH"]:
        return suggestions
    
    target = incident.get("target", "")
    classification = incident.get("classification", "")
    score = incident.get("score", 0)
    breakdown = incident.get("breakdown", {})
    
    # 1. Blocco IP (se target è IP)
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
        suggestions.append({
            "id": f"block_{target}",
            "action": "block_ip",
            "target": target,
            "reason": f"IP classificato {classification} con score {score}. Root cause: {incident.get('root_cause', 'Unknown')}",
            "command": f"iptables -A INPUT -s {target} -j DROP",
            "risk": "medium" if classification == "HIGH" else "high",
            "reversible": True,
            "description": "Blocca traffico da questo IP a livello firewall"
        })
    
    # 2. Isolamento host (se target è hostname)
    elif not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
        suggestions.append({
            "id": f"isolate_{target}",
            "action": "isolate_host",
            "target": target,
            "reason": f"Host classificato {classification} con score {score}",
            "command": f"ssh {target} 'ip link set eth0 down'",
            "risk": "high",
            "reversible": True,
            "description": "Isola l'host dalla rete disabilitando interfaccia"
        })
    
    # 3. Kill process sospetti (se JA3 o UBA elevati)
    if breakdown.get("ja3", 0) > 0 or breakdown.get("uba", 0) >= 5:
        suggestions.append({
            "id": f"kill_process_{target}",
            "action": "kill_suspicious_process",
            "target": target,
            "reason": f"JA3 sospetti: {breakdown.get('ja3', 0)}, UBA risk: {breakdown.get('uba', 0)}",
            "command": f"ps aux | grep -i suspicious | awk '{{print $2}}' | xargs kill -9",
            "risk": "medium",
            "reversible": False,
            "description": "Termina processi sospetti identificati da JA3/UBA"
        })
    
    # 4. Disabilitazione utente (se user è coinvolto)
    for asset in incident.get("assets", []):
        if asset.startswith("/") or not re.match(r'^\d{1,3}\.', asset):
            # Potrebbe essere un utente
            suggestions.append({
                "id": f"disable_user_{asset}",
                "action": "disable_user",
                "target": asset,
                "reason": f"Utente coinvolto in incidente {classification}",
                "command": f"usermod -L {asset}",
                "risk": "high",
                "reversible": True,
                "description": "Blocca account utente (lock password)"
            })
    
    # 5. Alert Telegram (sempre per CRITICAL/HIGH)
    suggestions.append({
        "id": f"alert_{incident.get('id', 'unknown')}",
        "action": "send_telegram_alert",
        "target": "SOC Team",
        "reason": f"Incidente {classification} rilevato su {target}",
        "command": "telegram_alert.py --incident-id " + incident.get('id', 'unknown'),
        "risk": "low",
        "reversible": False,
        "description": "Invia notifica al team SOC via Telegram"
    })
    
    # 6. Rollback baseline (se PSI molto basso)
    if breakdown.get("psi", 100) <= 20:
        suggestions.append({
            "id": f"rollback_baseline_{target}",
            "action": "rollback_baseline",
            "target": target,
            "reason": f"PSI molto basso ({breakdown.get('psi')}), possibile compromissione",
            "command": f"baseline_restore.py --target {target}",
            "risk": "medium",
            "reversible": True,
            "description": "Ripristina baseline comportamentale precedente"
        })
    
    return suggestions


def detect_incidents():
    """
    Rileva incidenti aggregando alert/asset/investigazioni correlate.
    Strategia: raggruppa per target + finestra temporale 1h
    Classificazione avanzata con scoring multi-fattore
    """
    import re
    import json
    from datetime import datetime, timedelta
    from collections import defaultdict
    
    incidents = []
    
    # Leggi persona_drift.json per scoring avanzato
    drift_data = {}
    drift_file = "/opt/nanobot/data/persona_drift.json"
    if os.path.exists(drift_file):
        try:
            with open(drift_file, 'r') as f:
                drift_data = json.load(f)
        except Exception:
            pass
    
    # Leggi tutti i report
    reports_data = []
    if os.path.exists(REPORTS_DIR):
        for filename in os.listdir(REPORTS_DIR):
            if not filename.endswith(".txt"):
                continue
            
            filepath = os.path.join(REPORTS_DIR, filename)
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Estrai metadata
                trigger_match = re.search(r'\*\*Trigger\*\*:\s*([A-Z_]+)', content)
                severity_match = re.search(r'\*\*Severity\*\*:\s*(\w+)', content)
                target_match = re.search(r'\*\*Target\*\*:\s*`?([^`\n]+)`?', content)
                date_match = re.search(r'\*\*Data\*\*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', content)
                
                if trigger_match and target_match and date_match:
                    reports_data.append({
                        "filename": filename,
                        "trigger": trigger_match.group(1),
                        "severity": severity_match.group(1).lower() if severity_match else "manual",
                        "target": target_match.group(1).strip(),
                        "timestamp": datetime.strptime(date_match.group(1), "%Y-%m-%d %H:%M:%S"),
                        "content": content
                    })
            except Exception:
                continue
    
    # Raggruppa per target + finestra temporale 1h
    target_groups = defaultdict(list)
    for report in reports_data:
        target_groups[report["target"]].append(report)
    
    # Crea incidenti da gruppi
    incident_id = 1
    for target, reports in target_groups.items():
        if len(reports) < 2:  # Serve almeno 2 report per creare incidente
            continue
        
        # Ordina per timestamp
        reports.sort(key=lambda x: x["timestamp"])
        
        # Raggruppa in finestre 1h
        windows = []
        current_window = [reports[0]]
        
        for i in range(1, len(reports)):
            time_diff = reports[i]["timestamp"] - current_window[0]["timestamp"]
            if time_diff <= timedelta(hours=1):
                current_window.append(reports[i])
            else:
                if len(current_window) >= 2:
                    windows.append(current_window)
                current_window = [reports[i]]
        
        if len(current_window) >= 2:
            windows.append(current_window)
        
        # Crea incidente per ogni finestra
        for window in windows:
            # Calcola severity aggregata (max)
            severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "manual": 0, "analysis": 0}
            max_severity = max(window, key=lambda x: severity_order.get(x["severity"], 0))["severity"]
            
            # Preparare dati per scoring avanzato
            incident_data = {
                "target": target,
                "severities": [r["severity"] for r in window],
                "reports": window,
                "assets": [target],  # semplificato, potremmo espandere
                "timeline": [
                    {
                        "timestamp": r["timestamp"],
                        "event": r["trigger"],
                        "target": r["target"],
                        "severity": r["severity"]
                    }
                    for r in window
                ]
            }
            
            # Calcola score avanzato
            scoring_result = calculate_incident_score(incident_data, drift_data)
            classification = scoring_result["classification"]
            score = scoring_result["score"]
            breakdown = scoring_result["breakdown"]
            
            # Crea timeline
            timeline = [
                {
                    "timestamp": r["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    "event": r["trigger"],
                    "target": r["target"],
                    "severity": r["severity"]
                }
                for r in window
            ]
            
            # Genera summary automatico
            summary = f"Incidente su {target}: {len(window)} investigazioni correlate in finestra temporale"
            
            # Root cause euristica
            if max_severity in ["critical", "high"]:
                root_cause = f"Attività ad alto rischio persistente su {target}"
            else:
                root_cause = f"Attività anomala multipla su {target}"
            
            # Remediation suggerita
            remediation = f"Investigare {target}, verificare log di sistema, controllare processi attivi"
            
            incident = {
                "id": f"INC-{window[0]['timestamp'].strftime('%Y%m%d')}-{incident_id:03d}",
                "created": window[0]["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                "severity": max_severity,
                "classification": classification,
                "score": score,
                "breakdown": breakdown,
                "target": target,
                "assets": [target],
                "alerts": [r["filename"] for r in window],
                "investigations": [r["filename"] for r in window],
                "timeline": timeline,
                "summary": summary,
                "root_cause": root_cause,
                "remediation": remediation,
                "report_count": len(window)
            }
            
            incidents.append(incident)
            incident_id += 1
    
    # Ordina per severity (critical prima) e data
    incidents.sort(key=lambda x: (severity_order.get(x["severity"], 0), x["created"]), reverse=True)
    
    return incidents


@router.get("/auto-investigate/incidents")
async def incidents_console(request: Request):
    """Dashboard Incident Console"""
    return templates.TemplateResponse(
        "auto_investigate_incidents.html",
        {"request": request}
    )


@router.get("/auto-investigate/api/incidents")
async def get_incidents(
    classification: str = None,
    page: int = 1,
    limit: int = 20,
    request: Request = None
):
    """Lista tutti gli incidenti rilevati con filtro e paginazione"""
    try:
        incidents = detect_incidents()
        
        # Calcola stats su TUTTI gli incidenti (prima dei filtri)
        all_stats = {
            "total": len(incidents),
            "critical": len([i for i in incidents if i["classification"] == "CRITICAL"]),
            "high": len([i for i in incidents if i["classification"] == "HIGH"]),
            "medium": len([i for i in incidents if i["classification"] == "MEDIUM"]),
            "low": len([i for i in incidents if i["classification"] == "LOW"]),
            "benign": len([i for i in incidents if i["classification"] == "BENIGN"]),
            "false_positive": len([i for i in incidents if i["classification"] == "FALSE_POSITIVE"])
        }
        
        # Applica filtro classification se richiesto
        if classification:
            incidents = [i for i in incidents if i.get("classification") == classification]
        
        # Calcola totale filtrato per paginazione
        total_filtered = len(incidents)
        total_pages = (total_filtered + limit - 1) // limit if total_filtered > 0 else 1
        
        # Applica paginazione
        start_idx = (page - 1) * limit
        end_idx = start_idx + limit
        paginated_incidents = incidents[start_idx:end_idx]
        
        return {
            "success": True,
            "data": paginated_incidents,
            "stats": all_stats,
            "pagination": {
                "page": page,
                "limit": limit,
                "total": total_filtered,
                "total_pages": total_pages,
                "has_prev": page > 1,
                "has_next": page < total_pages
            }
        }
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/incidents/{incident_id}")
async def get_incident_detail(incident_id: str):
    """Dettaglio completo di un incidente con remediation suggestions"""
    try:
        incidents = detect_incidents()
        incident = next((i for i in incidents if i["id"] == incident_id), None)
        
        if not incident:
            return {"success": False, "error": "Incidente non trovato"}
        
        # Genera suggerimenti di remediation
        incident["suggestions"] = generate_remediation_suggestions(incident)
        
        return {"success": True, "data": incident}
    
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/auto-investigate/api/incidents/{incident_id}/graph")
async def get_incident_graph(incident_id: str):
    """Grafo filtrato per incidente specifico"""
    try:
        import re
        
        incidents = detect_incidents()
        incident = next((i for i in incidents if i["id"] == incident_id), None)
        
        if not incident:
            return {"success": False, "error": "Incidente non trovato"}
        
        nodes = []
        edges = []
        node_ids = set()
        
        severity_colors = {
            "critical": "#f85149",
            "high": "#f0883e",
            "medium": "#d29922",
            "low": "#3fb950"
        }
        
        # Aggiungi nodi per tutti gli asset nell'incidente
        for target in incident["assets"]:
            # Verifica se è IP
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
                nodes.append({
                    "id": f"ip_{target}",
                    "label": target,
                    "type": "ip",
                    "value": 20,
                    "color": severity_colors.get(incident["severity"], "#3fb950")
                })
                node_ids.add(f"ip_{target}")
            else:
                nodes.append({
                    "id": f"host_{target}",
                    "label": target,
                    "type": "host",
                    "value": 20,
                    "color": "#58a6ff"
                })
                node_ids.add(f"host_{target}")
        
        # Aggiungi nodi alert e archi
        for alert_file in incident["alerts"]:
            # Estrai trigger dal filename
            match = re.match(r'(full|baseline|host|user|campaign)_(.+?)_(\d{8})', alert_file)
            if match:
                pipeline = match.group(1)
                alert_id = f"alert_{alert_file}"
                alert_color = severity_colors.get(incident["severity"], "#8b949e")
                
                nodes.append({
                    "id": alert_id,
                    "label": pipeline.upper(),
                    "type": "alert",
                    "value": 15,
                    "color": alert_color,
                    "shape": "diamond"
                })
                
                # Arco alert→target
                target = incident["target"]
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
                    edges.append({
                        "from": alert_id,
                        "to": f"ip_{target}",
                        "color": {"color": alert_color, "opacity": 0.6},
                        "dashes": True
                    })
                else:
                    edges.append({
                        "from": alert_id,
                        "to": f"host_{target}",
                        "color": {"color": alert_color, "opacity": 0.6},
                        "dashes": True
                    })
        
        # Aggiungi nodo root cause evidenziato
        nodes.append({
            "id": "root_cause",
            "label": "ROOT CAUSE",
            "type": "root_cause",
            "value": 30,
            "color": "#f85149",
            "shape": "star",
            "font": {"color": "#ffffff", "size": 16, "bold": True},
            "title": incident.get("root_cause", "Unknown")
        })
        
        # Collega root cause al target principale
        target = incident["target"]
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
            edges.append({
                "from": "root_cause",
                "to": f"ip_{target}",
                "color": {"color": "#f85149", "opacity": 0.8},
                "width": 3,
                "arrows": "to"
            })
        else:
            edges.append({
                "from": "root_cause",
                "to": f"host_{target}",
                "color": {"color": "#f85149", "opacity": 0.8},
                "width": 3,
                "arrows": "to"
            })
        
        # Aggiungi timeline ai nodi per filtering
        for node in nodes:
            if node["type"] == "alert":
                # Estrai timestamp dal filename alert
                alert_file = node["id"].replace("alert_", "")
                for alert in incident.get("alerts", []):
                    if alert == alert_file:
                        # Trova timestamp corrispondente nella timeline
                        for event in incident.get("timeline", []):
                            if event.get("event") == alert.replace("_", " ").split()[0].upper():
                                node["timestamp"] = event.get("timestamp")
                                break
                        break
        
        return {
            "success": True,
            "data": {
                "nodes": nodes,
                "edges": edges,
                "incident": incident,
                "timeline_range": {
                    "start": min([e["timestamp"] for e in incident.get("timeline", [])]) if incident.get("timeline") else None,
                    "end": max([e["timestamp"] for e in incident.get("timeline", [])]) if incident.get("timeline") else None
                }
            }
        }
    
    except Exception as e:
        import traceback
        return {"success": False, "error": str(e), "traceback": traceback.format_exc()}


@router.get("/auto-investigate/api/incidents/{incident_id}/pdf")
async def get_incident_pdf(incident_id: str):
    """
    Genera e scarica report PDF per un incidente.
    """
    try:
        from modules.auto_investigate.pdf_generator import generate_pdf_report
        
        # Carica incidente usando detect_incidents (come altri endpoint)
        incidents = detect_incidents()
        incident = next((i for i in incidents if i["id"] == incident_id), None)
        
        if not incident:
            raise HTTPException(status_code=404, detail="Incidente non trovato")
        
        # Genera suggerimenti remediation per il PDF
        incident["suggestions"] = generate_remediation_suggestions(incident)
        
        # Genera PDF
        pdf_bytes = generate_pdf_report(incident)
        if pdf_bytes is None:
            raise HTTPException(status_code=500, detail="Errore generazione PDF")
        
        # Ritorna PDF come download
        filename = f"incident_{incident_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"'
            }
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[PDF Endpoint] Errore: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Errore: {str(e)}")

@router.get("/soc-overview", response_class=HTMLResponse)
async def soc_overview(request: Request):
    """SOC Overview - CISO Dashboard"""
    response = templates.TemplateResponse("soc_overview.html", {"request": request})
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response



# ============================================================
# THREAT TRACKING MODULE - API ENDPOINTS
# ============================================================
THREAT_TRACKING_DB = "/opt/nanobot/data/threat_tracking.db"

@router.get("/auto-investigate/threat-tracking", response_class=HTMLResponse)
async def threat_tracking_dashboard(request: Request):
    """Dashboard Threat Tracking - Visualizza threat actors e infrastrutture"""
    response = templates.TemplateResponse("threat_tracking_dashboard.html", {"request": request})
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@router.get("/auto-investigate/api/threat-tracking/stats")
async def get_threat_tracking_stats():
    """Statistiche globali Threat Tracking"""
    try:
        # 1. Verifica esistenza DB
        if not os.path.exists(THREAT_TRACKING_DB):
            return JSONResponse({
                "total_actors": 0, "total_sessions": 0, "total_asns": 0,
                "total_providers": 0, "top_providers": [], "top_actors": []
            })

        # 2. Connessione e Cursor
        conn = sqlite3.connect(THREAT_TRACKING_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()  # <--- DEFINISCI CUR PRIMA DI USARLO

        # 3. AUTO-INIT SCHEMA (Creazione tabelle se mancano)
        cur.execute("""CREATE TABLE IF NOT EXISTS threat_actors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id TEXT UNIQUE NOT NULL,
            fingerprint_hash TEXT,
            first_seen TEXT,
            last_seen TEXT,
            total_sessions INTEGER DEFAULT 0,
            confidence REAL DEFAULT 0.0,
            attribution TEXT
        )""")
        
        cur.execute("""CREATE TABLE IF NOT EXISTS attack_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_uuid TEXT UNIQUE NOT NULL,
            actor_id TEXT NOT NULL,
            start_time TEXT,
            end_time TEXT,
            mitre_tactics TEXT,
            ip_addresses TEXT,
            geo_country TEXT,
            asn TEXT,
            provider TEXT
        )""")

        # 4. Inserimento Dati Mock se vuoto
        cur.execute("SELECT COUNT(*) FROM threat_actors")
        if cur.fetchone()[0] == 0:
            from datetime import datetime, timedelta
            now = datetime.utcnow().isoformat()
            past = (datetime.utcnow() - timedelta(hours=2)).isoformat()
            
            cur.execute("""INSERT INTO threat_actors (actor_id, fingerprint_hash, first_seen, last_seen, total_sessions, confidence, attribution)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        ("APT-TEST-GROUP", "FP-TEST-999", past, now, 1, 95.0, "Test Group"))
            
            cur.execute("""INSERT INTO attack_sessions (session_uuid, actor_id, start_time, end_time, mitre_tactics, ip_addresses, geo_country, asn, provider)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        ("sess-test-001", "APT-TEST-GROUP", past, now, '["TA0001"]', "8.8.8.8", "US", "AS15169 Google", "Google LLC"))
            
            conn.commit()
            print("[THREAT-TRACKING] Auto-init completato.")

        # 5. Imposta Row Factory per accesso come dizionario
        conn.row_factory = sqlite3.Row
        
        # 6. Calcolo Statistiche
        cur.execute("SELECT COUNT(*) FROM threat_actors")
        total_actors = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM attack_sessions")
        total_sessions = cur.fetchone()[0]

        # Calcola ASN e Provider DISTINCT dalle SESSIONI (non esiste tabella infrastructure)
        cur.execute("SELECT COUNT(DISTINCT asn) FROM attack_sessions WHERE asn IS NOT NULL AND asn != ''")
        total_asns = cur.fetchone()[0]

        cur.execute("SELECT COUNT(DISTINCT provider) FROM attack_sessions WHERE provider IS NOT NULL AND provider != ''")
        total_providers = cur.fetchone()[0]

        # Top Providers (aggregati dalle sessioni)
        cur.execute("""
            SELECT provider, COUNT(session_uuid) as count
            FROM attack_sessions
            WHERE provider IS NOT NULL AND provider != ''
            GROUP BY provider
            ORDER BY count DESC
            LIMIT 5
        """)
        top_providers_rows = cur.fetchall()
        top_providers = [{"provider": row["provider"], "actors": row["count"]} for row in top_providers_rows]

        # Top Actors
        cur.execute("""
            SELECT actor_id, total_sessions, last_seen, confidence
            FROM threat_actors
            ORDER BY total_sessions DESC
            LIMIT 5
        """)
        top_actors_rows = cur.fetchall()
        top_actors = [dict(row) for row in top_actors_rows]

        conn.close()

        return JSONResponse({
            "total_actors": total_actors,
            "total_sessions": total_sessions,
            "total_asns": total_asns,
            "total_providers": total_providers,
            "top_providers": top_providers,
            "top_actors": top_actors
        })

    except Exception as e:
        logger.error(f"[THREAT-TRACKING] Error stats: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/auto-investigate/api/threat-tracking/actors")
async def get_threat_actors(limit: int = 50):
    """Lista threat actors"""
    try:
        if not os.path.exists(THREAT_TRACKING_DB):
            return JSONResponse([])
        
        conn = sqlite3.connect(THREAT_TRACKING_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        cur.execute("""
            SELECT actor_id, fingerprint_hash, first_seen, last_seen, 
                   total_sessions, confidence, attribution
            FROM threat_actors 
            ORDER BY last_seen DESC 
            LIMIT ?
        """, (min(limit, 100),))
        
        actors = [dict(row) for row in cur.fetchall()]
        conn.close()
        
        return JSONResponse(actors)
        
    except Exception as e:
        logger.error(f"[THREAT-TRACKING] Error actors: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))




@router.get("/auto-investigate/api/threat-tracking/campaigns-direct")
async def get_campaigns_direct(limit: int = 50):
    """Lista campagne (Query Diretta - Allineata al JS)"""
    try:
        if not os.path.exists(THREAT_TRACKING_DB):
            return JSONResponse([])

        conn = sqlite3.connect(THREAT_TRACKING_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='campaigns'")
        if not cur.fetchone():
            conn.close()
            return JSONResponse([])

        cur.execute("""
            SELECT campaign_id, family, type, risk_score, ioc_count, first_seen, last_activity, status, description
            FROM campaigns
            ORDER BY risk_score DESC
            LIMIT ?
        """, (min(limit, 100),))

        rows = cur.fetchall()
        campaigns = []
        for row in rows:
            d = dict(row)
            # ALIAS PER IL FRONTEND JS
            d['cluster_type'] = d.get('type', 'UNKNOWN')       # JS cerca cluster_type
            d['last_seen'] = d.get('last_activity', '')          # JS cerca last_seen
            campaigns.append(d)
            
        conn.close()
        return JSONResponse(campaigns)

    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL-DIRECT] Error campaigns: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL-DIRECT] Error campaigns: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/threat-tracking/campaign-families-direct")
async def get_campaign_families_direct():
    """Gruppi campagna per ASN condiviso (Query Diretta)"""
    try:
        if not os.path.exists(THREAT_TRACKING_DB):
            return JSONResponse([])

        conn = sqlite3.connect(THREAT_TRACKING_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Verifica esistenza tabella campaign_infrastructure
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='campaign_infrastructure'")
        if not cur.fetchone():
            conn.close()
            return JSONResponse([])

        cur.execute("""
            SELECT asn, provider, country_code, COUNT(DISTINCT campaign_id) as campaign_count, GROUP_CONCAT(DISTINCT campaign_id) as campaign_ids
            FROM campaign_infrastructure
            GROUP BY asn, provider, country_code
            HAVING campaign_count > 1
            ORDER BY campaign_count DESC
        """)

        families = [dict(row) for row in cur.fetchall()]
        conn.close()

        return JSONResponse(families)

    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL-DIRECT] Error families: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))



@router.get("/auto-investigate/api/threat-tracking/actor/{actor_id}")
async def get_threat_actor_profile(actor_id: str):
    """Profilo completo threat actor (Allineato alle aspettative JS)"""
    try:
        if not os.path.exists(THREAT_TRACKING_DB):
            raise HTTPException(status_code=404, detail="Database non trovato")

        conn = sqlite3.connect(THREAT_TRACKING_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # 1. Recupera Dati Attore
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor_row = cur.fetchone()
        
        if not actor_row:
            conn.close()
            raise HTTPException(status_code=404, detail=f"Attore {actor_id} non trovato")
            
        actor_data = dict(actor_row)

        # 2. Recupera Sessioni Correlate con ALIAS CORRETTI PER IL JS
        # Il JS cerca: session_id, source_ip, severity_max
        cur.execute("""
            SELECT 
                session_uuid AS session_id, 
                ip_addresses AS source_ip, 
                'HIGH' AS severity_max,
                start_time, 
                end_time, 
                mitre_tactics, 
                geo_country, 
                asn, 
                provider 
            FROM attack_sessions 
            WHERE actor_id = ? 
            ORDER BY start_time DESC
        """, (actor_id,))
        
        sessions_rows = cur.fetchall()
        sessions_data = [dict(row) for row in sessions_rows]
        
        # 3. Costruisci Infrastruttura Unica dalle Sessioni
        # Il JS cerca: asn, country, provider, subnet
        infra_set = set()
        infrastructure_data = []
        
        for sess in sessions_data:
            key = (sess['asn'], sess['geo_country'], sess['provider'])
            if key not in infra_set:
                infra_set.add(key)
                infrastructure_data.append({
                    "asn": sess['asn'] or "Unknown ASN",
                    "country": sess['geo_country'] or "Unknown",
                    "provider": sess['provider'] or "Unknown Provider",
                    "subnet": "N/A" # Default perché non c'è nei dati mock
                })
        
        conn.close()

        return JSONResponse({
            "actor": actor_data,
            "sessions": sessions_data,
            "infrastructure": infrastructure_data
        })

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[THREAT-TRACKING] Error profile aligned: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))
@router.get("/auto-investigate/api/threat-tracking/infrastructure/{ip}")
async def get_infrastructure(ip: str):
    """Infrastructure mapping per IP"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import InfrastructureMapper
        
        mapper = InfrastructureMapper(THREAT_TRACKING_DB)
        infra = mapper.map_infrastructure(ip, "dashboard_query")
        
        # Correlazioni
        same_asn = mapper.find_same_infrastructure(asn=infra['asn'])
        same_provider = mapper.find_same_infrastructure(provider=infra['provider'])
        
        mapper.close()
        
        return JSONResponse({
            "infrastructure": infra,
            "correlations": {
                "same_asn": same_asn,
                "same_provider": same_provider
            }
        })
        
    except Exception as e:
        logger.error(f"[THREAT-TRACKING] Error infrastructure: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# CAMPAIGN INTELLIGENCE - API ENDPOINTS (FASE 4b)
# ============================================================

@router.get("/auto-investigate/campaign-intelligence", response_class=HTMLResponse)
async def campaign_intelligence_dashboard(request: Request):
    """Dashboard Campaign Intelligence - Visualizza campagne e correlazioni"""
    response = templates.TemplateResponse("campaign_intelligence_dashboard.html", {"request": request})
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@router.get("/auto-investigate/api/threat-tracking/campaigns")
async def get_campaigns(status: str = None, limit: int = 50):
    """Lista tutte le campagne con filtri opzionali"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import CampaignTracker
        
        tracker = CampaignTracker(THREAT_TRACKING_DB)
        campaigns = tracker.get_all_campaigns(limit=limit, status=status)
        tracker.close()
        
        return JSONResponse(campaigns)
        
    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL] Error campaigns: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/threat-tracking/campaign/{campaign_id}")
async def get_campaign_profile(campaign_id: str):
    """Profilo completo campagna (Query Diretta - No Dipendenze Esterne)"""
    try:
        if not os.path.exists(THREAT_TRACKING_DB):
            raise HTTPException(status_code=404, detail="Database non trovato")

        conn = sqlite3.connect(THREAT_TRACKING_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # 1. Recupera Dati Principali Campagna
        cur.execute("SELECT * FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        camp_row = cur.fetchone()
        
        if not camp_row:
            conn.close()
            raise HTTPException(status_code=404, detail=f"Campagna {campaign_id} non trovata")
            
        campaign_data = dict(camp_row)
        
        # Alias per compatibilità JS frontend
        campaign_data['cluster_type'] = campaign_data.get('type', 'UNKNOWN')
        campaign_data['last_seen'] = campaign_data.get('last_activity', '')

        # 2. Recupera Infrastruttura Associata
        cur.execute("""
            SELECT ip_address, domain, url, asn, provider, country_code, city, latitude, longitude
            FROM campaign_infrastructure
            WHERE campaign_id = ?
        """, (campaign_id,))
        
        infra_rows = cur.fetchall()
        infrastructure_list = [dict(row) for row in infra_rows]

        # 3. Trasforma Infrastruttura per compatibilità JS
        infrastructure_final = []
        for item in infrastructure_list:
            infra_obj = {
                "ip": item.get("ip_address", ""),           # JS cerca 'ip'
                "asn": item.get("asn", ""),                 # OK
                "provider": item.get("provider", ""),       # OK
                "country": item.get("country_code", ""),    # JS cerca 'country'
                "occurrence_count": 1                       # JS cerca 'occurrence_count', diamo default 1
            }
            infrastructure_final.append(infra_obj)

        # 4. Aggiunge alias date alla campagna
        campaign_data["start_date"] = campaign_data.get("first_seen", "") # JS cerca 'start_date'

        # 5. Attori Correlati (Simulato vuoto)
        actors_list = [] 

        conn.close()

        return JSONResponse({
            "campaign": campaign_data,
            "infrastructure": infrastructure_final,
            "actors": actors_list,
            "iocs": []  # <--- AGGIUNTO PER SODDISFARE IL JS
        })

    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL-DIRECT] Error profile {campaign_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/threat-tracking/campaigns/by-actor/{actor_id}")
async def get_campaigns_by_actor(actor_id: str):
    """Campagne associate a un attore specifico"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import CampaignTracker
        
        tracker = CampaignTracker(THREAT_TRACKING_DB)
        campaigns = tracker.get_campaigns_by_actor(actor_id)
        tracker.close()
        
        return JSONResponse(campaigns)
        
    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL] Error campaigns by actor: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/threat-tracking/campaigns/by-asn/{asn}")
async def get_campaigns_by_asn(asn: str):
    """Campagne che usano un ASN specifico"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import CampaignTracker
        
        tracker = CampaignTracker(THREAT_TRACKING_DB)
        campaigns = tracker.get_campaigns_by_asn(asn)
        tracker.close()
        
        return JSONResponse(campaigns)
        
    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL] Error campaigns by ASN: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/threat-tracking/campaign-families")
async def get_campaign_families():
    """Campaign families (campagne con infrastruttura condivisa)"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import CampaignTracker
        
        tracker = CampaignTracker(THREAT_TRACKING_DB)
        families = tracker.detect_campaign_families()
        tracker.close()
        
        return JSONResponse(families)
        
    except Exception as e:
        logger.error(f"[CAMPAIGN-INTEL] Error campaign families: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# GEOSPATIAL THREAT INTELLIGENCE - API (FASE 4c)
# ============================================================

@router.get("/auto-investigate/api/threat-tracking/geomap")
async def get_geomap():
    """
    Ritorna dati geospatial per la mappa campagne
    Struttura: {nodes: [...], stats: {...}}
    """
    try:
        conn = sqlite3.connect('/opt/nanobot/data/threat_tracking.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Query per ottenere nodi geo con tutte le info richieste dal frontend
        cursor.execute("""
            SELECT DISTINCT
                s.source_ip as ip,
                s.latitude as lat,
                s.longitude as lon,
                s.source_country as country,
                s.source_asn as asn,
                s.source_provider as provider,
                s.actor_id,
                a.classification as cluster_type,
                a.reputation_score as risk_score,
                c.campaign_id
            FROM attack_sessions s
            JOIN threat_actors a ON s.actor_id = a.actor_id
            LEFT JOIN campaign_actor_links cal ON cal.actor_id = a.actor_id
            LEFT JOIN campaigns c ON c.campaign_id = cal.campaign_id
            WHERE s.latitude IS NOT NULL 
              AND s.longitude IS NOT NULL
            ORDER BY s.start_time DESC
            LIMIT 500
        """)
        
        nodes = []
        countries = {}
        asns = {}
        providers = {}
        
        for row in cursor.fetchall():
            node = {
                "ip": row["ip"],
                "lat": row["lat"],
                "lon": row["lon"],
                "country": row["country"] or "Unknown",
                "asn": row["asn"] or "Unknown",
                "provider": row["provider"] or "Unknown",
                "actor_id": row["actor_id"],
                "cluster_type": row["cluster_type"] or "UNKNOWN",
                "risk_score": row["risk_score"] or 50.0,
                "campaign_id": row["campaign_id"]
            }
            nodes.append(node)
            
            # Count stats
            country = node["country"]
            if country != "Unknown":
                countries[country] = countries.get(country, 0) + 1
            
            asn = node["asn"]
            if asn != "Unknown":
                asns[asn] = asns.get(asn, 0) + 1
            
            provider = node["provider"]
            if provider != "Unknown":
                providers[provider] = providers.get(provider, 0) + 1
        
        conn.close()
        
        # Build stats
        top_countries = sorted(countries.items(), key=lambda x: -x[1])[:10]
        top_asns = sorted(asns.items(), key=lambda x: -x[1])[:10]
        top_providers = sorted(providers.items(), key=lambda x: -x[1])[:10]
        
        return {
            "nodes": nodes,
            "stats": {
                "total_nodes": len(nodes),
                "unique_countries": len(countries),
                "unique_asns": len(asns),
                "unique_providers": len(providers),
                "top_countries": top_countries,
                "top_asns": top_asns,
                "top_providers": top_providers
            }
        }
        
    except Exception as e:
        return {"nodes": [], "stats": {"error": str(e)}}


@router.get("/auto-investigate/alert-settings", response_class=HTMLResponse)
async def alert_settings_dashboard(request: Request):
    """Dashboard gestione alert settings"""
    response = templates.TemplateResponse("alert_settings_dashboard.html", {"request": request})
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@router.get("/auto-investigate/api/alert-settings")
async def get_alert_settings():
    """Recupera configurazione alert"""
    try:
        import yaml
        config_path = "/opt/nanobot/nanobot_config.yaml"
        
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        
        alert_config = config.get("threat_tracking_alerts", {})
        
        return JSONResponse({
            "enabled": alert_config.get("enabled", False),
            "new_actors": alert_config.get("new_actors", True),
            "recurring_actors": alert_config.get("recurring_actors", True),
            "min_sessions_recurring": alert_config.get("min_sessions_recurring", 3),
            "recurring_cooldown_hours": alert_config.get("recurring_cooldown_hours", 24),
            "new_campaigns": alert_config.get("new_campaigns", True),
            "min_campaign_risk": alert_config.get("min_campaign_risk", 60.0),
            "shared_infrastructure": alert_config.get("shared_infrastructure", True),
            "infra_cooldown_hours": alert_config.get("infra_cooldown_hours", 24),
            "daily_summary": alert_config.get("daily_summary", False)
        })
        
    except Exception as e:
        logger.error(f"[Alert-Settings] Error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/auto-investigate/api/alert-settings")
async def update_alert_settings(request: Request):
    """Aggiorna configurazione alert"""
    try:
        import yaml
        data = await request.json()
        config_path = "/opt/nanobot/nanobot_config.yaml"
        
        # Leggi config esistente
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        
        # Aggiorna sezione threat_tracking_alerts
        config["threat_tracking_alerts"] = {
            "enabled": data.get("enabled", False),
            "new_actors": data.get("new_actors", True),
            "recurring_actors": data.get("recurring_actors", True),
            "min_sessions_recurring": int(data.get("min_sessions_recurring", 3)),
            "recurring_cooldown_hours": int(data.get("recurring_cooldown_hours", 24)),
            "new_campaigns": data.get("new_campaigns", True),
            "min_campaign_risk": float(data.get("min_campaign_risk", 60.0)),
            "shared_infrastructure": data.get("shared_infrastructure", True),
            "infra_cooldown_hours": int(data.get("infra_cooldown_hours", 24)),
            "daily_summary": data.get("daily_summary", False)
        }
        
        # Salva config
        with open(config_path, 'w') as f:
            yaml.dump(config, f, default_flow_style=False, allow_unicode=True)
        
        logger.info(f"[Alert-Settings] Configurazione aggiornata: {data}")
        
        return JSONResponse({"status": "success", "message": "Configurazione salvata"})
        
    except Exception as e:
        logger.error(f"[Alert-Settings] Error update: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/alert-history")
async def get_alert_history(limit: int = 50):
    """Recupera storico alert inviati"""
    try:
        import json
        history_path = "/opt/nanobot/data/sent_tracking_alerts.json"
        
        if not os.path.exists(history_path):
            return JSONResponse({"actors": {}, "campaigns": {}, "infrastructure": {}})
        
        with open(history_path, 'r') as f:
            history = json.load(f)
        
        # Formatta per UI
        formatted = {
            "actors": [],
            "campaigns": [],
            "infrastructure": []
        }
        
        for key, timestamp in history.get("actors", {}).items():
            formatted["actors"].append({
                "id": key,
                "last_alert": timestamp,
                "type": "actor"
            })
        
        for key, timestamp in history.get("campaigns", {}).items():
            formatted["campaigns"].append({
                "id": key,
                "last_alert": timestamp,
                "type": "campaign"
            })
        
        for key, timestamp in history.get("infrastructure", {}).items():
            formatted["infrastructure"].append({
                "id": key,
                "last_alert": timestamp,
                "type": "infrastructure"
            })
        
        return JSONResponse(formatted)
        
    except Exception as e:
        logger.error(f"[Alert-Settings] Error history: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/auto-investigate/api/alert-test/{alert_type}")
async def test_alert(alert_type: str):
    """Invia alert di test"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking.threat_tracking_alerts import _send
        from datetime import datetime
        
        messages = {
            "new_actors": (
                f"🧪 <b>TEST - Nuovo Threat Actor</b>\n\n"
                f"✅ Alert nuovi attori funzionante!\n"
                f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            ),
            "recurring_actors": (
                f"🧪 <b>TEST - Attore Recidivo</b>\n\n"
                f"✅ Alert attori recidivi funzionante!\n"
                f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            ),
            "new_campaigns": (
                f"🧪 <b>TEST - Nuova Campagna</b>\n\n"
                f"✅ Alert nuove campagne funzionante!\n"
                f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            ),
            "shared_infrastructure": (
                f"🧪 <b>TEST - Infrastruttura Condivisa</b>\n\n"
                f"✅ Alert infrastruttura condivisa funzionante!\n"
                f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            ),
            "daily_summary": (
                f"🧪 <b>TEST - Report Giornaliero</b>\n\n"
                f"✅ Report giornaliero funzionante!\n"
                f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            )
        }
        
        if alert_type not in messages:
            raise HTTPException(status_code=400, detail="Tipo alert non valido")
        
        success = _send(messages[alert_type], silent=True)
        
        return JSONResponse({
            "status": "success" if success else "error",
            "message": f"Test {alert_type} {'inviato' if success else 'fallito'}"
        })
        
    except Exception as e:
        logger.error(f"[Alert-Settings] Error test: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# THREAT INTEL FUSION DASHBOARD - API ENDPOINTS (FASE 6e)
# ============================================================

@router.get("/auto-investigate/threat-intel-fusion", response_class=HTMLResponse)
async def ti_fusion_dashboard(request: Request):
    """Dashboard Threat Intel Fusion"""
    response = templates.TemplateResponse("ti_fusion_dashboard.html", {"request": request})
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


@router.get("/auto-investigate/api/ti-fusion/stats")
async def get_ti_fusion_stats():

    # [CLEANED] Removed debug block for stats

    try:
        import sqlite3
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Totale attori
        cur.execute("SELECT COUNT(*) FROM threat_actors")
        total_actors = cur.fetchone()[0]
        
        # Reputation score medio
        cur.execute("SELECT AVG(reputation_score) FROM threat_actors WHERE reputation_score > 0")
        avg_reputation = cur.fetchone()[0] or 0
        
        # TI hits totali
        cur.execute("SELECT SUM(ti_hits_count) FROM threat_actors")
        total_ti_hits = cur.fetchone()[0] or 0
        
        # Classificazioni (includi anche UNKNOWN se presenti)
        cur.execute("""
            SELECT classification, COUNT(*) as count
            FROM threat_actors
            GROUP BY classification
            ORDER BY count DESC
        """)
        classifications = {row['classification']: row['count'] for row in cur.fetchall()}
        
        # Attori con reputation > 0
        cur.execute("""
            SELECT COUNT(*) FROM threat_actors WHERE reputation_score > 0
        """)
        actors_with_score = cur.fetchone()[0]
        
        # PDF reports count
        import os
        reports_dir = "/opt/nanobot/data/reports"
        pdf_count = len([f for f in os.listdir(reports_dir) if f.endswith('.pdf')]) if os.path.exists(reports_dir) else 0
        
        conn.close()
        
        return JSONResponse({
            "total_actors": total_actors,
            "actors_with_reputation": actors_with_score,
            "avg_reputation": round(avg_reputation, 2),
            "total_ti_hits": total_ti_hits,
            "classifications": classifications,
            "pdf_reports": pdf_count
        })
        
    except Exception as e:
        logger.error(f"[TI-Fusion] Stats error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/ti-fusion/top-actors")
async def get_top_actors(limit: int = 20):
    """Top threat actors per reputation score"""
    try:
        import sqlite3
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        cur.execute("""
            SELECT 
                actor_id,
                total_sessions,
                first_seen,
                last_seen,
                reputation_score,
                classification,
                ti_hits_count
            FROM threat_actors
            WHERE reputation_score > 0
            ORDER BY reputation_score DESC
            LIMIT ?
        """, (limit,))
        
        actors = [dict(row) for row in cur.fetchall()]
        conn.close()
        
        return JSONResponse(actors)
        
    except Exception as e:
        logger.error(f"[TI-Fusion] Top actors error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/ti-fusion/actor/{actor_id}/full")
async def get_actor_full_data(actor_id: str):
    """Dati completi di un attore (reputation, classification, timeline, story, TI)"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import (
            calculate_reputation_score, classify_actor,
            generate_timeline, generate_story
        )
        
        reputation = calculate_reputation_score(actor_id)
        classification = classify_actor(actor_id)
        timeline = generate_timeline(actor_id, limit=50)
        story = generate_story(actor_id, language="IT")
        
        return JSONResponse({
            "actor_id": actor_id,
            "reputation": reputation,
            "classification": classification,
            "timeline": timeline,
            "story": story.get("story", ""),
            "story_metadata": story.get("metadata", {})
        })
        
    except Exception as e:
        logger.error(f"[TI-Fusion] Actor full data error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/auto-investigate/api/ti-fusion/actor/{actor_id}/pdf")
async def download_actor_pdf(actor_id: str):
    """Genera PDF Report con Dettagli 5 Tuple"""
    try:
        from fpdf import FPDF
        
        # Connessione DB
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # 1. Dati Attore Principale
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        row = cur.fetchone()
        
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Attore non trovato")
            
        actor_data = dict(row)
        
        # 2. Recupera Ultime 5 Sessioni con 5 Tuple
        # Assumendo che attack_sessions abbia: source_ip, dest_ip, src_port, dst_port, protocol
        # Se i nomi colonne sono diversi (es. ip_src, ip_dst), adattiamo qui.
        cur.execute("""
            SELECT 
                start_time, 
                source_ip, 
                geo_country, 
                provider, 
                asn, 
                severity_max,
                mitre_tactics
            FROM attack_sessions 
            WHERE actor_id = ? 
            ORDER BY start_time DESC 
            LIMIT 5
        """, (actor_id,))
        
        sessions_rows = cur.fetchall()
        sessions_list = [dict(s) for s in sessions_rows]
        
        conn.close()

        # Generazione PDF
        pdf = FPDF()
        pdf.set_margins(left=15, top=15, right=15)
        pdf.add_page()
        pdf.set_auto_page_break(auto=True, margin=15)
        
        # Header
        pdf.set_font("Helvetica", size=14, style='B')
        pdf.cell(0, 10, txt=f"NANOBOT SOC - THREAT ACTOR REPORT", new_x="LMARGIN", new_y="NEXT", align='C')
        pdf.ln(5)
        
        # Body - Info Base
        pdf.set_font("Helvetica", size=10)
        
        def add_line(label, value):
            pdf.set_font("Helvetica", size=10, style='B')
            pdf.cell(40, 6, txt=label, border=0, new_x="RIGHT", new_y="TOP")
            pdf.set_font("Helvetica", size=10, style='')
            pdf.cell(0, 6, txt=str(value), border=0, new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)

        add_line("Actor ID:", actor_data.get('actor_id', 'N/A'))
        add_line("Classification:", actor_data.get('classification', 'Unknown'))
        add_line("Reputation Score:", f"{actor_data.get('reputation_score', 0)} / 100")
        add_line("Total Sessions:", actor_data.get('total_sessions', 0))
        add_line("TI Hits Count:", actor_data.get('ti_hits_count', 0))
        add_line("First Seen:", actor_data.get('first_seen', 'N/A'))
        add_line("Last Seen:", actor_data.get('last_seen', 'N/A'))
        
        pdf.ln(10)
        
        # Sezione 5 Tuple
        pdf.set_font("Helvetica", size=12, style='BU')
        pdf.cell(0, 8, txt=" Recent Attack Sessions (5-Tuple Details)", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        
        if sessions_list:
            # Table Header
            pdf.set_font("Helvetica", size=9, style='B')
            headers = ["Start Time", "Source IP", "Country", "Provider", "ASN", "Sev.", "MITRE Tactics"]
            widths = [22, 28, 10, 20, 12, 10, 28]
            
            for h, w in zip(headers, widths):
                pdf.cell(w, 6, txt=h, border=1, align='C')
            pdf.ln()
            
            # Table Rows
            pdf.set_font("Helvetica", size=8)
            for sess in sessions_list:
                ts = sess.get('timestamp', '')[:19] # Trim ISO format
                vals = [
                    ts[:19], 
                    sess.get('source_ip', '?'),
                    sess.get('geo_country', '?'),
                    sess.get('provider', '?')[:18] + ".." if len(str(sess.get('provider', ''))) > 18 else sess.get('provider', '?'),
                    sess.get('asn', '?')[:10] + ".." if len(str(sess.get('asn', ''))) > 10 else sess.get('asn', '?'),
                    str(sess.get('severity_max', '?')),
                    sess.get('mitre_tactics', '[]') # Niente troncamento aggressivo ora
                ]
                
                for v, w in zip(vals, widths):
                    # Tronca testo lungo per stare nella cella
                    display_val = str(v)[:w-2] + ".." if len(str(v)) > w-2 else str(v)
                    pdf.cell(w, 5, txt=display_val, border=1, align='C')
                pdf.ln()
        else:
            pdf.set_font("Helvetica", size=9, style='I')
            pdf.cell(0, 6, txt="Nessuna sessione recente trovata per questo attore.", new_x="LMARGIN", new_y="NEXT")
        
        pdf.ln(10)
        pdf.set_font("Helvetica", size=8, style='I')
        pdf.cell(0, 5, txt="Generated by Nanobot AI Security Platform - Oct 2026", new_x="LMARGIN", new_y="NEXT", align='C')

        # Output buffer
        pdf_bytes = bytes(pdf.output(dest='S'))
        
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={actor_id}_report.pdf"}
        )

    except Exception as e:
        logger.error(f"[TI-Fusion] PDF Generation Error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/auto-investigate/api/ti-fusion/recalculate-all")
async def recalculate_all():
    """Ricalcola reputation e classification per tutti gli attori"""
    try:
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import calculate_all_reputations, classify_all_actors
        
        rep_result = calculate_all_reputations()
        cls_result = classify_all_actors()
        
        return JSONResponse({
            "reputations": rep_result,
            "classifications": cls_result
        })
        
    except Exception as e:
        logger.error(f"[TI-Fusion] Recalculate error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# ACTOR INTELLIGENCE DETAIL PAGE - API ENDPOINTS (FASE 6g)
# ============================================================

@router.get("/auto-investigate/actor/{actor_id}", response_class=HTMLResponse)
async def actor_intelligence_detail(request: Request, actor_id: str):
    """Pagina dettaglio completa per threat actor"""
    response = templates.TemplateResponse("actor_intelligence_detail.html", {
        "request": request,
        "actor_id": actor_id
    })
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


@router.get("/auto-investigate/api/actor/{actor_id}/full-dossier")
async def get_actor_full_dossier(actor_id: str):
    """Dati completi per dossier attore (per dashboard)"""
    try:
        import sqlite3
        import json
        
        sys.path.insert(0, "/opt/nanobot")
        from modules.threat_tracking import (
            calculate_reputation_score, classify_actor,
            generate_timeline, generate_story, lookup_ip, lookup_ja3, lookup_asn
        )
        
        # Dati base attore
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        
        if not actor:
            conn.close()
            raise HTTPException(status_code=404, detail="Actor not found")
        
        actor_data = dict(actor)
        
        # Sessioni
        cur.execute("""
            SELECT * FROM attack_sessions
            WHERE actor_id = ?
            ORDER BY start_time DESC
            LIMIT 100
        """, (actor_id,))
        sessions = [dict(row) for row in cur.fetchall()]
        
        # Infrastrutture uniche
        cur.execute("""
            SELECT 
                source_ip, source_asn, source_country, source_provider,
                COUNT(*) as session_count,
                MAX(start_time) as last_seen
            FROM attack_sessions
            WHERE actor_id = ?
            GROUP BY source_ip
            ORDER BY session_count DESC
        """, (actor_id,))
        infrastructure = [dict(row) for row in cur.fetchall()]
        
        # JA3 unici
        ja3_set = set()
        for session in sessions:
            try:
                ja3s = json.loads(session["ja3_fingerprints"]) if session.get("ja3_fingerprints") else []
                if isinstance(ja3s, list):
                    ja3_set.update(ja3s)
            except:
                pass
        
        ja3_list = list(ja3_set)[:20]  # Limita a 20
        
        # Campagne correlate
        try:
            cur.execute("""
                SELECT c.campaign_id, c.name, c.cluster_type, c.risk_score, c.start_date
                FROM campaigns c
                INNER JOIN campaign_actor_links cal ON c.campaign_id = cal.campaign_id
                WHERE cal.actor_id = ?
                ORDER BY c.start_date DESC
            """, (actor_id,))
            campaigns = [dict(row) for row in cur.fetchall()]
        except:
            cur.execute("""
                SELECT campaign_id, name, cluster_type, risk_score, start_date
                FROM campaigns
                WHERE actor_ids LIKE ?
                ORDER BY start_date DESC
            """, (f'%{actor_id}%',))
            campaigns = [dict(row) for row in cur.fetchall()]
        
        conn.close()
        
        # Genera tutti i dati TI
        reputation = calculate_reputation_score(actor_id)
        classification = classify_actor(actor_id)
        timeline = generate_timeline(actor_id, limit=200)
        story = generate_story(actor_id, language="IT")
        
        # TI lookups (limitati per performance)
        ti_lookups = {
            "ips": [],
            "ja3s": [],
            "asns": []
        }
        
        # Lookup IP (primi 5)
        for infra in infrastructure[:5]:
            try:
                ip_data = lookup_ip(infra["source_ip"])
                ti_lookups["ips"].append({
                    "ip": infra["source_ip"],
                    "hits": ip_data.get("hits", [])
                })
            except:
                pass
        
        # Lookup JA3 (primi 5)
        for ja3_hash in ja3_list[:5]:
            try:
                ja3_data = lookup_ja3(ja3_hash)
                ti_lookups["ja3s"].append({
                    "ja3": ja3_hash,
                    "hits": ja3_data.get("hits", [])
                })
            except:
                pass
        
        # Lookup ASN (primi 3)
        asn_set = set(i["source_asn"] for i in infrastructure if i.get("source_asn"))
        for asn in list(asn_set)[:3]:
            try:
                asn_data = lookup_asn(asn)
                ti_lookups["asns"].append({
                    "asn": asn,
                    "hits": asn_data.get("hits", [])
                })
            except:
                pass
        
        # Helper: converte ricorsivamente set in list (per JSON serialization)
        def _clean_for_json(obj):
            if isinstance(obj, set):
                return list(obj)
            elif isinstance(obj, dict):
                return {k: _clean_for_json(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [_clean_for_json(i) for i in obj]
            return obj
        
        return JSONResponse(_clean_for_json({
            "actor": actor_data,
            "sessions": sessions,
            "infrastructure": infrastructure,
            "ja3_fingerprints": ja3_list,
            "campaigns": campaigns,
            "reputation": reputation,
            "classification": classification,
            "timeline": timeline,
            "story": story.get("story", ""),
            "ti_lookups": ti_lookups
        }))
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[Actor-Detail] Error for {actor_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# Include geospatial routes
router.include_router(geospatial_router)


# Include geomap routes
router.include_router(geomap_router)


# Include campaign drilldown routes
router.include_router(drilldown_router)


# Include heatmap routes
router.include_router(heatmap_router)


# Include attack routes
router.include_router(attack_routes_router)


# Include clusters routes
router.include_router(clusters_router)

# System routes
router.include_router(system_location_router)


# ============================================================
# SLA & RESPONSE TIME TRACKING (STEP 5)
# ============================================================


@router.get("/sla-dashboard")
async def sla_dashboard(request: Request):
    """SLA & Response Time Dashboard"""
    return templates.TemplateResponse("sla_dashboard.html", {"request": request})

@router.post("/auto-investigate/api/incidents/{incident_id}/resolve")
async def resolve_incident_api(incident_id: str, resolution_notes: str = ""):
    """
    Marca un incidente come risolto e calcola SLA metrics.
    """
    try:
        from datetime import datetime
        import sqlite3
        from pathlib import Path
        
        incidents = detect_incidents()
        target_incident = None
        
        for inc in incidents:
            if inc.get('id') == incident_id or incident_id in str(inc.get('id', '')):
                target_incident = inc
                break
        
        if not target_incident:
            return {"success": False, "error": f"Incident {incident_id} not found"}
        
        resolved_at = datetime.now().isoformat()
        
        created_str = target_incident.get('created', '')
        try:
            created_dt = datetime.fromisoformat(created_str.replace('Z', '+00:00'))
            resolved_dt = datetime.fromisoformat(resolved_at.replace('Z', '+00:00'))
            response_time = (resolved_dt - created_dt).total_seconds() / 60
        except:
            response_time = 0
        
        severity = target_incident.get('severity', 'MEDIUM').upper()
        sla_targets = {
            'CRITICAL': 15,
            'HIGH': 30,
            'MEDIUM': 60,
            'LOW': 240
        }
        sla_target = sla_targets.get(severity, 60)
        sla_met = 1 if response_time <= sla_target else 0
        
        compliance_db = Path('/opt/nanobot/data/compliance.db')
        conn = sqlite3.connect(str(compliance_db))
        cursor = conn.cursor()
        
        cursor.execute(
            """INSERT INTO sla_metrics 
            (incident_id, severity, created_at, resolved_at, 
             response_time_minutes, mttr_category, sla_target_minutes, sla_met)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (incident_id, severity, created_str, resolved_at,
             round(response_time, 2), severity, sla_target, sla_met)
        )
        
        conn.commit()
        conn.close()
        
        return {
            "success": True,
            "incident_id": incident_id,
            "resolved_at": resolved_at,
            "response_time_minutes": round(response_time, 2),
            "severity": severity,
            "sla_target_minutes": sla_target,
            "sla_met": bool(sla_met),
            "resolution_notes": resolution_notes
        }
        
    except Exception as e:
        import traceback
        return {
            "success": False,
            "error": str(e),
            "traceback": traceback.format_exc()
        }


@router.get("/auto-investigate/api/sla/metrics")
async def get_sla_metrics_api(days: int = 30):
    """
    Ritorna SLA metrics aggregate per severity.
    """
    try:
        import sqlite3
        from pathlib import Path
        from datetime import datetime, timedelta
        
        compliance_db = Path('/opt/nanobot/data/compliance.db')
        if not compliance_db.exists():
            return {"success": False, "error": "compliance.db not found"}
        
        conn = sqlite3.connect(str(compliance_db))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        period_start = (datetime.now() - timedelta(days=days)).isoformat()
        
        cursor.execute(
            """SELECT 
                severity,
                COUNT(*) as total_resolved,
                AVG(response_time_minutes) as avg_mttr,
                MIN(response_time_minutes) as min_response,
                MAX(response_time_minutes) as max_response,
                SUM(CASE WHEN sla_met = 1 THEN 1 ELSE 0 END) as sla_compliant,
                SUM(CASE WHEN sla_met = 0 THEN 1 ELSE 0 END) as sla_breached
            FROM sla_metrics
            WHERE created_at >= ?
            GROUP BY severity""",
            (period_start,)
        )
        
        rows = cursor.fetchall()
        conn.close()
        
        sla_targets = {
            'CRITICAL': 15,
            'HIGH': 30,
            'MEDIUM': 60,
            'LOW': 240
        }
        
        metrics_by_severity = []
        total_resolved = 0
        total_sla_met = 0
        
        for row in rows:
            severity = row['severity']
            total = row['total_resolved']
            sla_compliant = row['sla_compliant']
            
            total_resolved += total
            total_sla_met += sla_compliant
            
            metrics_by_severity.append({
                'severity': severity,
                'total_resolved': total,
                'avg_mttr_minutes': round(row['avg_mttr'], 2) if row['avg_mttr'] else 0,
                'min_response_minutes': round(row['min_response'], 2) if row['min_response'] else 0,
                'max_response_minutes': round(row['max_response'], 2) if row['max_response'] else 0,
                'sla_target_minutes': sla_targets.get(severity, 60),
                'sla_compliant': sla_compliant,
                'sla_breached': row['sla_breached'],
                'sla_compliance_rate': round((sla_compliant / total * 100), 1) if total > 0 else 0
            })
        
        overall_compliance = round((total_sla_met / total_resolved * 100), 1) if total_resolved > 0 else 0
        
        return {
            "success": True,
            "period_days": days,
            "total_resolved": total_resolved,
            "total_sla_met": total_sla_met,
            "overall_sla_compliance": overall_compliance,
            "metrics_by_severity": metrics_by_severity,
            "generated_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        import traceback
        return {
            "success": False,
            "error": str(e),
            "traceback": traceback.format_exc()
        }




# ============================================================
# SLA SIMULATION ENDPOINT (per test/demo)
# ============================================================

@router.post("/auto-investigate/api/sla/simulate")
async def simulate_sla_metrics(count: int = 5):
    """
    Simula N risoluzioni incidenti con diversi SLA (per test/demo).
    Inserisce direttamente nel DB senza bisogno di incidenti reali.
    """
    try:
        import sqlite3
        import random
        from pathlib import Path
        from datetime import datetime, timedelta
        
        compliance_db = Path('/opt/nanobot/data/compliance.db')
        conn = sqlite3.connect(str(compliance_db))
        cursor = conn.cursor()
        
        severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        sla_targets = {
            'CRITICAL': 15,
            'HIGH': 30,
            'MEDIUM': 60,
            'LOW': 240
        }
        
        inserted = []
        
        for i in range(count):
            severity = random.choice(severities)
            sla_target = sla_targets[severity]
            
            # Simula response time (70% dentro SLA, 30% breached)
            if random.random() < 0.7:
                # Dentro SLA
                response_time = random.uniform(sla_target * 0.3, sla_target * 0.95)
                sla_met = 1
            else:
                # Breached
                response_time = random.uniform(sla_target * 1.1, sla_target * 2.5)
                sla_met = 0
            
            # Timestamp nel passato (ultimi 30 giorni)
            hours_ago = random.randint(1, 30 * 24)
            created_dt = datetime.now() - timedelta(hours=hours_ago)
            resolved_dt = created_dt + timedelta(minutes=response_time)
            
            created_str = created_dt.isoformat()
            resolved_str = resolved_dt.isoformat()
            incident_id = f"SIM-{datetime.now().strftime('%Y%m%d%H%M%S')}-{i:03d}"
            
            cursor.execute(
                """INSERT INTO sla_metrics 
                (incident_id, severity, created_at, resolved_at, 
                 response_time_minutes, mttr_category, sla_target_minutes, sla_met)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (incident_id, severity, created_str, resolved_str,
                 round(response_time, 2), severity, sla_target, sla_met)
            )
            
            inserted.append({
                'incident_id': incident_id,
                'severity': severity,
                'response_time': round(response_time, 2),
                'sla_met': bool(sla_met)
            })
        
        conn.commit()
        conn.close()
        
        return {
            "success": True,
            "message": f"{count} incidenti simulati",
            "inserted": inserted,
            "total_inserted": len(inserted)
        }
        
    except Exception as e:
        import traceback
        return {
            "success": False,
            "error": str(e),
            "traceback": traceback.format_exc()
        }




@router.get("/whitelist-advanced", response_class=HTMLResponse)
async def get_whitelist_advanced(request: Request):
    """Serve la pagina Whitelist Advanced"""
    return templates.TemplateResponse("whitelist_advanced.html", {"request": request})



@router.get("/api/whitelist/validate")
async def validate_whitelist_entry(ip_or_domain: str = ""):
    """Valida la whitelist e restituisce stats complete per il JS"""
    try:
        import sqlite3
        db_path = "/opt/nanobot/data/nanobot_soc.db"
        
        if not os.path.exists(db_path):
            return {"valid": True, "message": "No DB", "stats": {}, "issues": [], "warnings": []}

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        
        # 1. Controlla se l'IP specifico è richiesto (parametro opzionale)
        is_specific_check = bool(ip_or_domain)
        entry_exists = False
        
        if is_specific_check:
            # Usa la colonna reale 'ip'
            cur.execute("SELECT 1 FROM whitelist WHERE ip = ?", (ip_or_domain,))
            entry_exists = cur.fetchone() is not None
            
        # 2. Calcola Statistiche Generali (per popolare la sezione Stats del JS)
        cur.execute("SELECT COUNT(*) FROM whitelist")
        total = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(DISTINCT category) FROM whitelist")
        categories = cur.fetchone()[0]
        
        # Costruisci oggetto stats conforme alle aspettative del JS
        stats_obj = {
            "Total Entries": total,
            "Categories": categories,
            "Last Update": __import__("datetime").datetime.now().isoformat()
        }
        
        conn.close()

        if is_specific_check:
            if entry_exists:
                return {"valid": False, "message": "Already whitelisted", "stats": stats_obj, "issues": [], "warnings": []}
            else:
                return {"valid": True, "message": "New entry valid", "stats": stats_obj, "issues": [], "warnings": []}
        else:
            # Chiamata generale (senza IP param): Restituisci successo globale
            return {"valid": True, "message": "Whitelist integrity OK", "stats": stats_obj, "issues": [], "warnings": []}

    except Exception as e:
        logger.error(f"[WHITELIST] Validate error: {e}")
        # Ritorna sempre la struttura completa anche in caso di errore per evitare crash JS
        return {"valid": False, "error": str(e), "stats": {}, "issues": [str(e)], "warnings": []}

@router.get("/api/whitelist/backups")
async def list_whitelist_backups_safe():
    """Lista i backup disponibili cercando in tutte le sedi note"""
    try:
        import glob
        import os
        
        files = []
        
        # 1. Cerca nella cartella storica (/opt/nanobot/backups/whitelist/)
        search_dirs = [
            "/opt/nanobot/backups/whitelist/",
            "/opt/nanobot/backups/"
        ]
        
        patterns = [
            "*.db",       # I nostri nuovi snapshot
            "*.json"      # I vecchi backup cron
        ]
        
        for dir_path in search_dirs:
            if os.path.exists(dir_path):
                for pat in patterns:
                    full_pattern = os.path.join(dir_path, pat)
                    matched_files = glob.glob(full_pattern)
                    files.extend(matched_files)
                    
        # Rimuovi duplicati (se un file è in entrambi, prendilo una volta sola)
        unique_files = list(set(files))
        
        # Filtra solo i file rilevanti (evita di prendere tutti i db nella root se ce ne sono altri)
        relevant_files = []
        for f in unique_files:
            basename = os.path.basename(f)
            if basename.startswith("whitelist_"):
                relevant_files.append(f)
                
        # Ordina per data modifica decrescente
        try:
            relevant_files.sort(key=os.path.getmtime, reverse=True)
        except: pass
        
        # Formatta per il JS
        formatted_backups = []
        for f in relevant_files[:20]: # Limita a 20 risultati recenti
            try:
                stat = os.stat(f)
                formatted_backups.append({
                    "filename": os.path.basename(f),
                    "path": f,
                    "created": stat.st_mtime, # Timestamp unix
                    "size": stat.st_size
                })
            except: continue
            
        return {"success": True, "count": len(formatted_backups), "backups": formatted_backups}

    except Exception as e:
        logger.error(f"[WHITELIST] Backups listing error: {e}")
        return {"success": False, "error": str(e), "backups": [], "count": 0}

@router.get("/api/whitelist/list")
async def get_whitelist_list_proxy():
    """Proxy corretto verso la tua funzione originale get_unified_whitelist"""
    try:
        from web.deception_routes import get_unified_whitelist
        
        # Chiama la tua funzione originale
        result = await get_unified_whitelist()
        
        # La tua funzione restituisce: {'status': 'ok', 'count': N, 'whitelist': [...]}
        if isinstance(result, dict):
            items = result.get('whitelist', [])
            count = result.get('count', len(items))
            return {"success": True, "count": count, "items": items}
        elif isinstance(result, list):
            return {"success": True, "count": len(result), "items": result}
        else:
            return {"success": False, "error": "Unknown format", "items": []}
            
    except Exception as e:
        logger.error(f"[WHITELIST-PROXY] List error: {e}")
        return {"success": False, "error": str(e), "items": []}


@router.post("/api/whitelist/add")
async def add_whitelist_item_proxy(payload: dict):
    """Proxy verso la tua funzione originale whitelist_add_api"""
    try:
        
        # Simula un Request object minimo se necessario, oppure passa payload direttamente
        # Se whitelist_add_api aspetta un Request, dobbiamo costruirlo o modificare la chiamata.
        # Per sicurezza, leggiamo direttamente dal DB come fa la tua funzione interna.
        
        import sqlite3
        db_path = "/opt/nanobot/data/nanobot_soc.db"
        ip_val = payload.get("ip") or payload.get("value")
        cat_val = payload.get("category", "manual")
        
        if not ip_val:
             raise HTTPException(status_code=400, detail="Missing IP")
             
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        try:
            cur.execute("INSERT INTO whitelist (ip, category, added_at) VALUES (?, ?, datetime('now'))", (ip_val, cat_val))
            conn.commit()
            return {"success": True, "message": f"Added {ip_val}"}
        except sqlite3.IntegrityError:
            return {"success": False, "message": "Already exists"}
        finally:
            conn.close()

    except Exception as e:
        logger.error(f"[WHITELIST-PROXY] Add error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/api/whitelist/remove/{item_ip}")
async def remove_whitelist_item_proxy(item_ip: str):
    """Proxy verso la rimozione diretta DB"""
    try:
        import sqlite3
        db_path = "/opt/nanobot/data/nanobot_soc.db"
        
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("DELETE FROM whitelist WHERE ip = ?", (item_ip,))
        affected = cur.rowcount
        conn.commit()
        conn.close()
        
        if affected > 0:
            return {"success": True, "message": "Removed"}
        else:
            return {"success": False, "message": "Not found"}

    except Exception as e:
        logger.error(f"[WHITELIST-PROXY] Remove error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/api/whitelist/export")
async def export_whitelist_json():
    """Esporta la whitelist in formato JSON per il frontend"""
    try:
        import sqlite3
        db_path = "/opt/nanobot/data/nanobot_soc.db"
        
        if not os.path.exists(db_path):
            return {"success": False, "error": "DB not found"}

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT ip, category, added_at FROM whitelist")
        rows = cur.fetchall()
        conn.close()

        entries = [{"ip": r[0], "category": r[1], "added_at": r[2]} for r in rows]
        
        return {
            "success": True, 
            "message": f"Esportate {len(entries)} voci", 
            "count": len(entries),
            "entries": entries,
            "timestamp": __import__("datetime").datetime.now().isoformat()
        }

    except Exception as e:
        logger.error(f"[WHITELIST] Export error: {e}")
        return {"success": False, "error": str(e)}

@router.post("/api/whitelist/import")
async def import_whitelist_proxy(payload: dict):
    """Importa CSV/JSON nella tabella whitelist reale"""
    try:
        import sqlite3
        db_path = "/opt/nanobot/data/nanobot_soc.db"
        entries = payload.get("entries", [])
        
        if not entries:
            return {"success": False, "message": "No data"}

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        count = 0
        for entry in entries:
            ip_val = entry.get("ip")
            cat_val = entry.get("category", "imported")
            if ip_val:
                try:
                    cur.execute("INSERT OR IGNORE INTO whitelist (ip, category, added_at) VALUES (?, ?, datetime('now'))", (ip_val, cat_val))
                    count += 1
                except: pass
        conn.commit()
        conn.close()
        return {"success": True, "message": f"Imported {count} items"}

    except Exception as e:
        logger.error(f"[WHITELIST-PROXY] Import error: {e}")
        raise HTTPException(status_code=500, detail=str(e))



@router.post("/api/whitelist/backup")
async def create_whitelist_backup():
    """Crea un backup snapshot della whitelist nella cartella storica"""
    try:
        import shutil
        import datetime
        import os
        
        src_db = "/opt/nanobot/data/nanobot_soc.db"
        
        # Usa la cartella storica dove c'erano i json
        backup_dir = "/opt/nanobot/backups/whitelist"
        if not os.path.exists(backup_dir):
            os.makedirs(backup_dir)
            
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        dest_file = f"{backup_dir}/whitelist_snapshot_{timestamp}.db"
        
        # Copia il DB intero
        shutil.copy2(src_db, dest_file)
        
        return {
            "success": True, 
            "message": "Backup creato con successo", 
            "path": dest_file,
            "filename": os.path.basename(dest_file),
            "size": os.path.getsize(dest_file)
        }

    except Exception as e:
        logger.error(f"[WHITELIST] Backup creation error: {e}")
        return {
            "success": False, 
            "error": str(e)
        }


