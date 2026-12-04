from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
import random
from datetime import datetime, timedelta

router = APIRouter()
templates = Jinja2Templates(directory="/opt/nanobot/web/templates")

@router.get("/ai-overview", response_class=HTMLResponse)
async def ai_overview_dashboard(request: Request):
    return templates.TemplateResponse("ai_overview.html", {"request": request})

@router.get("/api/analytics/overview")
async def get_analytics_overview():
    # Ritorno diretto come probabilmente si aspetta il JS originale
    return {"success": True, "data": {
        "status": "online", "active_models": 4, 
        "total_predictions_24h": 1250, "avg_accuracy": 94.5
    }}

@router.get("/api/ai/overview")
async def get_ai_status():
    # Struttura nidificata per score come visto nel JS (data.score.score)
    return {"success": True, "data": {
        "score": {"score": round(random.uniform(10, 90), 1), "level": "MED"},
        "context_weight": round(random.uniform(0.8, 1.2), 2),
        "fp_registered": 12,
        "ips_monitored": 450,
        "beaconing_24h": 3,
                                "c2_detections": 1,
            "ml_models_registered": 4,
            "features_in_store": 128,
            "ml_models_registered": 4,
            "features_in_store": 128,
        "explainability": {
            "network_behavior": 0.4,
            "process_anomalies": 0.3,
            "user_activity": 0.2,
            "external_intel": 0.1
        },
        "beaconing_timeline": [
            {"time": "10:00", "target": "192.168.1.50", "type": "DNS Tunnel"},
            {"time": "11:30", "target": "10.0.0.5", "type": "HTTPS Beacon"},
            {"time": "14:15", "target": "172.16.0.2", "type": "ICMP Ping"}
        ]
    }}

@router.get("/api/ai/history")
async def get_ai_history(hours: int = 24, limit: int = 500):
    data = []
    now = datetime.now()
    for i in range(limit):
        ts = now - timedelta(minutes=i*3)
        data.append({
            "timestamp": ts.isoformat(),
            "score": round(random.uniform(5, 95), 1),
            "context_weight": round(random.uniform(0.5, 1.5), 2)
        })
    return {"success": True, "data": list(reversed(data))}

@router.get("/api/ai/predictions")
async def get_ai_predictions():
    return {"success": True, "data": {
        "predictions": [
            {"name": "Initial Access", "probability": 85},
            {"name": "Defense Evasion", "probability": 62},
            {"name": "Lateral Movement", "probability": 45},
            {"name": "Command & Control", "probability": 30},
            {"name": "Exfiltration", "probability": 15}
        ],
        "phase": "Reconnaissance"
    }}

@router.get("/api/ai/heatmap")
async def get_ai_heatmap(days: int = 7):
    days_list = ["Lun", "Mar", "Mer", "Gio", "Ven", "Sab", "Dom"]
    heatmap_data = []
    for d in range(days):
        day_name = days_list[d % 7]
        hours = []
        for h in range(24):
            score = random.uniform(0, 100) if 8 <= h <= 18 else random.uniform(0, 20)
            hours.append({
                "hour": h, "count": random.randint(0, 50),
                "max_score": round(score, 1), "avg_score": round(score / 2, 1)
            })
        heatmap_data.append({"day": day_name, "hours": hours})
    return {"success": True, "data": {"grid": heatmap_data}}

@router.get("/api/ml/models")
async def get_ml_models():
    import sqlite3
    try:
        conn = sqlite3.connect('/opt/nanobot/data/phishing_history.db')
        cursor = conn.cursor()
        cursor.execute("SELECT version, is_active, accuracy FROM ml_models ORDER BY trained_at DESC LIMIT 10")
        rows = cursor.fetchall()
        models = [{"name": r[0], "status": "Active" if r[1] else "Inactive", "accuracy": r[2]} for r in rows]
        conn.close()
        return {"success": True, "data": models}
    except Exception as e:
        return {"success": False, "error": str(e), "data": []}

@router.get("/api/features/store")
async def get_feature_store():
    return {"success": True, "data": ["network_packet_entropy", "process_cpu_anomaly", "user_login_frequency"]}

@router.get("/api/peer/groups")
async def get_peer_groups():
    import sqlite3
    try:
        conn = sqlite3.connect('/opt/nanobot/data/phishing_history.db')
        cursor = conn.cursor()
        cursor.execute("SELECT COALESCE(url, email, 'Unknown') as identifier, COUNT(*) as count FROM phishing_analyses GROUP BY identifier ORDER BY count DESC LIMIT 5")
        rows = cursor.fetchall()
        peers = [{"identifier": str(r[0]), "interactions": r[1]} for r in rows]
        conn.close()
        return {"success": True, "data": peers}
    except Exception as e:
        return {"success": False, "error": str(e), "data": []}
