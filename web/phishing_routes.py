import inspect
from collections import Counter
import os
import sqlite3
import json

DB_PATH = '/opt/nanobot/data/phishing_history.db'

"""
═══════════════════════════════════════════════════════════════
🎣 ANTI-PHISHING ROUTES
═══════════════════════════════════════════════════════════════
"""

from fastapi import APIRouter, Request, HTTPException, File, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from typing import Optional, List
import logging

from modules.anti_phishing import get_analyzer
from modules.phishing_screenshot import get_screenshot_engine
from modules.phishing_report import get_pdf_generator
from modules.bulk_analyzer import get_bulk_analyzer
from modules.phishing_trends import get_phishing_trends
from modules.brand_manager import get_brand_manager, BRAND_CATEGORIES

# Template engine (creato qui per evitare import circolari)
templates = Jinja2Templates(directory="/opt/nanobot/web/templates")

logger = logging.getLogger("phishing_routes")
router = APIRouter()

class PhishingRequest(BaseModel):
    url: Optional[str] = ""
    email: Optional[str] = ""
    text: Optional[str] = ""

# ═══════════════════════════════════════════════════════════════
# DASHBOARD
# ═══════════════════════════════════════════════════════════════
@router.get("/phishing", response_class=HTMLResponse)
async def phishing_dashboard(request: Request):
    """Dashboard principale anti-phishing"""
    try:
        analyzer = get_analyzer()
        stats = analyzer.get_stats()
        history = analyzer.get_history(limit=20)
        
        return templates.TemplateResponse(
            "phishing_dashboard.html",
            {
                "request": request,
                "stats": stats,
                "history": history
            }
        )
    except Exception as e:
        logger.error(f"[PHISHING] Dashboard error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

# ═══════════════════════════════════════════════════════════════
# API: ANALISI
# ═══════════════════════════════════════════════════════════════
@router.post("/api/phishing/analyze")
async def analyze_phishing(req: PhishingRequest):
    """Esegue analisi phishing su URL/email/testo"""
    try:
        if not req.url and not req.email:
            return JSONResponse(
                status_code=400,
                content={"status": "error", "error": "URL o email richiesto"}
            )
        
        analyzer = get_analyzer()
        result = analyzer.analyze(
            url=req.url or "",
            email=req.email or "",
            text=req.text or ""
        )
        
        return JSONResponse(content={"status": "ok", "result": result})
        
    except Exception as e:
        logger.error(f"[PHISHING] Analysis error: {e}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

# ═══════════════════════════════════════════════════════════════
# API: STORICO
# ═══════════════════════════════════════════════════════════════
@router.get("/api/phishing/history")
async def get_history(page: int = 1, per_page: int = 20, limit: int | None = None):
    """Ritorna storico analisi paginato (20 elementi/pagina di default)"""
    try:
        page = max(1, page)
        effective_size = limit if limit is not None else per_page
        effective_size = max(1, min(200, effective_size))
        offset = (page - 1) * effective_size

        analyzer = get_analyzer()
        sig = inspect.signature(analyzer.get_history)
        params = sig.parameters

        total = None
        if "offset" in params and "limit" in params:
            items = analyzer.get_history(limit=effective_size, offset=offset)
            if hasattr(analyzer, "get_history_count"):
                total = analyzer.get_history_count()
        else:
            fetch_limit = max(offset + effective_size + 1, 200)
            raw = analyzer.get_history(limit=fetch_limit)
            total = len(raw)
            items = raw[offset:offset + effective_size]

        if total is None:
            total = offset + len(items) + (1 if len(items) == effective_size else 0)

        total_pages = max(1, (total + effective_size - 1) // effective_size) if total > 0 else 1

        return JSONResponse(content={
            "status": "ok",
            "history": items,
            "pagination": {
                "page": page,
                "per_page": effective_size,
                "total": total,
                "total_pages": total_pages,
                "has_prev": page > 1,
                "has_next": page < total_pages,
            }
        })
    except Exception as e:
        logger.error(f"[PHISHING] History error: {e}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

# ═══════════════════════════════════════════════════════════════
# API: STATISTICHE
# ═══════════════════════════════════════════════════════════════
@router.get("/api/phishing/stats")
async def get_stats():
    """Ritorna statistiche"""
    try:
        analyzer = get_analyzer()
        stats = analyzer.get_stats()
        return JSONResponse(content={"status": "ok", "stats": stats})
    except Exception as e:
        logger.error(f"[PHISHING] Stats error: {e}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

# ═══════════════════════════════════════════════════════════════
# API: BRAND DATABASE (per CRUD futuro)
# ═══════════════════════════════════════════════════════════════
@router.get("/api/phishing/brands")
async def get_brands():
    """Ritorna lista brand"""
    try:
        from modules.anti_phishing import BRAND_DATABASE
        brands = []
        for brand, keywords in sorted(BRAND_DATABASE.items()):
            brands.append({
                'name': brand,
                'keywords': keywords,
                'keywords_count': len(keywords)
            })
        return JSONResponse(content={"status": "ok", "brands": brands, "total": len(brands)})
    except Exception as e:
        logger.error(f"[PHISHING] Brands error: {e}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

# ═══════════════════════════════════════════════════════════════
# BRAND CRUD ROUTES
# ═══════════════════════════════════════════════════════════════

@router.get("/phishing/brands", response_class=HTMLResponse)
async def brands_dashboard(request: Request):
    """Dashboard gestione brand"""
    try:
        manager = get_brand_manager()
        brands = manager.get_all_brands(enabled_only=False)
        stats = manager.get_stats()
        return templates.TemplateResponse(
            "phishing_brands.html",
            {"request": request, "brands": brands, "stats": stats, "categories": BRAND_CATEGORIES}
        )
    except Exception as e:
        logger.error(f"[PHISHING] Brands dashboard error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

class BrandCreateRequest(BaseModel):
    name: str
    category: str = "other"
    keywords: List[str]
    description: Optional[str] = ""
    priority: int = 0

class BrandUpdateRequest(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    keywords: Optional[List[str]] = None
    description: Optional[str] = None
    priority: Optional[int] = None
    enabled: Optional[bool] = None

@router.get("/api/phishing/brands/list")
async def list_brands(enabled_only: bool = True):
    """Lista tutti i brand"""
    try:
        manager = get_brand_manager()
        brands = manager.get_all_brands(enabled_only=enabled_only)
        return JSONResponse(content={"status": "ok", "brands": brands, "total": len(brands)})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.post("/api/phishing/brands")
async def create_brand(req: BrandCreateRequest):
    """Crea nuovo brand"""
    try:
        manager = get_brand_manager()
        brand = manager.create_brand(
            name=req.name, category=req.category, keywords=req.keywords,
            description=req.description, priority=req.priority
        )
        return JSONResponse(content={"status": "ok", "brand": brand})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"status": "error", "error": str(e)})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.put("/api/phishing/brands/{brand_id}")
async def update_brand(brand_id: int, req: BrandUpdateRequest):
    """Aggiorna brand"""
    try:
        manager = get_brand_manager()
        updates = {k: v for k, v in req.dict().items() if v is not None}
        brand = manager.update_brand(brand_id, **updates)
        if not brand:
            return JSONResponse(status_code=404, content={"status": "error", "error": "Brand non trovato"})
        return JSONResponse(content={"status": "ok", "brand": brand})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.delete("/api/phishing/brands/{brand_id}")
async def delete_brand(brand_id: int):
    """Elimina brand"""
    try:
        manager = get_brand_manager()
        deleted = manager.delete_brand(brand_id)
        if not deleted:
            return JSONResponse(status_code=404, content={"status": "error", "error": "Brand non trovato"})
        return JSONResponse(content={"status": "ok", "deleted": brand_id})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/brands/export")
async def export_brands():
    """Esporta brand come JSON"""
    try:
        manager = get_brand_manager()
        json_data = manager.export_json()
        return JSONResponse(content={"status": "ok", "brands": json.loads(json_data)})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

# ═══════════════════════════════════════════════════════════════
# SCREENSHOT + PDF EVIDENCE
# ═══════════════════════════════════════════════════════════════

@router.post("/api/phishing/screenshot")
async def take_screenshot(request: Request):
    """Cattura screenshot di un URL"""
    try:
        body = await request.json()
        url = body.get('url', '')
        
        if not url:
            return JSONResponse(status_code=400, content={"status": "error", "error": "URL richiesto"})
        
        engine = get_screenshot_engine()
        result = await engine.capture(url)
        
        if result.get('success'):
            return JSONResponse(content={"status": "ok", "screenshot": result})
        else:
            return JSONResponse(
                status_code=500,
                content={"status": "error", "error": result.get('error', 'Unknown error')}
            )
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.post("/api/phishing/report")
async def generate_report(request: Request):
    """Genera report PDF di un'analisi"""
    try:
        body = await request.json()
        analysis_id = body.get('analysis_id')
        url = body.get('url', '')
        
        # Se abbiamo analysis_id, recupera dallo storico
        if analysis_id:
            from modules.anti_phishing import get_analyzer
            analyzer = get_analyzer()
            # TODO: recupera analisi specifica per ID
            # Per ora riesegui analisi
            analysis = analyzer.analyze(url=url)
        else:
            # Riusa analisi esistente dal body se presente
            if 'analysis' in body:
                analysis = body['analysis']
            else:
                from modules.anti_phishing import get_analyzer
                analyzer = get_analyzer()
                analysis = analyzer.analyze(url=url)
        
        # Genera prima screenshot
        screenshot_path = None
        if url:
            engine = get_screenshot_engine()
            screenshot_result = await engine.capture(url)
            if screenshot_result.get('success'):
                screenshot_path = screenshot_result['path']
        
        # Genera PDF
        generator = get_pdf_generator()
        result = generator.generate(analysis, screenshot_path)
        
        if result.get('success'):
            return JSONResponse(content={
                "status": "ok",
                "report": result,
                "screenshot": {"path": screenshot_path} if screenshot_path else None
            })
        else:
            return JSONResponse(
                status_code=500,
                content={"status": "error", "error": result.get('error', 'Unknown error')}
            )
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/evidence/{filename}")
async def download_evidence(filename: str):
    """Download file evidenza (screenshot/PDF)"""
    try:
        from pathlib import Path
        evidence_dir = Path('/opt/nanobot/data/phishing_evidence')
        filepath = evidence_dir / filename
        
        if not filepath.exists():
            return JSONResponse(status_code=404, content={"status": "error", "error": "File non trovato"})
        
        # Security: previene path traversal
        if '..' in filename or '/' in filename:
            return JSONResponse(status_code=400, content={"status": "error", "error": "Filename non valido"})
        
        return FileResponse(
            path=str(filepath),
            filename=filename,
            media_type='application/octet-stream'
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/evidence")
async def list_evidence():
    """Lista tutti i file evidenza"""
    try:
        engine = get_screenshot_engine()
        generator = get_pdf_generator()
        
        return JSONResponse(content={
            "status": "ok",
            "screenshots": engine.list_screenshots(),
            "reports": generator.list_reports()
        })
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# BULK ANALYSIS
# ═══════════════════════════════════════════════════════════════

@router.post("/api/phishing/bulk")
async def bulk_analyze(request: Request):
    """Analisi batch di URL (CSV, JSON, o testo)"""
    try:
        content_type = request.headers.get('content-type', '')
        body = await request.body()
        body_text = body.decode('utf-8')
        
        analyzer = get_bulk_analyzer()
        results = []
        
        # Detect formato
        first_line = body_text.split(chr(10))[0] if body_text else ''
        
        if 'application/json' in content_type or body_text.strip().startswith('['):
            results = analyzer.analyze_json(body_text)
        elif 'text/csv' in content_type or ',' in first_line:
            url_column = request.query_params.get('url_column', 'url')
            results = analyzer.analyze_csv(body_text, url_column)
        else:
            results = analyzer.analyze_text(body_text)
        
        summary = analyzer.get_summary(results)
        
        return JSONResponse(content={
            "status": "ok",
            "total": len(results),
            "summary": summary,
            "results": results
        })
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.post("/api/phishing/bulk/file")
async def bulk_analyze_file(file: UploadFile = File(...)):
    """Analisi batch da file upload"""
    try:
        content = await file.read()
        content_text = content.decode('utf-8')
        
        analyzer = get_bulk_analyzer()
        results = []
        
        filename = file.filename.lower() if file.filename else ''
        
        if filename.endswith('.json'):
            results = analyzer.analyze_json(content_text)
        elif filename.endswith('.csv'):
            results = analyzer.analyze_csv(content_text)
        else:
            results = analyzer.analyze_text(content_text)
        
        summary = analyzer.get_summary(results)
        
        return JSONResponse(content={
            "status": "ok",
            "filename": file.filename,
            "total": len(results),
            "summary": summary,
            "results": results
        })
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

# ═══════════════════════════════════════════════════════════════
# PHISHING TRENDS
# ═══════════════════════════════════════════════════════════════

@router.get("/api/phishing/trends/summary")
async def get_trends_summary(days: int = 30):
    """Summary completo trend phishing"""
    try:
        trends = get_phishing_trends()
        summary = trends.get_summary(days)
        return JSONResponse(content={"status": "ok", "summary": summary})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/trends/timeline")
async def get_trends_timeline(days: int = 30):
    """Timeline analisi ultimi N giorni"""
    try:
        trends = get_phishing_trends()
        timeline = trends.get_timeline(days)
        return JSONResponse(content={"status": "ok", "timeline": timeline})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/trends/verdicts")
async def get_trends_verdicts(days: int = 30):
    """Distribuzione verdetti"""
    try:
        trends = get_phishing_trends()
        verdicts = trends.get_verdict_distribution(days)
        return JSONResponse(content={"status": "ok", "verdicts": verdicts})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/trends/brands")
async def get_trends_brands(days: int = 30, limit: int = 10):
    """Top brand impersonati"""
    try:
        trends = get_phishing_trends()
        top_brands = trends.get_top_brands(days, limit)
        return JSONResponse(content={"status": "ok", "top_brands": top_brands})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/trends/scores")
async def get_trends_scores(days: int = 30):
    """Trend score medi"""
    try:
        trends = get_phishing_trends()
        score_trend = trends.get_score_trend(days)
        return JSONResponse(content={"status": "ok", "score_trend": score_trend})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/trends/threats")
async def get_recent_threats(limit: int = 20):
    """Ultime minacce rilevate"""
    try:
        trends = get_phishing_trends()
        threats = trends.get_recent_threats(limit)
        return JSONResponse(content={"status": "ok", "threats": threats})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/phishing/trends", response_class=HTMLResponse)
async def phishing_trends_dashboard(request: Request):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    
    # Totali e Verdicts
    cur.execute("SELECT COUNT(*) FROM phishing_analyses")
    total = cur.fetchone()[0] or 0
    
    cur.execute("SELECT verdict, COUNT(*) FROM phishing_analyses GROUP BY verdict")
    verdicts = {row[0]: row[1] for row in cur.fetchall()}
    
    p = verdicts.get('PHISHING', 0)
    s = verdicts.get('SUSPICIOUS', 0)
    safe = verdicts.get('SAFE', 0)
    
    # Timeline
    cur.execute("SELECT DATE(timestamp), COUNT(*) FROM phishing_analyses GROUP BY DATE(timestamp) ORDER BY DATE(timestamp) DESC LIMIT 30")
    tl_rows = cur.fetchall()
    tl_dates = [r[0] for r in reversed(tl_rows)]
    tl_counts = [r[1] for r in reversed(tl_rows)]
    
    # Brands
    cur.execute("SELECT matched_brands FROM phishing_analyses")
    all_brands = []
    for row in cur.fetchall():
        if row[0]:
            try:
                b_list = json.loads(row[0])
                if isinstance(b_list, list): all_brands.extend([b['brand'] for b in b_list if 'brand' in b])
            except: pass
    brand_counts = Counter(all_brands)
    top_brands = [{'brand': b, 'count': c} for b, c in brand_counts.most_common(10)]
    
    # Score Trend Query
    cur.execute("SELECT DATE(timestamp), MIN(score), MAX(score), AVG(score) FROM phishing_analyses GROUP BY DATE(timestamp) ORDER BY DATE(timestamp) DESC LIMIT 30")
    sc_rows = cur.fetchall()
    sc_dates = [r[0] for r in reversed(sc_rows)]
    sc_min = [round(r[1], 1) for r in reversed(sc_rows)]
    sc_max = [round(r[2], 1) for r in reversed(sc_rows)]
    sc_avg = [round(r[3], 1) for r in reversed(sc_rows)]
    
    summary = {
        "total_analyses": total,
        "phishing_rate": (p/total*100) if total else 0,
        "suspicious_rate": (s/total*100) if total else 0,
        "safe_rate": (safe/total*100) if total else 0,
        "verdict_distribution": verdicts,
        "timeline": {'dates': tl_dates, 'counts': tl_counts},
        "score_trend": {'dates': sc_dates, 'min_scores': sc_min, 'max_scores': sc_max, 'avg_scores': sc_avg},
        "top_brands": top_brands
    }
    
    print(f"DEBUG PHISHING: Total={total}, Timeline={len(tl_dates)}, Scores={len(sc_dates)}, Brands={len(top_brands)}")
    print(f"DEBUG DATES: {tl_dates[:3]}")
    return templates.TemplateResponse('phishing_trends.html', {'request': request, 'summary': summary})

# RATE LIMIT INFO
# ═══════════════════════════════════════════════════════════════

@router.get("/api/phishing/rate-limit")
async def get_rate_limit_info(request: Request):
    """Informazioni sui rate limits configurati"""
    from web.rate_limiter import ENDPOINT_LIMITS, rate_limiter
    
    client_ip = request.client.host if request.client else "unknown"
    
    limits_info = {}
    for endpoint, config in ENDPOINT_LIMITS.items():
        key = f"{client_ip}:{endpoint}"
        current = rate_limiter.counters.get(key, {}).get(endpoint, 0)
        limits_info[endpoint] = {
            'max_requests': config['max_requests'],
            'window_seconds': config['window_seconds'],
            'current_requests': current,
            'remaining': max(0, config['max_requests'] - current)
        }
    
    return JSONResponse(content={
        "status": "ok",
        "client_ip": client_ip,
        "limits": limits_info
    })

@router.get("/phishing/ml", response_class=HTMLResponse)
async def phishing_ml_dashboard(request: Request):
    """Dashboard Machine Learning"""
    try:
        return templates.TemplateResponse(
            "phishing_ml.html",
            {"request": request}
        )
    except Exception as e:
        logger.error(f"[PHISHING] ML dashboard error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

# ═══════════════════════════════════════════════════════════════
# MACHINE LEARNING
# ═══════════════════════════════════════════════════════════════

@router.post("/api/phishing/ml/reset")
async def reset_ml_model():
    """Reset modello ML (elimina file e resetta stato)"""
    from modules.phishing_ml import get_ml_classifier
    
    try:
        classifier = get_ml_classifier()
        success = classifier.reset()
        
        if success:
            return {"status": "ok", "message": "Modello resettato con successo"}
        else:
            return JSONResponse(
                status_code=500,
                content={"status": "error", "message": "Errore reset modello"}
            )
    except Exception as e:
        logger.error(f"[ML Reset] Errore: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": str(e)}
        )

@router.post("/api/phishing/ml/test")
async def test_ml_model():
    """Test modello su URL noti"""
    from modules.phishing_ml import get_ml_classifier
    from modules.anti_phishing import PhishingAnalyzer
    
    try:
        classifier = get_ml_classifier()
        
        if not classifier.is_trained:
            return JSONResponse(
                status_code=400,
                content={"status": "error", "message": "Modello non addestrato"}
            )
        
        analyzer = PhishingAnalyzer()
        test_urls = [
            ("google.com", "SAFE"),
            ("paypal.com", "SAFE"),
            ("paypal-verify.com", "PHISHING"),
            ("apple-id-verification.tk", "PHISHING")
        ]
        
        results = []
        
        for url, expected in test_urls:
            analysis = analyzer.analyze(url=url)
            ml_pred = analysis.get('ml_prediction', {})
            
            results.append({
                'url': url,
                'expected': expected,
                'predicted': ml_pred.get('label', 'UNKNOWN'),
                'probability': ml_pred.get('probability', 0.0),
                'confidence': ml_pred.get('confidence', 0.0),
                'match': ml_pred.get('label') == expected
            })
        
        return {
            "status": "ok",
            "results": results,
            "summary": {
                "total": len(results),
                "correct": sum(1 for r in results if r['match']),
                "accuracy": sum(1 for r in results if r['match']) / len(results) if results else 0
            }
        }
    except Exception as e:
        logger.error(f"[ML Test] Errore: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": str(e)}
        )

# ═══════════════════════════════════════════════════════════════
# MACHINE LEARNING - Test Live e Comparison
# ═══════════════════════════════════════════════════════════════

@router.post("/api/phishing/ml/test-live")
async def test_ml_live(request: Request):
    """Test live del modello su URL specifico"""
    from modules.phishing_ml import get_ml_classifier
    from modules.anti_phishing import PhishingAnalyzer
    
    try:
        body = await request.json()
        url = body.get('url', '').strip()
        
        if not url:
            return JSONResponse(
                status_code=400,
                content={"status": "error", "error": "URL non fornito"}
            )
        
        classifier = get_ml_classifier()
        
        if not classifier.is_trained:
            return JSONResponse(
                status_code=400,
                content={"status": "error", "error": "Modello non addestrato"}
            )
        
        analyzer = PhishingAnalyzer()
        analysis = analyzer.analyze(url=url)
        
        scoring = analysis.get('scoring', {})
        ml_pred = analysis.get('ml_prediction', {})
        
        return {
            "status": "ok",
            "url": url,
            "rule_based": {
                "score": scoring.get('score', 0),
                "verdict": scoring.get('verdict', 'UNKNOWN'),
                "factors": scoring.get('factors', [])[:5]
            },
            "ml_prediction": {
                "label": ml_pred.get('label', 'N/A'),
                "probability": ml_pred.get('probability', 0),
                "confidence": ml_pred.get('confidence', 0)
            },
            "comparison": {
                "match": ml_pred.get('label') == scoring.get('verdict'),
                "difference": abs(ml_pred.get('probability', 0) * 100 - scoring.get('score', 0))
            }
        }
    except Exception as e:
        logger.error(f"[ML Test Live] Errore: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

@router.get("/api/phishing/ml/comparison")
async def get_ml_comparison():
    """Confronto ML vs Rule-based su ultimi 20 samples"""
    from modules.phishing_ml import get_ml_classifier
    import sqlite3
    import json

    
    try:
        classifier = get_ml_classifier()
        
        if not classifier.is_trained:
            return JSONResponse(
                status_code=400,
                content={"status": "error", "error": "Modello non addestrato"}
            )
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("""
            SELECT full_analysis 
            FROM phishing_analyses 
            WHERE full_analysis IS NOT NULL 
            ORDER BY id DESC 
            LIMIT 20
        """)
        
        rows = c.fetchall()
        conn.close()
        
        comparisons = []
        
        for row in rows:
            try:
                analysis = json.loads(row['full_analysis'])
                scoring = analysis.get('scoring', {})
                actual = scoring.get('verdict', 'UNKNOWN')
                
                if actual in ['PHISHING', 'SAFE']:
                    ml_pred = classifier.predict(analysis)
                    
                    if ml_pred:
                        comparisons.append({
                            'url': analysis.get('input', {}).get('url', 'N/A'),
                            'rule_score': scoring.get('score', 0),
                            'rule_verdict': actual,
                            'ml_label': ml_pred.get('label', 'N/A'),
                            'ml_probability': ml_pred.get('probability', 0),
                            'ml_confidence': ml_pred.get('confidence', 0),
                            'match': ml_pred.get('label') == actual
                        })
            except Exception:
                continue
        
        return {
            "status": "ok",
            "comparisons": comparisons,
            "summary": {
                "total": len(comparisons),
                "matches": sum(1 for c in comparisons if c['match']),
                "mismatches": sum(1 for c in comparisons if not c['match']),
                "avg_rule_score": sum(c['rule_score'] for c in comparisons) / len(comparisons) if comparisons else 0,
                "avg_ml_probability": sum(c['ml_probability'] for c in comparisons) / len(comparisons) if comparisons else 0
            }
        }
    except Exception as e:
        logger.error(f"[ML Comparison] Errore: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

@router.get("/api/phishing/ml/download")
async def download_ml_model():
    """Download del modello ML"""
    from modules.phishing_ml import get_ml_classifier
    from fastapi.responses import FileResponse
    
    try:
        classifier = get_ml_classifier()
        
        if not classifier.model_path.exists():
            return JSONResponse(
                status_code=404,
                content={"status": "error", "error": "Modello non trovato"}
            )
        
        return FileResponse(
            path=str(classifier.model_path),
            filename="phishing_ml_model_v4.pkl",
            media_type="application/octet-stream"
        )
    except Exception as e:
        logger.error(f"[ML Download] Errore: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": str(e)}
        )

@router.get("/api/phishing/ml/status")
async def get_ml_status():
    """Stato modello ML con metadata completo"""
    from modules.phishing_ml import get_ml_classifier

    classifier = get_ml_classifier()
    
    feature_importance = []
    if classifier.is_trained:
        feature_importance = [
            {"feature": f['feature'], "importance": round(float(f['importance']), 3)}
            for f in classifier.get_feature_importance()
        ]

    status = {
        "is_trained": classifier.is_trained,
        "model_exists": classifier.model_path.exists(),
        "model_path": str(classifier.model_path),
        "last_trained_at": classifier.last_trained_at,
        "accuracy": classifier.accuracy,
        "confusion_matrix": classifier.confusion_matrix,
        "feature_importance": feature_importance,
        "training_samples": classifier.training_samples,
        "class_distribution": classifier.class_distribution,
        "training_time_seconds": classifier.training_time_seconds,
        "model_version": classifier.model_version
    }
    return JSONResponse(content={"status": "ok", "ml": status})

@router.post("/api/phishing/ml/train")
async def train_ml_model():
    """Addestra modello ML su dati storici"""
    from modules.phishing_ml import get_ml_classifier

    classifier = get_ml_classifier()
    success = classifier.train()

    if success:
        importances = classifier.get_feature_importance()
        feature_importance = importances
        return JSONResponse(content={
            "status": "ok",
            "message": "Modello addestrato con successo",
            "accuracy": float(classifier.accuracy) if classifier.accuracy else None,
            "training_samples": classifier.training_samples,
            "class_distribution": classifier.class_distribution,
            "training_time_seconds": classifier.training_time_seconds,
            "model_version": classifier.model_version,
            "confusion_matrix": classifier.confusion_matrix,
            "feature_importance": feature_importance
        })
    else:
        return JSONResponse(
            status_code=500,
            content={"status": "error", "error": "Training fallito"}
        )

# ═══════════════════════════════════════════════════════════════
# MACHINE LEARNING - Versioning, Upload, Download
# ═══════════════════════════════════════════════════════════════

@router.get("/api/phishing/ml/versions")
async def list_ml_versions():
    """Lista tutte le versioni del modello"""
    from modules.phishing_ml import get_ml_classifier
    
    try:
        classifier = get_ml_classifier()
        versions = classifier.list_versions()
        return {"status": "ok", "versions": versions}
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.post("/api/phishing/ml/versions/activate")
async def activate_ml_version(request: Request):
    """Attiva una versione specifica"""
    from modules.phishing_ml import get_ml_classifier
    
    try:
        body = await request.json()
        version = body.get('version', '').strip()
        
        if not version:
            return JSONResponse(status_code=400, content={"status": "error", "error": "Versione non specificata"})
        
        classifier = get_ml_classifier()
        success = classifier.activate_version(version)
        
        if success:
            return {"status": "ok", "message": f"Versione {version} attivata"}
        else:
            return JSONResponse(status_code=404, content={"status": "error", "error": f"Versione {version} non trovata"})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.post("/api/phishing/ml/versions/delete")
async def delete_ml_version(request: Request):
    """Elimina una versione (richiede auth)"""
    
    # Security check: richiede X-Admin-Token header
    admin_token = request.headers.get('X-Admin-Token')
    expected_token = os.getenv('ADMIN_TOKEN', 'nanobot-admin-2026')
    
    if admin_token != expected_token:
        return JSONResponse(
            status_code=403,
            content={"status": "error", "error": "Unauthorized: X-Admin-Token mancante o invalido"}
        )
    """Elimina una versione"""
    from modules.phishing_ml import get_ml_classifier
    
    try:
        body = await request.json()
        version = body.get('version', '').strip()
        
        if not version:
            return JSONResponse(status_code=400, content={"status": "error", "error": "Versione non specificata"})
        
        classifier = get_ml_classifier()
        success = classifier.delete_version(version)
        
        if success:
            return {"status": "ok", "message": f"Versione {version} eliminata"}
        else:
            return JSONResponse(status_code=404, content={"status": "error", "error": f"Versione {version} non trovata"})
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.post("/api/phishing/ml/upload")
async def upload_ml_model(file: UploadFile = File(...)):
    """Upload di un modello addestrato"""
    from modules.phishing_ml import get_ml_classifier
    import pickle
    
    try:
        classifier = get_ml_classifier()
        
        # Leggi file
        content = await file.read()
        
        # Valida pickle
        try:
            data = pickle.loads(content)
            if 'model' not in data:
                return JSONResponse(status_code=400, content={"status": "error", "error": "File non valido: manca 'model'"})
        except Exception as e:
            return JSONResponse(status_code=400, content={"status": "error", "error": f"File non valido: {str(e)}"})
        
        # Salva modello
        with open(classifier.model_path, 'wb') as f:
            f.write(content)
        
        # Ricarica
        classifier._load_model()
        
        # Salva versione
        version = f"v{len(classifier.list_versions()) + 1}"
        classifier.save_version(version)
        
        return {"status": "ok", "message": f"Modello caricato come versione {version}"}
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})

@router.get("/api/phishing/ml/explain")
async def explain_ml_prediction(request: Request):
    """Explainability SHAP per una predizione"""
    from modules.phishing_ml import get_ml_classifier
    from modules.anti_phishing import PhishingAnalyzer
    
    try:
        body = await request.json()
        url = body.get('url', '').strip()
        
        if not url:
            return JSONResponse(status_code=400, content={"status": "error", "error": "URL non fornito"})
        
        classifier = get_ml_classifier()
        
        if not classifier.is_trained:
            return JSONResponse(status_code=400, content={"status": "error", "error": "Modello non addestrato"})
        
        analyzer = PhishingAnalyzer()
        analysis = analyzer.analyze(url=url)
        
        # Estrai features
        features = classifier.extract_features(analysis)
        
        # Predizione
        prediction = classifier.predict(analysis)
        
        # Feature importance locale (approximate SHAP)
        feature_contributions = []
        for i, (name, value) in enumerate(zip(classifier.feature_names, features[0])):
            importance = classifier.model.feature_importances_[i] if hasattr(classifier.model, 'feature_importances_') else 0
            contribution = value * importance
            feature_contributions.append({
                'feature': name,
                'value': float(value),
                'importance': float(importance),
                'contribution': float(contribution)
            })
        
        # Ordina per contributo
        feature_contributions.sort(key=lambda x: abs(x['contribution']), reverse=True)
        
        return {
            "status": "ok",
            "url": url,
            "prediction": prediction,
            "feature_contributions": feature_contributions,
            "top_factors": feature_contributions[:5]
        }
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "error": str(e)})
