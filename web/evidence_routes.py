from fastapi import APIRouter, HTTPException
import sqlite3, os, json, zipfile
from datetime import datetime

router = APIRouter()

# Configurazione percorso evidence
DB_PATH = '/opt/nanobot/data/compliance.db'
EVIDENCE_DIR = "/opt/nanobot/data/compliance_evidence"
os.makedirs(EVIDENCE_DIR, exist_ok=True)

@router.get("/list")
async def get_evidence_list(limit: int = 10):
    """
    Lista gli evidence pack combinando sorgenti DB (legacy) e Filesystem (nuovi ZIP).
    Restituisce struttura compatibile con il Frontend JS.
    """
    try:
        combined_packs = []
        
        # 1. LEGGI DAL DATABASE (Legacy Packs .json)
        if os.path.exists(DB_PATH):
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            # Seleziona solo quelli che non sono già stati migrati o sono specifici legacy
            cur.execute("SELECT * FROM evidence_packs ORDER BY id DESC LIMIT ?", (limit,))
            db_rows = [dict(row) for row in cur.fetchall()]
            conn.close()
            
            for row in db_rows:
                # Mappa i campi DB ai campi attesi dal JS
                combined_packs.append({
                    "source": "db",
                    "id": row.get('id'),
                    "pack_id": row.get('pack_id'),
                    "created_at": row.get('timestamp'), # Renamed from timestamp
                    "period_hours": row.get('period_hours', 24),
                    "status": row.get('status', 'completed'),
                    "file_path": row.get('file_path'),
                    "zip_size_bytes": 0, # Legacy files might be small or unknown size here
                    "is_zip": False
                })

        # 2. SCANSIONA FILESYSTEM (New ZIP Packs)
        if os.path.exists(EVIDENCE_DIR):
            zip_files = [f for f in os.listdir(EVIDENCE_DIR) if f.endswith(".zip")]
            # Ordina per modifica decrescente
            zip_files.sort(key=lambda x: os.path.getmtime(os.path.join(EVIDENCE_DIR, x)), reverse=True)
            
            for fname in zip_files[:limit]: # Prendi massimo limit file
                fpath = os.path.join(EVIDENCE_DIR, fname)
                stat = os.stat(fpath)
                pack_id = fname.replace(".zip", "")
                
                # Verifica se esiste già nel DB (evita duplicati visivi se possibile, 
                # ma per ora li mostriamo tutti distinti per fonte)
                is_duplicate = any(p['pack_id'] == pack_id for p in combined_packs)
                
                if not is_duplicate:
                    combined_packs.append({
                        "source": "fs",
                        "id": None, # No DB ID
                        "pack_id": pack_id,
                        "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                        "period_hours": 24, # Default per FS packs
                        "status": "completed",
                        "file_path": fpath,
                        "zip_size_bytes": int(stat.st_size),
                        "is_zip": True
                    })

        # 3. ORDINA E TAGLIA
        # Ordina per created_at decrescente (più recenti prima)
        combined_packs.sort(key=lambda x: x['created_at'], reverse=True)
        
        # Limita al numero richiesto
        final_packs = combined_packs[:limit]
        
        return {
            "success": True,
            "total": len(final_packs),
            "packs": final_packs
        }
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return {"success": False, "message": str(e), "packs": [], "total": 0}

@router.post("/collect")
async def collect_evidence(period_hours: int = 720):
    """
    Genera un nuovo pacchetto Evidence ZIP reale e lo registra nel DB opzionale.
    """
    try:
        # Import engine per dati reali
        from modules.compliance_engine import get_compliance_engine
        engine = get_compliance_engine()
        
        summary = engine.get_compliance_summary()
        violations = engine.get_policy_violations()
        audit_stats = engine.get_audit_stats(hours=24)
        
        report_data = {
            "generated_at": datetime.utcnow().isoformat(),
            "framework_scores": summary,
            "open_violations": violations,
            "audit_stats_last_24h": audit_stats,
            "system_info": {
                "hostname": os.uname().nodename
            }
        }
        
        timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"{timestamp_str}.zip"
        filepath = os.path.join(EVIDENCE_DIR, filename)
        
        # Crea ZIP fisico
        with zipfile.ZipFile(filepath, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("compliance_report.json", json.dumps(report_data, indent=2))
            
        pack_id = filename.replace(".zip", "")
        size_bytes = os.path.getsize(filepath)
        
        # Opzionale: Registra nel DB per consistenza storica futura
        # (Disattivato per evitare conflitti schema, possiamo aggiungerlo se serve)
        
        return {
            "success": True,
            "pack_id": pack_id,
            "size_bytes": size_bytes,
            "download_url": f"/api/evidence/download/{pack_id}"
        }
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return {"success": False, "error": str(e)}

@router.get("/download/{pack_id}")
async def download_evidence(pack_id: str):
    """Scarica il file ZIP specifico."""
    from fastapi.responses import FileResponse
    
    # Cerca nello ZIP dir
    zip_path = os.path.join(EVIDENCE_DIR, f"{pack_id}.zip")
    if os.path.exists(zip_path):
        return FileResponse(
            path=zip_path,
            filename=f"{pack_id}.zip",
            media_type="application/zip"
        )
        
    # Fallback: cerca nel DB se è un pack legacy .json
    if os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute("SELECT file_path FROM evidence_packs WHERE pack_id = ?", (pack_id,))
        row = cur.fetchone()
        conn.close()
        
        if row and os.path.exists(row[0]):
             # Serve il JSON come file scaricabile
             return FileResponse(
                path=row[0],
                filename=f"evidence_pack_{pack_id}.json",
                media_type="application/json"
            )
            
    raise HTTPException(status_code=404, detail="Evidence pack not found")

@router.delete("/{pack_id}")
async def delete_evidence(pack_id: str):
    """Elimina un pacchetto (FS o DB)."""
    try:
        deleted = False
        
        # 1. Prova a cancellare dallo ZIP Dir
        zip_path = os.path.join(EVIDENCE_DIR, f"{pack_id}.zip")
        if os.path.exists(zip_path):
            os.remove(zip_path)
            deleted = True
            
        # 2. Prova a cancellare dal DB (Legacy)
        if os.path.exists(DB_PATH):
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("DELETE FROM evidence_packs WHERE pack_id = ?", (pack_id,))
            if cur.rowcount > 0:
                deleted = True
            conn.commit()
            conn.close()
            
        if deleted:
            return {"success": True, "message": f"Deleted {pack_id}"}
        else:
            return {"success": False, "error": "Pack not found"}
            
    except Exception as e:
        return {"success": False, "error": str(e)}

